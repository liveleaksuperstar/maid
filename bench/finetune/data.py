#!/usr/bin/env python3
"""Fine-tuning data from self-play corpora: judge examples and filtered author replies.

    python bench/finetune/data.py CORPUS [CORPUS ...] --out ft-data [--test-share 0.2] [--seed 1]

A corpus is what `bench/selfplay/selfplay.py` writes: programs with an answer key, maid's run on
each build, and the graded claims (`grade`). Run it with `run --record` so every model request is
kept, since the run database does not keep prompts (docs/FINETUNE.md).

Two kinds of example come out, each a chat (`messages`) whose last message is the target reply:

- judge: the exact request review sends the judge (`verify.judge_claims`, rebuilt from the run
  database the way `maid accuracy replay` does), answered with the grader's verdicts. Only claims
  the grader decided (true or false) are asked; a reason is written from the kind of check that
  failed, never from the answer key's names, which the judge cannot see.
- author: the model's own recorded claim batches, with every claim the grader marked false (or that
  the validator rejected) taken out. Open claims stay only if review kept them (`--open`).
  This is rejection-sampling fine-tuning: the model is trained on the best of what it wrote.

The split is by program, never by claim, so no test program's code is seen in training. Claims
about the hand-graded `combo` binary (bench/accuracy) are the accuracy log's measure and are never
used: a run whose binary has combo's SHA-256 stops the build with an error.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import random
import re
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from maid import accuracy  # noqa: E402
from maid.db import get_meta  # noqa: E402
from maid.evidence import EvidenceStore  # noqa: E402
from maid.llm import ModelUnavailable, OpenAICompatModel  # noqa: E402
from maid.validator import Validator  # noqa: E402
from maid.verify import judge_claims  # noqa: E402

sys.path.insert(0, HERE)
import heldout  # noqa: E402

# What the judge may say for a failed check: the category only. The grader's own detail names the
# answer key's functions ("no output in run_it"), which a stripped build does not show.
REASONS = {
    "args": "The cited code does not put that value in that argument register; the claim swaps argument roles.",
    "roles": "The callee's purpose is guessed: its own code and the cited notes do not show it.",
    "algos": "The cited code does not implement that algorithm; the constants and operations differ.",
    "calls": "The evidence does not show that call.",
    "no_calls": "The evidence shows calls, so the claim that it makes none is wrong.",
    "not_called": "The function is reached (a caller or a pointer table refers to it), so it is not uncalled.",
    "sites": "The call at that address goes to a different function than the claim says.",
    "strings": "The quoted string is not in the evidence.",
    "numbers": "A number in the claim does not match the value in the code.",
    "canary": "fs:[0x28] is the stack canary, not input, a threshold or data.",
    "inflation": "The claim names a capability the evidence does not show.",
    "opcodes": "The handler's code does a different operation or reads a different operand size.",
}
TRUE_REASON = "The cited lines show this."
# Planted negatives (--planted): a true claim with one fact changed so its citations no longer support
# it (judgebench's mutations, plus a callee swapped for another name the binary has), kept only when it
# still passes the validator. The grader decides few claims false (6% on the open-source corpus), so a
# judge trained on graded claims alone learns to keep everything; these give it hard negatives.
PLANT_REASON = {"algorithm": "algos", "register": "args", "count": "numbers", "callee": "sites"}
_CALL_RE = re.compile(r"\bcalls ([A-Za-z_][\w.]*)")


def plant(text: str, known: set[str] | None, rng: random.Random) -> list[tuple[str, str]]:
    from maid.judgebench import mutations
    out = mutations(text, rng)
    m = _CALL_RE.search(text)
    names = sorted(n for n in (known or ()) if n != (m[1] if m else None) and not n.startswith(("_", "sub_")))
    if m and names:
        out.append(("callee", text[:m.start(1)] + rng.choice(names) + text[m.end(1):]))
    return out


GROUP = 6  # claims per judge request; review groups a task's claims, most tasks have fewer


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def listed_shas(paths: list[str]) -> set[str]:
    """--forbid files: one hex SHA-256 per line (e.g. the MalwareBazaar test set, bazaar.py forbid)."""
    out = set()
    for path in paths:
        with open(path) as f:
            out |= {ln.split()[0].lower() for ln in f if re.fullmatch(r"[0-9a-fA-F]{64}", (ln.split() or [""])[0])}
    return out


def forbidden_shas() -> set[str]:
    """SHA-256 of every binary behind the hand-graded banks and the held-out programs (bench/heldout,
    bench/diverse): their claims are test data only."""
    out = heldout.binary_shas()
    for p in glob.glob(os.path.join(ROOT, "bench", "accuracy", "combo*")):
        if p.endswith((".strip", ".full")):
            out.add(sha256(p))
        elif p.endswith(".db"):
            con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            try:
                out.add(get_meta(con, "sha256") or "")
            finally:
                con.close()
    out.discard("")
    return out


_HELD_SOURCES: set[str] | None = None


def held_out(prog_dir: str) -> str | None:
    """Why a program may not be trained on, or None: its recipe names a held-out project, or one of
    its source files is a held-out program's source (heldout.py)."""
    global _HELD_SOURCES
    info = spec_of(prog_dir)
    try:
        with open(os.path.join(prog_dir, "source.json")) as f:
            info = {**info, **json.load(f)}
    except (OSError, ValueError):
        pass
    hit = heldout.recipe_hit(info)
    if hit:
        return f"built from {hit}"
    if _HELD_SOURCES is None:
        _HELD_SOURCES = heldout.source_shas()
    for p in glob.glob(os.path.join(prog_dir, "*")):
        if p.endswith(heldout.SOURCE_EXT) and os.path.isfile(p) and sha256(p) in _HELD_SOURCES:
            return f"{os.path.basename(p)} is a held-out program's source"
    return None


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def spec_of(prog_dir: str) -> dict:
    try:
        with open(os.path.join(prog_dir, "spec.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def source_id(prog_dir: str, fallback: str) -> str:
    """What a program is, independent of where it sits. A real program (bench/corpus) is its project
    or malware family: every program of one group shares a split, so code from one project (sbase's
    libutil, Mirai's bot and loader) is never on both sides. A self-play program is the hash of its
    source: every corpus starts at seed 1 by default, so corpus-a/sp3 and corpus-b/sp3 are the same
    program and must share a split."""
    group = spec_of(prog_dir).get("group")
    if group:
        return f"grp:{group}"
    src = os.path.join(prog_dir, "prog.c")
    return "src:" + sha256(src)[:16] if os.path.isfile(src) else fallback


def in_test(program: str, share: float, seed: int) -> bool:
    """By program, stable across runs and machines: a hash, not Python's salted hash()."""
    h = int(hashlib.sha256(f"{seed}:{program}".encode()).hexdigest()[:8], 16)
    return h / 0xFFFFFFFF < share


class Recorder(OpenAICompatModel):
    """A judge that sends nothing: it keeps the request review would send and answers 'no verdict'."""

    def __init__(self, ctx: int | None = None):
        super().__init__("http://127.0.0.1:9/v1")
        # no server: the evidence budget is the constant, or sized for a context of `ctx` tokens the way
        # review sizes it for a server that says its context (--judge-ctx: examples that fit training)
        self._n_ctx = ctx
        self.calls: list[list[dict]] = []

    def _chat(self, messages, schema, max_tokens=None, retry=True, kind="act", meta=None, purpose="author"):
        self.calls.append(messages)
        raise ModelUnavailable("recorder")  # stops judge_explained at the first request, the one review sends

    def judge_explained(self, claims, evidence):
        try:
            return super().judge_explained(claims, evidence)
        except ModelUnavailable:
            return [(None, "", "")] * len(claims)


def reason(row: dict) -> str:
    if row["true"]:
        return TRUE_REASON
    failed = [c["name"] for c in (row.get("auto") or {}).get("checks", []) if not c.get("ok")]
    return REASONS.get(failed[0] if failed else "", "A detail of the claim does not match the evidence.")


def judge_examples(rows: list[dict], con: sqlite3.Connection, known: set[str] | None, rng: random.Random,
                   meta: dict, ctx: int | None = None, planted: float = 0.0) -> list[dict]:
    store = EvidenceStore(con, get_meta(con, "sha256") or "")
    validator = Validator(store, known)
    by_task: dict[int, list[tuple[dict, dict]]] = {}
    for r in rows:
        if r.get("true") is None:
            continue
        v = validator.check(r["claim"])
        if v.ok:
            by_task.setdefault(r["task"], []).append((r, v.claim))
            if r["true"] and planted and rng.random() < planted:
                muts = plant(r["claim"]["claim"], known, rng)
                if muts:
                    kind, text = rng.choice(muts)
                    f = validator.check({**r["claim"], "claim": text})
                    if f.ok:  # the validator would catch it anyway: not what the judge must learn
                        fake = {**r, "claim": {**r["claim"], "claim": text}, "true": False, "planted": kind,
                                "auto": {"checks": [{"name": PLANT_REASON.get(kind, ""), "ok": False}]}}
                        by_task[r["task"]].append((fake, f.claim))
    out = []
    for task, items in sorted(by_task.items()):
        rng.shuffle(items)
        for k in range(0, len(items), GROUP):
            group = items[k:k + GROUP]
            rec = Recorder(ctx)
            judge_claims(store, rec, [c for _, c in group], accuracy.proven_ids(con, store.sha, task))
            if len(rec.calls) != 1:
                continue
            verdicts = [{"reason": reason(r), "line": (c.get("cites") or [{}])[0].get("quote", "")[:160],
                         "supported": bool(r["true"])} for r, c in group]
            out.append({"kind": "judge", **meta, "task": task,
                        "planted": sum(1 for r, _ in group if r.get("planted")),
                        "labels": [bool(r["true"]) for r, _ in group],
                        "messages": rec.calls[0] + [{"role": "assistant", "content": json.dumps(
                            {"verdicts": verdicts}, ensure_ascii=False)}]})
    return out


def author_examples(rows: list[dict], record_dir: str, keep_open: str, meta: dict) -> tuple[list[dict], dict]:
    """Recorded claim batches with the false and unknown claims taken out."""
    grade: dict[tuple[int, str], dict] = {}
    for r in rows:
        grade[(r["task"], norm(r["claim"].get("claim")))] = r
    stats = {"replies": 0, "claims": 0, "kept": 0, "dropped_false": 0, "dropped_open": 0, "dropped_unknown": 0}
    out, seen = [], set()
    for path in sorted(glob.glob(os.path.join(record_dir, "*.jsonl"))):
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    c = json.loads(line)
                except ValueError:
                    continue
                reply = c.get("reply")
                if c.get("kind") != "act" or not isinstance(reply, dict) or "claims" not in reply:
                    continue
                task = (c.get("meta") or {}).get("task")
                stats["replies"] += 1
                kept = []
                for cl in reply.get("claims") or []:
                    stats["claims"] += 1
                    g = grade.get((task, norm(cl.get("claim") if isinstance(cl, dict) else "")))
                    if g is None:  # the validator rejected it, or an earlier attempt's claim
                        stats["dropped_unknown"] += 1
                    elif g["true"] is False:
                        stats["dropped_false"] += 1
                    elif g["true"] is None and (keep_open == "drop" or (keep_open == "kept" and not g["kept"])):
                        stats["dropped_open"] += 1
                    else:
                        kept.append(cl)
                if not kept:
                    continue
                stats["kept"] += len(kept)
                target = dict(reply, claims=kept)
                key = hashlib.sha256(json.dumps([c["messages"], target], sort_keys=True).encode()).hexdigest()
                if key in seen:
                    continue
                seen.add(key)
                out.append({"kind": "author", **meta, "task": task,
                            "messages": c["messages"] + [{"role": "assistant",
                                                          "content": json.dumps(target, ensure_ascii=False)}]})
    return out, stats


def runs(corpus: str, arm: str = "runs"):
    for name in sorted(os.listdir(corpus)):
        d = os.path.join(corpus, name)
        bj = os.path.join(d, "builds.json")
        if not os.path.isfile(bj):
            continue
        with open(bj) as f:
            for b in json.load(f):
                out = os.path.join(d, arm, b["id"])
                if os.path.isfile(os.path.join(out, "claims.jsonl")) and os.path.isfile(os.path.join(out, "maid.db")):
                    yield name, d, b, out


def balance(xs: list[dict], ratio: float, rng: random.Random) -> list[dict]:
    """Judge examples whose claims are all true are the common case; keep at most `ratio` of them per
    example with a false claim, so the judge is not taught that everything is supported."""
    neg = [x for x in xs if not all(x["labels"])]
    pos = [x for x in xs if all(x["labels"])]
    rng.shuffle(pos)
    keep = pos[:max(int(ratio * len(neg)), 1)] if ratio > 0 else pos
    return neg + keep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--test-share", type=float, default=0.2, help="share of programs held out (default 0.2)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--open", choices=["drop", "kept", "keep"], default="kept",
                    help="author: open claims stay when review kept them (kept, default), always, or never")
    ap.add_argument("--pos-ratio", type=float, default=2.0,
                    help="judge, training split: all-true examples per example with a false claim (0: all)")
    ap.add_argument("--no-author", action="store_true")
    ap.add_argument("--forbid", action="append", default=[],
                    help="file of SHA-256 digests never to train on (repeatable), e.g. the MalwareBazaar test set")
    ap.add_argument("--judge-ctx", type=int,
                    help="size each judge request's evidence for a context of this many tokens, as review does "
                         "for a server with that context, so examples fit train.py --max-len (e.g. 2048)")
    ap.add_argument("--planted", type=float, default=0.0,
                    help="training split only: for this share of true graded claims, add a planted false copy "
                         "(one fact changed, still passing the validator) as a judge negative (e.g. 0.5)")
    ap.add_argument("--teacher-runs", action="append", default=[], metavar="NAME",
                    help="a teacher model's recorded runs (selfplay.py run --runs NAME --record, another model "
                         "serving): its claim batches, minus every claim the grader did not mark true, become "
                         "author examples for training-split programs only (repeatable). Use only a teacher "
                         "whose terms allow training on its outputs (docs/FINETUNE.md, Teacher)")
    ap.add_argument("--teacher-open", choices=["drop", "kept", "keep"], default="drop",
                    help="teacher: open claims never stay by default, only what the grader proved true")
    ap.add_argument("--test-groups", default="",
                    help="comma-separated corpus groups always held out, on top of those sources.json marks holdout")
    a = ap.parse_args(argv)

    bad = forbidden_shas() | listed_shas(a.forbid)
    forced = {g for g in a.test_groups.split(",") if g}
    rng = random.Random(a.seed)
    split: dict[str, list[dict]] = {"train": [], "test": []}
    stats = {"runs": 0, "programs": {"train": set(), "test": set()}, "sources": {"train": set(), "test": set()}, "author": {}, "no_recording": 0}
    for corpus in a.corpus:
        for prog, d, b, out in runs(corpus):
            con = sqlite3.connect(f"file:{os.path.join(out, 'maid.db')}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            sha = get_meta(con, "sha256") or ""
            if sha in bad:
                print(f"{out}: this binary is test data only (a hand-graded bank, bench/heldout or a --forbid list)",
                      file=sys.stderr)
                return 2
            program = f"{os.path.basename(os.path.abspath(corpus))}/{prog}"
            why = held_out(d)
            if why:
                print(f"{out}: {why}; held-out programs are never trained on (bench/finetune/heldout.py)",
                      file=sys.stderr)
                return 2
            ident = source_id(d, program)
            spec = spec_of(d)
            held = bool(spec.get("holdout")) or spec.get("group") in forced
            part = "test" if held or in_test(ident, a.test_share, a.seed) else "train"
            pool = spec.get("pool") or "selfplay"
            meta = {"program": program, "source": ident, "pool": pool, "build": b["id"], "cc": b.get("cc"),
                    "opt": b.get("opt"), "sha256": sha}
            rows = accuracy.load(os.path.join(out, "claims.jsonl"))
            try:
                from maid.binary import Binary
                known = Binary(os.path.join(d, b["path"])).known_names()
            except Exception:  # noqa: BLE001 - names only sharpen the validator; replay runs without them too
                known = None
            split[part] += judge_examples(rows, con, known, rng, meta, a.judge_ctx,
                                          a.planted if part == "train" else 0.0)
            rec = os.path.join(out, "record")
            if not a.no_author:
                if os.path.isdir(rec):
                    xs, st = author_examples(rows, rec, a.open, meta)
                    split[part] += xs
                    for k, v in st.items():
                        stats["author"][k] = stats["author"].get(k, 0) + v
                else:
                    stats["no_recording"] += 1
            con.close()
            stats["runs"] += 1
            stats["programs"][part].add(program)
            stats["sources"][part].add(ident)
            stats.setdefault("pools", {}).setdefault(part, {}).setdefault(pool, 0)
            stats["pools"][part][pool] += 1

        for arm in a.teacher_runs:
            for prog, d, b, out in runs(corpus, arm):
                program = f"{os.path.basename(os.path.abspath(corpus))}/{prog}"
                ident = source_id(d, program)
                spec = spec_of(d)
                held = bool(spec.get("holdout")) or spec.get("group") in forced or held_out(d)
                if held or in_test(ident, a.test_share, a.seed):
                    continue  # a teacher's replies on a test program would leak it into training
                con = sqlite3.connect(f"file:{os.path.join(out, 'maid.db')}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                sha = get_meta(con, "sha256") or ""
                con.close()
                if sha in bad:
                    print(f"{out}: this binary is test data only", file=sys.stderr)
                    return 2
                rec = os.path.join(out, "record")
                if not os.path.isdir(rec):
                    stats["no_recording"] += 1
                    continue
                meta = {"program": program, "source": ident, "pool": spec.get("pool") or "selfplay",
                        "build": b["id"], "cc": b.get("cc"), "opt": b.get("opt"), "sha256": sha, "teacher": arm}
                xs, st = author_examples(accuracy.load(os.path.join(out, "claims.jsonl")), rec, a.teacher_open, meta)
                split["train"] += xs
                for k, v in st.items():
                    stats.setdefault("teacher", {}).setdefault(arm, {})[k] = \
                        stats.get("teacher", {}).get(arm, {}).get(k, 0) + v

    os.makedirs(a.out, exist_ok=True)
    counts = {}
    for part, xs in split.items():
        judge = [x for x in xs if x["kind"] == "judge"]
        if part == "train":
            judge = balance(judge, a.pos_ratio, rng)
        author = [x for x in xs if x["kind"] == "author"]
        xs = judge + author
        rng.shuffle(xs)
        with open(os.path.join(a.out, f"{part}.jsonl"), "w", encoding="utf-8") as f:
            for x in xs:
                f.write(json.dumps(x, ensure_ascii=False) + "\n")
        counts[part] = {"judge": len(judge), "author": len(author),
                        "teacher": sum(1 for x in author if x.get("teacher")),
                        "by_pool": {p: sum(1 for x in judge + author if x.get("pool") == p)
                                    for p in sorted({x.get("pool") for x in judge + author})},
                        "judge_claims_true": sum(sum(x["labels"]) for x in judge),
                        "judge_claims_planted": sum(x.get("planted", 0) for x in judge),
                        "judge_claims_false": sum(len(x["labels"]) - sum(x["labels"]) for x in judge)}
    manifest = {"corpora": [os.path.abspath(c) for c in a.corpus], "seed": a.seed, "test_share": a.test_share,
                "open": a.open, "pos_ratio": a.pos_ratio, "judge_ctx": a.judge_ctx, "planted": a.planted, "runs": stats["runs"],
                "runs_without_recording": stats["no_recording"],
                "programs": {k: sorted(v) for k, v in stats["programs"].items()},
                "counts": counts, "author_filter": stats["author"], "teacher_filter": stats.get("teacher", {}), "forbidden_sha256": sorted(bad),
                "runs_by_pool": stats.get("pools", {}), "test_groups": sorted(forced),
                "groups": {k: sorted(v) for k, v in stats["sources"].items()}}
    with open(os.path.join(a.out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1)
    overlap = stats["sources"]["train"] & stats["sources"]["test"]
    assert not overlap, overlap
    print(json.dumps({"runs": stats["runs"], "runs_by_pool": stats.get("pools", {}), "counts": counts,
                      "author_filter": stats["author"],
                      "runs_without_recording": stats["no_recording"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
