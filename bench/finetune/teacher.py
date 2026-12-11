"""A teacher model's claims on training programs, for data.py --teacher-runs (docs/FINETUNE.md, Teacher).

    MAID_API_KEY=... python bench/finetune/teacher.py CORPUS [CORPUS ...] --out VIEW \\
        --endpoint https://openrouter.ai/api/v1 --model-name qwen/qwen3.5-397b-a17b \\
        --price-in 0.45 --price-out 3.0 --max-usd 25 [--estimate-only]

A bigger model writes claims on the same programs the tuned model trains on; data.py keeps only the
claims the grader proves true (`--teacher-open drop`) as author examples. Use a teacher whose terms
allow training on its outputs: an open-weight model under Apache-2.0 or MIT does; Anthropic's
Commercial Terms (D.4) and OpenAI's terms do not allow training a competing model.

Only training programs are sent. VIEW gets one folder per training-split program (the same split
data.py makes, from --test-share and --seed), with links to the program's files and its first
--builds builds (stripped ones first), so no held-out or test program, and no hand-graded bank,
leaves the machine. Runs land in VIEW/<program>/<--arm>/; then

    python bench/finetune/data.py CORPUS ... VIEW --out ft-data --teacher-runs runs-teacher

Spend: every finished build's tokens (its report.json usage) are priced with --price-in/--price-out
(USD per million tokens), and the next build starts only while the total plus the dearest build so
far stays under --max-usd. Set the same limit on the API key too: that is the hard stop. Each
`maid eval` sends evidence to the endpoint, so it needs the user's grant, given once for the batch:

    maid grant remote-endpoint --for URL --uses N --minutes 720

Resumable: finished builds are skipped, and the spend is recounted from their reports.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import data  # noqa: E402  (bench/finetune/data.py: the split and the held-out guard)

SELFPLAY = os.path.join(ROOT, "bench", "selfplay", "selfplay.py")


def training_programs(corpora: list[str], share: float, seed: int, forced: set[str]):
    """(view name, program folder) for every program data.py would put in the training split."""
    bad = data.forbidden_shas()
    for corpus in corpora:
        cname = os.path.basename(os.path.abspath(corpus))
        for name in sorted(os.listdir(corpus)):
            d = os.path.join(corpus, name)
            if not os.path.isfile(os.path.join(d, "builds.json")):
                continue
            spec = data.spec_of(d)
            ident = data.source_id(d, f"{cname}/{name}")
            if (spec.get("holdout") or spec.get("group") in forced or data.held_out(d)
                    or data.in_test(ident, share, seed)):
                continue
            yield f"{cname}-{name}", d, bad


def make_view(corpora: list[str], view: str, builds: int, share: float, seed: int, forced: set[str]) -> int:
    n = 0
    os.makedirs(view, exist_ok=True)
    for vname, d, bad in training_programs(corpora, share, seed, forced):
        with open(os.path.join(d, "builds.json")) as f:
            bs = json.load(f)
        bs = sorted(bs, key=lambda b: b.get("target") != "strip")[:builds]
        if any(data.sha256(os.path.join(d, b["path"])) in bad for b in bs):
            continue  # a hand-graded or held-out binary: never sent, never trained on
        v = os.path.join(view, vname)
        os.makedirs(v, exist_ok=True)
        for entry in os.listdir(d):
            if entry in ("builds.json", "runs") or entry.startswith("runs-"):
                continue
            link = os.path.join(v, entry)
            if not os.path.lexists(link):
                os.symlink(os.path.abspath(os.path.join(d, entry)), link)
        with open(os.path.join(v, "builds.json"), "w") as f:
            json.dump(bs, f, indent=1)
        n += len(bs)
    return n


def tokens(usage) -> tuple[int, int]:
    """(input, output) tokens summed over a report's usage, however deep it nests (per purpose,
    then per model)."""
    if not isinstance(usage, dict):
        return 0, 0
    if "prompt_tokens" in usage or "completion_tokens" in usage:
        return int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
    parts = [tokens(v) for v in usage.values()]
    return sum(p[0] for p in parts), sum(p[1] for p in parts)


# An endpoint that refuses the key or the account: every further build would fail the same way.
FATAL = re.compile(r"(?:answered|status|error|HTTP)\W{0,3}[^\n]{0,20}\b40[123]\b|\b40[123] Client Error"
                   r"|Payment Required|Unauthorized|insufficient (?:credits?|funds|quota)|credit limit", re.I)


def finished(view: str, arm: str) -> set[str]:
    """Build run folders selfplay counts as done."""
    return {os.path.dirname(p) for p in glob.glob(os.path.join(view, "*", arm, "*", "done.json"))}


def report_usage(build_dir: str) -> dict:
    try:
        with open(os.path.join(build_dir, "report.json")) as f:
            return json.load(f).get("usage") or {}
    except (OSError, ValueError):
        return {}


def clear_empty(view: str, arm: str) -> int:
    """Builds marked done where the teacher wrote no tokens (an endpoint that refused every request)
    are not done: remove them so they run again."""
    n = 0
    for b in finished(view, arm):
        if tokens(report_usage(b))[1] == 0:
            shutil.rmtree(b, ignore_errors=True)
            n += 1
    return n


def run_logged(cmd: list[str]) -> tuple[int, str]:
    """Run, echoing its output, and keep the text to look for a refusal."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    keep = []
    for line in p.stdout:
        sys.stdout.write(line)
        keep.append(line)
    sys.stdout.flush()
    return p.wait(), "".join(keep[-400:])


def spent(view: str, arm: str, price_in: float, price_out: float) -> tuple[float, float, int]:
    """(USD so far, dearest build, finished builds) from the reports of finished runs."""
    total, most, done = 0.0, 0.0, 0
    for prog in os.listdir(view):
        runs = os.path.join(view, prog, arm)
        if not os.path.isdir(runs):
            continue
        for b in os.listdir(runs):
            try:
                with open(os.path.join(runs, b, "report.json")) as f:
                    usage = json.load(f).get("usage") or {}
            except (OSError, ValueError):
                continue
            tin, tout = tokens(usage)
            usd = (tin * price_in + tout * price_out) / 1e6
            total, most, done = total + usd, max(most, usd), done + 1
    return total, most, done


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus", nargs="+")
    ap.add_argument("--out", required=True, help="the view: one folder per training program, runs inside")
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model-name", required=True)
    ap.add_argument("--price-in", type=float, required=True, help="USD per million input tokens")
    ap.add_argument("--price-out", type=float, required=True, help="USD per million output tokens")
    ap.add_argument("--max-usd", type=float, required=True)
    ap.add_argument("--builds", type=int, default=1, help="builds per program (default 1, stripped first)")
    ap.add_argument("--arm", default="runs-teacher")
    ap.add_argument("--test-share", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--test-groups", default="")
    ap.add_argument("--per-build-usd", type=float, default=0.25,
                    help="estimate per build before any has finished (default 0.25)")
    ap.add_argument("--timeout", type=int, default=1800, help="maid eval --timeout per build")
    ap.add_argument("--max-builds", type=int, default=0,
                    help="run at most this many builds now (a smoke run: --max-builds 3); 0: no limit")
    ap.add_argument("--estimate-only", action="store_true")
    a = ap.parse_args(argv)

    forced = {g for g in a.test_groups.split(",") if g}
    n = make_view(a.corpus, a.out, a.builds, a.test_share, a.seed, forced)
    cleared = 0 if a.estimate_only else clear_empty(a.out, a.arm)
    if cleared:
        print(f"{cleared} builds were marked done with no teacher output: cleared, they run again", file=sys.stderr)
    usd, most, done = spent(a.out, a.arm, a.price_in, a.price_out)
    per = usd / done if done else a.per_build_usd
    print(json.dumps({"training_builds": n, "done": done, "spent_usd": round(usd, 2),
                      "estimate_usd_all": round(usd + per * (n - done), 2), "cap_usd": a.max_usd}), flush=True)
    if a.estimate_only:
        return 0
    if not os.environ.get("MAID_API_KEY"):
        print("set MAID_API_KEY to the endpoint's key", file=sys.stderr)
        return 2
    started = empties = 0
    while done < n:
        if a.max_builds and started >= a.max_builds:
            print(f"stopping: {started} builds run (--max-builds)", file=sys.stderr)
            break
        if usd + max(most, per) > a.max_usd:
            print(f"stopping: ${usd:.2f} spent, the next build could pass the ${a.max_usd:.2f} cap", file=sys.stderr)
            break
        before = finished(a.out, a.arm)
        rc, text = run_logged([sys.executable, SELFPLAY, "run", a.out, "--runs", a.arm, "--limit", "1", "--record",
                               "--accept-partial", "--", "--model", "openai", "--endpoint", a.endpoint,
                               "--model-name", a.model_name, "--timeout", str(a.timeout)])
        started += 1
        new = finished(a.out, a.arm) - before
        fatal = FATAL.search(text)
        empty = [b for b in new if tokens(report_usage(b))[1] == 0]
        for b in empty:
            shutil.rmtree(b, ignore_errors=True)  # not done: the teacher wrote nothing, so run it again later
        empties = empties + 1 if empty else 0
        usd, most, done = spent(a.out, a.arm, a.price_in, a.price_out)
        per = usd / done if done else per
        print(json.dumps({"done": done, "of": n, "spent_usd": round(usd, 2)}), flush=True)
        if fatal or empties >= 3:
            why = fatal.group(0).strip() if fatal else "the teacher wrote nothing on 3 builds in a row"
            print(f"stopping: {why}. The endpoint refused or failed (key, credit, model name?); the build is "
                  "not counted as done. Fix it and run the same command again.", file=sys.stderr)
            return 3
        if rc != 0 or not new:
            print(f"selfplay run stopped (exit {rc}) with no new finished build: see its output", file=sys.stderr)
            break
    g = subprocess.run([sys.executable, SELFPLAY, "grade", a.out, "--runs", a.arm])
    return g.returncode


if __name__ == "__main__":
    sys.exit(main())
