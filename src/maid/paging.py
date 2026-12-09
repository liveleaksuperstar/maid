"""Long Markdown (the report, the story) in pages a client can walk, never cut silently (review U1).

An MCP client gets at most MAX_TEXT characters per answer, and the report of a real program is far
longer (836 KB for /bin/ls). The default view is the report's opening, its summary sections and a
table of every section with its size; a client then asks for a section by name, page by page.
"""

from __future__ import annotations

PAGE = 50_000  # characters per page, under the MCP server's MAX_TEXT with room for the notes
# sections that summarise: shown whole (or their first page) in the default view
SUMMARY = ("summary", "at a glance", "coverage", "what maid knows", "what it does", "rollup",
           "input reaching sensitive calls", "anti-analysis", "open hypotheses", "most-called functions")


def sections(md: str) -> list[tuple[str, str]]:
    """[(title, text)] split at "## " headings; the text before the first one has the title ""."""
    out: list[tuple[str, list[str]]] = [("", [])]
    for line in md.splitlines():
        if line.startswith("## "):
            out.append((line[3:].strip(), [line]))
        else:
            out[-1][1].append(line)
    return [(t, "\n".join(ls)) for t, ls in out if t or "".join(ls).strip()]


def pages(text: str, size: int = PAGE) -> list[str]:
    """The text in pieces of at most `size` characters, cut at line ends (a longer line is split)."""
    out, cur, n = [], [], 0
    for line in text.splitlines():
        while len(line) > size:
            if cur:
                out.append("\n".join(cur))
                cur, n = [], 0
            out.append(line[:size])
            line = line[size:]
        if n + len(line) + 1 > size and cur:
            out.append("\n".join(cur))
            cur, n = [], 0
        cur.append(line)
        n += len(line) + 1
    if cur:
        out.append("\n".join(cur))
    return out or [""]


def find(secs: list[tuple[str, str]], want: str) -> tuple[str, str]:
    """A section by its title, case ignored: an exact title first, then one that starts with it."""
    w = want.strip().lower().lstrip("#").strip()
    exact = [s for s in secs if s[0].lower() == w]
    starts = [s for s in secs if s[0].lower().startswith(w)]
    hit = exact or starts
    if not hit:
        raise ValueError(f"no section {want!r}; sections: " + ", ".join(repr(t) for t, _ in secs if t))
    return hit[0]


def view(md: str, what: str, section: str | None = None, page: int = 1, size: int = PAGE) -> str:
    """The default view (section None) or one page of a section, always saying what is left out."""
    secs = sections(md)
    if section:
        title, text = find(secs, section)
        ps = pages(text, size)
        if not 1 <= page <= len(ps):
            raise ValueError(f"section {title!r} has {len(ps)} page(s)")
        foot = (f"\n\n[{what}, section {title!r}: page {page} of {len(ps)}"
                + (f"; ask for page {page + 1} for the rest]" if page < len(ps) else "; end of section]"))
        return ps[page - 1] + foot
    head = [text for t, text in secs if t == ""]
    summ = [(t, text) for t, text in secs if t and t.lower() in SUMMARY]
    budget = size - sum(len(h) for h in head) - 4000  # room for the table of sections
    body = []
    for t, text in summ:
        share = max(1500, budget // max(1, len(summ)))
        if len(text) > share:
            text = pages(text, share)[0] + f"\n\n[section {t!r} continues: ask for it by name]"
        body.append(text)
        budget -= len(text)
    table = ["", f"## Sections of this {what}", "",
             f"This is the opening and the summary sections. Ask for any section by name (argument "
             f"`section`), one page of up to {size:,} characters at a time (argument `page`).", "",
             "| section | lines | characters | pages |", "|---|---|---|---|"]
    table += [f"| {t} | {text.count(chr(10)) + 1} | {len(text):,} | {len(pages(text, size))} |"
              for t, text in secs if t]
    return "\n\n".join(head + body) + "\n" + "\n".join(table)
