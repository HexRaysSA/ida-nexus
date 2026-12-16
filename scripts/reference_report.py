"""Compare reference() output between two checkouts and render a PR comment.

Usage:
    python scripts/reference_report.py --base BASE_DIR --head HEAD_DIR --out OUT_DIR

Each checkout's ida_nexus.reference runs in its own interpreter against the
same installed ida-domain, so differences come from ranking code only. Writes:

    OUT_DIR/comment.md      PR comment (summary table, per-query table, ranking diff)
    OUT_DIR/full-output.diff  unified diff of the complete reference() text
    OUT_DIR/{base,head}.json  raw outputs per query

The comment contains the literal {{ARTIFACT_URL}}, for CI to replace.
"""

import argparse
import difflib
import json
import re
import subprocess
import sys
from pathlib import Path

MARKER = "<!-- reference-ranking-report -->"
FIXTURE = Path("tests") / "fixtures" / "reference_queries.json"
# GitHub rejects comments over 65536 characters.
_MAX_COMMENT = 60_000

# Short queries outside the Flare-On fixture: these exercise result counts,
# examples and score cut-offs that long multi-task queries do not.
PROBE_QUERIES = [
    "list functions",
    "list strings",
    "decompile function",
    "rename function",
    "set comment",
    "get function at address",
    "create structure",
    "add enum",
    "basic blocks",
    "flow chart",
    "callers of function",
    "local variables",
    "apply type",
    "search bytes pattern",
    "patch bytes",
    "string references",
    "save database",
    "microcode",
    "decompiler hooks",
    "function chunks",
    "xrefs example",
    "Functions.get_all",
    "Database.open",
    "names",
    "demangle",
]

_LETTERS = {"API entries": "A", "Examples": "E", "Additional references": "R"}
_SECTION = re.compile(r"^(API entries|Examples|Additional references):\n\n")
_API_NAME = re.compile(r"^(?:method|class|function|module) ([\w.]+)")


def _dump(tree: Path, queries: list[str]) -> dict[str, str]:
    """Run in a child interpreter: import ida_nexus from tree and query it."""
    sys.path.insert(0, str(tree))
    import ida_nexus.reference as module

    origin = Path(module.__file__).resolve()
    if not origin.is_relative_to(tree.resolve()):
        raise SystemExit(f"imported {origin}, expected a module under {tree}")
    return {query: module.reference(query) for query in queries}


def _run_tree(tree: Path, queries: list[str]) -> dict[str, str]:
    completed = subprocess.run(
        [sys.executable, "-I", __file__, "--dump", str(tree)],
        input=json.dumps(queries),
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode:
        raise SystemExit(f"reference() failed in {tree}:\n{completed.stderr}")
    return json.loads(completed.stdout)


def _results(text: str) -> list[str]:
    """One line per result, in output order: section letter + its heading."""
    body = text.split("\n\n", 2)[-1] if "Query:" in text else text
    results = []
    section = None
    for block in re.split(
        r"\n\n---\n\n|\n\n(?=(?:API entries|Examples|Additional references):\n\n)", body
    ):
        match = _SECTION.match(block)
        if match:
            section = match[1]
            block = block[match.end() :]
        if section is None:
            continue
        # Skip decorator lines so properties show their method heading.
        heading = next(
            (line for line in block.splitlines() if line and not line.startswith("@")),
            "",
        )
        results.append(f"{_LETTERS[section]} {_short(heading)}")
    return results


def _short(heading: str) -> str:
    """Qualified name for API entries and examples, without signatures."""
    if match := _API_NAME.match(heading):
        return match[1].removeprefix("ida_domain.")
    if match := re.match(r"Example: (\S+)", heading):
        return match[1]
    # Free text from plugin documents: no backticks, which would end the
    # inline code spans and the diff fence in the comment.
    return heading[:120].replace("`", "'")


def _api_names(results: list[str]) -> list[str]:
    # Fixture targets are fully qualified.
    return [f"ida_domain.{line[2:]}" for line in results if line.startswith("A ")]


def _stats(outputs: dict[str, str], cases: list[dict]) -> dict:
    per_query = {q: _results(text) for q, text in outputs.items()}
    top5 = top20 = 0
    for case in cases:
        names = _api_names(per_query[case["query"]])
        for limit in (5, 20):
            covered = sum(
                bool(set(group) & set(names[:limit])) for group in case["target_groups"]
            )
            if limit == 5:
                top5 += covered
            else:
                top20 += covered
    counts = [len(r) for r in per_query.values()]
    return {
        "results": per_query,
        "top5": top5,
        "top20": top20,
        "with_example": sum(
            any(line.startswith("E ") for line in r) for r in per_query.values()
        ),
        "average": sum(counts) / len(counts),
        "sparse": sum(c <= 3 for c in counts),
    }


def _delta(base: float, head: float, fmt: str = "{:+d}") -> str:
    diff = head - base
    return "" if diff == 0 else fmt.format(diff)


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _render(
    base: dict,
    head: dict,
    base_out: dict[str, str],
    head_out: dict[str, str],
    cases: list[dict],
    queries: list[str],
    labels: tuple[str, str],
) -> str:
    groups = sum(len(case["target_groups"]) for case in cases)
    changed = [q for q in queries if base_out[q] != head_out[q]]
    reordered = [q for q in queries if base["results"][q] != head["results"][q]]
    n = len(queries)
    lines = [
        MARKER,
        f"### `reference()` before/after: `{labels[0]}` → `{labels[1]}`",
        "",
        "| | base | head | Δ |",
        "|---|---:|---:|---:|",
        f"| Fixture tasks found in top 5 | {base['top5']}/{groups} | {head['top5']}/{groups} | {_delta(base['top5'], head['top5'])} |",
        f"| Fixture tasks found in top 20 | {base['top20']}/{groups} | {head['top20']}/{groups} | {_delta(base['top20'], head['top20'])} |",
        f"| Queries showing an example | {base['with_example']}/{n} | {head['with_example']}/{n} | {_delta(base['with_example'], head['with_example'])} |",
        f"| Avg results per query | {base['average']:.1f} | {head['average']:.1f} | {_delta(round(base['average'], 1), round(head['average'], 1), '{:+.1f}')} |",
        f"| Queries with ≤ 3 results | {base['sparse']}/{n} | {head['sparse']}/{n} | {_delta(base['sparse'], head['sparse'])} |",
        "",
        (
            f"**Fixture tasks:** the {len(cases)} Flare-On transcript queries in "
            f"`{FIXTURE.as_posix()}` ask for {groups} tasks in total "
            "(e.g. list functions, decompile). A task counts as found if one of its "
            "accepted API names is in the top 5 / top 20 results. "
            f"The other rows count all {n} queries: the {len(cases)} fixture queries "
            f"plus {n - len(cases)} short probes."
        ),
        "",
        (
            f"Result lists changed for **{len(reordered)}/{n}** queries; "
            f"full text changed for {len(changed)}/{n}. "
            "Both sides use the same installed ida-domain and no plugin documents."
        ),
    ]
    if not changed:
        lines += ["", "No change in `reference()` output."]
        return "\n".join(lines) + "\n"

    footer = "Lines are `A` API entry, `E` example, `R` additional reference. "
    footer += "Full output diff: [artifact]({{ARTIFACT_URL}}).\n"
    if not reordered:
        lines += ["", "Only the text changed, not which results appear or their order."]
        return "\n".join(lines) + "\n\n" + footer

    def top(r: list[str]) -> str:
        return f"`{_cell(r[0])}`" if r else "—"

    def counts(r: list[str]) -> str:
        return f"{len(r)} / {sum(line.startswith('E ') for line in r)}"

    rows = [
        f"| {_cell(q)} | {top(base['results'][q])} | {top(head['results'][q])} "
        f"| {counts(base['results'][q])} | {counts(head['results'][q])} |"
        for q in reordered
    ]
    diff: list[str] = []
    for q in reordered:
        diff += difflib.unified_diff(
            base["results"][q],
            head["results"][q],
            f"base: {q}",
            f"head: {q}",
            lineterm="",
            n=2,
        )

    # Spend the comment budget on the summary first, then the per-query
    # table, then the diff. Anything cut is still in the artifact.
    budget = _MAX_COMMENT - len("\n".join(lines)) - len(footer) - 400
    table = [
        "| query | base #1 | head #1 | base n / ex | head n / ex |",
        "|---|---|---|---:|---:|",
    ]
    for row in rows:
        if len(row) + 1 > budget:
            table.append(
                f"| … {len(reordered) - len(table) + 2} more in the artifact | | | | |"
            )
            break
        table.append(row)
        budget -= len(row) + 1
    lines += [
        "",
        "<details><summary>Per-query summary</summary>",
        "",
        *table,
        "",
        "</details>",
    ]
    body = "\n".join(diff)
    if len(body) > budget:
        body = (
            body[: max(budget, 0)].rpartition("\n")[0] + "\n… (truncated, see artifact)"
        )
    lines += [
        "",
        "<details><summary>Ranking diff</summary>",
        "",
        "```diff",
        body,
        "```",
        "",
        "</details>",
    ]
    return "\n".join(lines) + "\n\n" + footer


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dump", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--head", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--base-label", default="base")
    parser.add_argument("--head-label", default="head")
    args = parser.parse_args()

    if args.dump is not None:
        json.dump(_dump(args.dump, json.load(sys.stdin)), sys.stdout)
        return 0
    if not (args.base and args.head and args.out):
        parser.error("--base, --head and --out are required")

    # The fixture is input data: read it from head so both sides answer the
    # same questions, even if the PR adds cases.
    cases = json.loads((args.head / FIXTURE).read_text(encoding="utf-8"))
    queries = list(dict.fromkeys([case["query"] for case in cases] + PROBE_QUERIES))
    base_out = _run_tree(args.base, queries)
    head_out = _run_tree(args.head, queries)

    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in (("base", base_out), ("head", head_out)):
        (args.out / f"{name}.json").write_text(
            json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8"
        )
    full = []
    for q in queries:
        full += difflib.unified_diff(
            base_out[q].splitlines(),
            head_out[q].splitlines(),
            f"base: {q}",
            f"head: {q}",
            lineterm="",
        )
    (args.out / "full-output.diff").write_text("\n".join(full) + "\n", encoding="utf-8")

    base, head = _stats(base_out, cases), _stats(head_out, cases)
    comment = _render(
        base,
        head,
        base_out,
        head_out,
        cases,
        queries,
        (args.base_label, args.head_label),
    )
    (args.out / "comment.md").write_text(comment, encoding="utf-8")
    print(comment)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
