"""Check that the docs still match the code; the Docs workflow runs this before building the site.

    python docs/check/check_docs.py           # check, and say what does not match
    python docs/check/check_docs.py --write   # also rewrite the generated example blocks

It checks that:
- every trigger the code can raise has an entry on the triggers page and in the README, and
  neither names a trigger the code no longer has;
- every built-in assumption has an entry on the assumptions page and in the README, and the
  other way round;
- every action input in action.yml is in the inputs tables on the guides page and in the
  README, and the other way round;
- the evidence report page lists every field, disposition, cohort and claim outcome the code
  produces, and no other;
- every test named in the docs or the README exists;
- every `luisdza/recheck-ignores@` reference in the README, the examples and the docs names the
  newest release in CHANGELOG.md, so a release cannot leave callers copying an older version;
- every block on the examples and evidence report pages marked <!-- generated: NAME --> is
  exactly what doc_examples.NAME produces from the code, and every generator is used.

Standard library only, like the action. Mermaid syntax is checked by mermaid.mjs.
"""

from __future__ import annotations

import ast
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.dont_write_bytecode = True  # keep __pycache__ out of the repository

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTENT = ROOT / "docs" / "content"
sys.path[:0] = [str(HERE), str(ROOT / "recheck")]

import doc_examples  # noqa: E402

import assumptions  # noqa: E402
import evidence  # noqa: E402
import issues  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterable

TRIGGER_SOURCES = ("analyse.py", "assumptions.py")
MARKER = re.compile(
    r"^<!-- generated: ([a-z0-9-]+) -->\n```[a-z]*\n(.*?)\n```$", re.MULTILINE | re.DOTALL
)
LOOSE_MARKER = re.compile(r"<!-- generated: ([^ ]*) -->")
TABLE_NAME = re.compile(r"^\| `([a-z0-9_-]+)` \|", re.MULTILINE)
HEADING_NAME = re.compile(r"^### ([a-z0-9_-]+)$", re.MULTILINE)
TEST_NAME = re.compile(r"\b(test_[a-z0-9_]+)\b(?!\.py)")
TEST_DEF = re.compile(r"^def (test_[a-z0-9_]+)\(", re.MULTILINE)
MIN_TRIGGERS = 10  # fewer found means the code changed shape and the search below is wrong


def read(path: Path) -> str:
    """A text file, with Windows line endings made plain."""
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def section(text: str, heading: str) -> str:
    """The part of a Markdown page under one heading, up to the next one at its level or above."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.find(f"\n{heading}\n")
    if start < 0:
        raise LookupError(f"no heading {heading!r}")
    rest = text[start + len(heading) + 2 :]
    end = re.search(rf"^#{{1,{level}}} ", rest, re.MULTILINE)
    return rest[: end.start()] if end else rest


def first_table(text: str) -> str:
    """The first Markdown table in some text: its run of lines that start with a pipe."""
    m = re.search(r"^\|.*(?:\n\|.*)*", text, re.MULTILINE)
    return m.group(0) if m else ""


def triggers_in_code() -> set[str]:
    """Every trigger name the code can raise, read from the source without running it.

    A trigger is raised as `d.triggers.append(("name", why))`, as `Check(..., "name")`, or as a
    value in a dict assigned to `trigger`.
    """
    found: set[str] = set()
    for name in TRIGGER_SOURCES:
        for node in ast.walk(ast.parse(read(ROOT / "recheck" / name))):
            found.update(_trigger_names(node))
    if len(found) < MIN_TRIGGERS:
        raise LookupError(f"found only {len(found)} triggers in the code; update triggers_in_code")
    return found


def _trigger_names(node: ast.AST) -> Iterable[str]:
    if isinstance(node, ast.Call):
        f = node.func
        if (
            isinstance(f, ast.Attribute)
            and f.attr == "append"
            and isinstance(f.value, ast.Attribute)
            and f.value.attr == "triggers"
            and node.args
            and isinstance(node.args[0], ast.Tuple)
        ):
            yield from _strings(node.args[0].elts[:1])
        if isinstance(f, ast.Name) and f.id == "Check":
            yield from _strings(node.args[3:4])
            yield from _strings(k.value for k in node.keywords if k.arg == "trigger")
    if (
        isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "trigger" for t in node.targets)
        and isinstance(node.value, ast.Dict)
    ):
        yield from _strings(node.value.values)


def _strings(nodes: Iterable[ast.AST | None]) -> Iterable[str]:
    for n in nodes:
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            yield n.value


def action_inputs() -> set[str]:
    """The input names in action.yml, read without a YAML parser."""
    text = read(ROOT / "action.yml")
    block = re.search(r"^inputs:\n(.*?)^\S", text, re.MULTILINE | re.DOTALL)
    if block is None:
        raise LookupError("action.yml has no inputs block")
    return set(re.findall(r"^  ([a-z0-9-]+):$", block.group(1), re.MULTILINE))


def compare(what: str, where: str, in_code: Iterable[str], in_docs: set[str]) -> list[str]:
    """A problem for each name only one side has."""
    code = set(in_code)
    return [f"{where}: no entry for the {what} {n}" for n in sorted(code - in_docs)] + [
        f"{where}: names the {what} {n}, which the code does not have"
        for n in sorted(in_docs - code)
    ]


def check_lists() -> list[str]:
    """Triggers, built-in assumptions and inputs, on each page that lists them.

    A page lists them as `### name` headings, or as the first column of the first table under
    the heading given.
    """
    readme = ROOT / "README.md"
    triggers_page = CONTENT / "decisions-and-triggers.md"
    assumptions_page = CONTENT / "assumptions.md"
    guides_page = CONTENT / "guides.md"
    triggers = triggers_in_code()
    builtins = set(assumptions.BUILTINS)
    inputs = action_inputs()
    old_names = set(issues.RENAMED)
    problems = [
        f"recheck/issues.py: {n} is renamed, but the code still raises it"
        for n in sorted(old_names & triggers)
    ]
    checks = [
        ("trigger", "the triggers page", triggers, triggers_page, "## Every trigger", HEADING_NAME),
        ("trigger", "README.md", triggers, readme, "## What asks for another look", TABLE_NAME),
        (
            "built-in assumption",
            "the assumptions page",
            builtins,
            assumptions_page,
            "## The built-in assumptions",
            HEADING_NAME,
        ),
        (
            "built-in assumption",
            "README.md",
            builtins,
            readme,
            "## Name what a decision assumes",
            TABLE_NAME,
        ),
        ("input", "the guides page", inputs, guides_page, "### Inputs", TABLE_NAME),
        ("input", "README.md", inputs, readme, "### Inputs", TABLE_NAME),
        *report_checks(),
    ]
    for what, where, in_code, page, heading, pattern in checks:
        try:
            part = section(read(page), heading)
            names = set(pattern.findall(first_table(part) if pattern is TABLE_NAME else part))
        except (LookupError, OSError) as e:
            problems.append(f"{where}: {e}")
            continue
        problems += compare(what, where, in_code, names)
    return problems


def report_checks() -> list[tuple[str, str, Iterable[str], Path, str, re.Pattern[str]]]:
    """What the evidence report page must list: what the code writes, and no more."""
    report = doc_examples.sample_report()
    claimed = next(r for r in report["decisions"] if r["claims"])
    page, where = CONTENT / "evidence-report.md", "the evidence report page"
    return [
        ("report field", where, set(report), page, "### Top-level fields", TABLE_NAME),
        ("decision field", where, set(claimed), page, "### Decision fields", TABLE_NAME),
        ("claim field", where, set(claimed["claims"][0]), page, "### Claim fields", TABLE_NAME),
        ("disposition", where, set(evidence.DISPOSITIONS), page, "## Dispositions", TABLE_NAME),
        ("cohort", where, set(evidence.COHORTS), page, "## Cohorts", TABLE_NAME),
        ("claim outcome", where, set(assumptions.OUTCOMES), page, "## Claim outcomes", TABLE_NAME),
    ]


RELEASE_HEADING = re.compile(r"^## (v\d+\.\d+\.\d+)\b", re.MULTILINE)
ACTION_REF = re.compile(r"luisdza/recheck-ignores@([^\s`'\")\]]+)")
HISTORY = ("design",)  # folders under docs/content that record past decisions, refs and all


def check_version_pins() -> list[str]:
    """Every reference to the action, outside the design history, names the newest release."""
    releases = RELEASE_HEADING.findall(read(ROOT / "CHANGELOG.md"))
    if not releases:
        return ["CHANGELOG.md: no `## vX.Y.Z` release heading"]
    newest = releases[0]
    pages = [
        ROOT / "README.md",
        *sorted((ROOT / "examples").glob("*.yml")),
        *(
            p
            for p in sorted(CONTENT.rglob("*.md"))
            if p.relative_to(CONTENT).parts[0] not in HISTORY
        ),
    ]
    return [
        f"{page.relative_to(ROOT).as_posix()}: uses luisdza/recheck-ignores@{ref}; "
        f"the newest release is {newest}"
        for page in pages
        for ref in ACTION_REF.findall(read(page))
        if ref != newest
    ]


def check_test_names() -> list[str]:
    """Every test the docs or the README name, against the tests that exist."""
    tests = {n for f in (ROOT / "tests").glob("test_*.py") for n in TEST_DEF.findall(read(f))}
    pages = [ROOT / "README.md", *sorted(CONTENT.rglob("*.md"))]
    return [
        f"{page.relative_to(ROOT).as_posix()}: names the test {name}, which does not exist"
        for page in pages
        for name in sorted(set(TEST_NAME.findall(read(page))) - tests)
    ]


GENERATED_ON = ("examples.md", "evidence-report.md")  # the pages with generated blocks


def check_examples(*, write: bool) -> list[str]:
    """Each generated block, on every page that has them, against what the code produces now."""
    problems: list[str] = []
    used: set[str] = set()
    for filename in GENERATED_ON:
        path = CONTENT / filename
        page = read(path)
        problems += [
            f"{filename}: marker {name!r} is not followed by a fenced block"
            for name in LOOSE_MARKER.findall(page)
            if name not in {m.group(1) for m in MARKER.finditer(page)}
        ]

        def replace(
            m: re.Match[str], filename: str = filename, problems: list[str] = problems
        ) -> str:
            name, shown = m.group(1), m.group(2)
            used.add(name)
            generate = doc_examples.BLOCKS.get(name)
            if generate is None:
                problems.append(f"{filename}: no generator for the block {name}")
                return m.group(0)
            expected = generate()
            if expected != shown:
                if not write:
                    problems.append(
                        f"{filename}: the block {name} differs from the code:\n"
                        f"{diff(shown, expected)}"
                    )
                return m.group(0).replace(shown, expected, 1)
            return m.group(0)

        updated = MARKER.sub(replace, page)
        if write and updated != page:
            path.write_text(updated, encoding="utf-8", newline="\n")
            print(f"{filename}: generated blocks rewritten")
    problems += [
        f"the generator {n} has no block on any page"
        for n in sorted(set(doc_examples.BLOCKS) - used)
    ]
    return problems


def diff(shown: str, expected: str) -> str:
    """The first lines that differ, shown on the page and expected from the code."""
    a, b = shown.split("\n"), expected.split("\n")
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else "(nothing)"
        y = b[i] if i < len(b) else "(nothing)"
        if x != y:
            return f"    line {i + 1} on the page: {x}\n    line {i + 1} from the code: {y}"
    return "    (only line endings differ)"


def main() -> int:
    """Run every check; print each problem; exit 1 if there is any."""
    write = "--write" in sys.argv[1:]
    problems = (
        check_lists() + check_version_pins() + check_test_names() + check_examples(write=write)
    )
    for p in problems:
        print(f"::error::{p}" if os.environ.get("GITHUB_ACTIONS") else p)
    if problems:
        print(f"{len(problems)} problem(s): the docs do not match the code.")
        return 1
    print("The docs match the code.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
