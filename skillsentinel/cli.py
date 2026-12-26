from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import scan, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="skillsentinel", description="Static quality and safety audit for Agent Skills.")
    parser.add_argument("--version", action="version", version=f"skillsentinel {__version__}")
    parser.add_argument("path", nargs="?", default=".", help="directory containing SKILL.md (default: .)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--strict", action="store_true", help="exit 1 if there are warnings as well as errors")
    parser.add_argument("--out", help="write the Markdown report to a file")
    args = parser.parse_args(argv)
    report = scan(args.path)
    markdown = to_markdown(report)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown, encoding="utf-8", newline="\n")
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    elif args.out:
        print(f"SkillSentinel: grade {report.grade} ({report.score}/100), {report.errors} errors, {report.warnings} warnings. Wrote {args.out}")
    else:
        print(markdown, end="")
    bad = report.errors > 0 or (args.strict and report.warnings > 0)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())

