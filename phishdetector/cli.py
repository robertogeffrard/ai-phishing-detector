"""Command-line interface.

Examples:
  python -m phishdetector examples/paypal_phish.eml
  python -m phishdetector examples/ --format markdown -o report.md
  cat message.eml | python -m phishdetector --offline

Exit code: 0 = nothing flagged, 2 = at least one email rated likely phishing.
"""

import argparse
import sys
from pathlib import Path

from .detector import analyze
from .report import RENDERERS


def _collect(paths):
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(x for x in p.rglob("*") if x.suffix.lower() in (".eml", ".txt") and x.is_file())
        else:
            yield p


def main(argv=None):
    ap = argparse.ArgumentParser(prog="phishdetector",
                                 description="Flag likely phishing emails and explain the red flags.")
    ap.add_argument("paths", nargs="*", help=".eml/.txt files or folders (omit to read one email from stdin)")
    ap.add_argument("--format", choices=RENDERERS, default="text")
    ap.add_argument("-o", "--output", help="write the report to a file")
    ap.add_argument("--offline", action="store_true", help="rule checks only, no AI call")
    args = ap.parse_args(argv)

    if args.paths:
        sources = [(str(p), p.read_text(encoding="utf-8", errors="replace")) for p in _collect(args.paths)]
    elif not sys.stdin.isatty():
        sources = [("stdin", sys.stdin.read())]
    else:
        ap.error("give one or more .eml files or folders, or pipe an email on stdin")
    if not sources:
        print("No .eml or .txt files found.", file=sys.stderr)
        return 1

    verdicts = []
    for i, (name, raw) in enumerate(sources, 1):
        print(f"Scanning {i}/{len(sources)}: {name}", file=sys.stderr)
        verdicts.append(analyze(raw, source_name=name, use_ai=not args.offline))

    if any(v.ai_note for v in verdicts):
        print("Note: AI analysis unavailable, so verdicts use rule checks only. "
              "Sign in with `ant auth login` or set ANTHROPIC_API_KEY to enable it.", file=sys.stderr)

    rendered = RENDERERS[args.format](verdicts)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(rendered)
    return 2 if any(v.verdict == "Likely phishing" for v in verdicts) else 0


if __name__ == "__main__":
    sys.exit(main())
