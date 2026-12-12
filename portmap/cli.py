"""portmap command line."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .demo import write_demo
from .diff import compare
from .models import CATEGORY_COLOUR
from .parsers import ParseError, load_scan
from .report import diff_to_html, to_html, to_markdown
from .ui import style

_CAT_COLOUR_TERM = {"remote-access": "red", "database": "magenta", "web": "blue", "mail": "green", "file-sharing": "yellow"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cmd_scan(args: argparse.Namespace) -> int:
    scan = load_scan(args.file, args.format)
    if not scan.hosts:
        print(style("No hosts with open ports were found in this file.", "yellow"))
    for h in scan.hosts:
        print(style(h.label, "bold"))
        for p in h.ports:
            print(f"  {p.key:<10} {p.service or '-':<14} {style(p.category, _CAT_COLOUR_TERM.get(p.category, 'grey'))}  {p.version}")
    if args.md:
        Path(args.md).write_text(to_markdown(scan, _now()), encoding="utf-8")
        print(f"\nMarkdown: {args.md}")
    if args.html:
        Path(args.html).write_text(to_html(scan, _now()), encoding="utf-8")
        print(f"HTML:     {args.html}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    before, after = load_scan(args.before, args.format), load_scan(args.after, args.format)
    d = compare(before, after)
    counts = d.summary()
    print(f"{before.label} -> {after.label}")
    print("  " + "   ".join(f"{counts[s]} {s}" for s in counts))
    for h in d.hosts:
        if h.status == "unchanged":
            continue
        bits = []
        if h.new_ports:
            bits.append(style(f"+{','.join(h.new_ports)}", "green"))
        if h.closed_ports:
            bits.append(style(f"-{','.join(h.closed_ports)}", "red"))
        print(f"  {h.status:<10} {h.address}  {' '.join(bits)}")
    if args.html:
        Path(args.html).write_text(diff_to_html(d, _now()), encoding="utf-8")
        print(f"\nHTML: {args.html}")
    return 1 if counts["new-host"] or any(h.new_ports for h in d.hosts) else 0


def cmd_demo(args: argparse.Namespace) -> int:
    out = Path(args.out)
    before, after = write_demo(out)
    print(f"Wrote 2 made-up Nmap XML files to {out}/ (nothing was scanned)\n")
    cmd_scan(argparse.Namespace(file=str(before), format=None, md=None, html=str(out / "before.html")))
    print()
    cmd_compare(argparse.Namespace(before=str(before), after=str(after), format=None, html=str(out / "diff.html")))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="portmap", description="Turn a scan into a visual host/port map, and show what changed between scans.")
    parser.add_argument("--version", action="version", version=f"portmap {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="show the port map for one scan file")
    p.add_argument("file")
    p.add_argument("--format", choices=["nmap", "csv", "json"], help="force a format (default: auto-detect)")
    p.add_argument("--md")
    p.add_argument("--html")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("compare", help="show what changed between two scans (oldest first)")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--format", choices=["nmap", "csv", "json"])
    p.add_argument("--html")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("demo", help="try it on made-up sample scans")
    p.add_argument("--out", default="portmap-demo")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ParseError as exc:
        print(style(f"Error: {exc}", "red"))
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
