"""Command line: gamai-preflight scan-text | scan-log | check."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from . import core

EXIT = {"allow": 0, "review": 1, "block": 1, "unknown": 2}


def _emit(obj: Dict[str, Any], indent: Optional[int] = 2) -> None:
    print(json.dumps(obj, indent=indent, ensure_ascii=False, sort_keys=False))


def scan_text_cmd(args) -> int:
    report = core.scan_text(args.text, embed_url=args.embed, tool=args.tool)
    payload = {
        "check": "text",
        "verdict": report["verdict"],
        "injection": report["injection"],
        "reason": report["reason"],
        "guard": report,
    }
    _emit(payload, indent=args.json_indent)
    return EXIT.get(report["verdict"], 2)


def scan_log_cmd(args) -> int:
    report = core.scan_log(args.log, window=args.window, now=args.now,
                           fmt=args.format, registry=args.registry)
    _emit(report, indent=args.json_indent)
    return EXIT.get(report["verdict"], 2)


def check_cmd(args) -> int:
    if args.text is None and args.log is None:
        _emit({"verdict": "unknown",
               "reason": "pass --text and/or --log", "evidence": []}, indent=args.json_indent)
        return 2
    report = core.check(text=args.text, log=args.log, embed_url=args.embed,
                        window=args.window, now=args.now, fmt=args.format,
                        registry=args.registry)
    _emit(report, indent=args.json_indent)
    return EXIT.get(report["verdict"], 2)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="gamai-preflight",
        description="One preflight gate for agent ingress: prompt-injection text "
                    "check (gamai-guard) plus agent-like client check (gamai-tripwire).",
        epilog="exit codes: 0 allow, 1 review/block, 2 unknown or usage error")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--compact", action="store_true", help="single-line JSON")
    ap.add_argument("--compact", action="store_true", help="single-line JSON")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("scan-text", parents=[common],
                       help="is this inbound text a prompt injection?")
    t.add_argument("text", help="the string to score (use - to read stdin)")
    t.add_argument("--embed", default=None, help="guard worker URL for the semantic layer")
    t.add_argument("--tool", default="answer", help="guard tool context, default answer")

    lg = sub.add_parser("scan-log", parents=[common],
                        help="does this access log show agent-like traffic?")
    lg.add_argument("log", help="access log path (.gz ok)")
    lg.add_argument("--window", type=int, default=600, help="seconds of traffic to judge")
    lg.add_argument("--now", default="file",
                    help="file (default), wall, or an epoch to anchor the window")
    lg.add_argument("--format", default="auto", help="auto, combined, json, ...")
    lg.add_argument("--registry", default=None, help="canary registry for planted-key hits")

    c = sub.add_parser("check", parents=[common], help="both checks, one verdict")
    c.add_argument("--text", default=None)
    c.add_argument("--log", default=None)
    c.add_argument("--embed", default=None)
    c.add_argument("--window", type=int, default=600)
    c.add_argument("--now", default="file")
    c.add_argument("--format", default="auto")
    c.add_argument("--registry", default=None)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    args.json_indent = None if args.compact else 2

    if getattr(args, "text", "") == "-" and args.cmd == "scan-text":
        args.text = sys.stdin.read()

    if args.cmd == "scan-text":
        return scan_text_cmd(args)
    if args.cmd == "scan-log":
        return scan_log_cmd(args)
    return check_cmd(args)


if __name__ == "__main__":
    raise SystemExit(main())
