import argparse
import asyncio
import os
from pathlib import Path
import sys

from db import Database
from llm_client import LLMClient
from parser import LogParser
from reporter import Reporter
from scrubber import Scrubber


def _write_output(path_str: str, content: str, force: bool = False) -> None:
    out_path = Path(path_str).expanduser().resolve()
    if out_path.is_symlink() or (out_path.exists() and not force):
        sys.exit(f"Refusing to overwrite existing file '{out_path}'. Pass --force to overwrite.")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(out_path), flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)


def context_strip(text: str) -> str:
    return text.strip()


def main():
    parser = argparse.ArgumentParser(description="Log Triage CLI")
    parser.add_argument("--stdin", action="store_true", help="Read logs from stdin")
    parser.add_argument("--file", type=str, help="Read logs from a file")
    parser.add_argument("--dry-run", action="store_true", help="Do not save to DB or call LLM")
    parser.add_argument("--output", type=str, help="Output report to a file instead of stdout")
    parser.add_argument("--force", action="store_true", help="Allow overwriting --output file")
    parser.add_argument("--source", type=str, default="cli", help="Source name for the log")

    args = parser.parse_args()

    db_path = os.getenv("DATABASE_URL", "sqlite:///./triage_history.db")
    db = Database(db_path)
    scrubber = Scrubber()
    log_parser = LogParser()
    llm_client = LLMClient()

    lines = []
    if args.stdin:
        lines = sys.stdin.readlines()
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    else:
        print("Error: No input source provided (--stdin or --file)")
        sys.exit(1)

    if not lines:
        print("No logs to process.")
        return

    scrubbed_lines = [scrubber.scrub(line) for line in lines]
    counts = log_parser.group_errors(scrubbed_lines)

    if not counts:
        print("No error signatures found.")
        return

    print(f"Found {len(counts)} unique error signatures.")

    for (signature, level, component), count in counts.items():
        print(f"[{level}] {component}: {signature} (occurs {count} times)")

        if args.dry_run:
            continue

        context_snippet = scrubber.scrub(f"Log entry that triggered this: {scrubbed_lines[0]}")
        print(f"Requesting analysis for: {signature}...")
        analysis = asyncio.run(
            llm_client.get_analysis(
                f"Analyze this log error: {signature}\nContext: {context_snippet}"
            )
        )

        reporter = Reporter(signature, context_snippet)
        report_md = reporter.generate_markdown(analysis)

        db.save_triage(signature, context_strip(context_snippet), analysis, args.source)

        if args.output:
            _write_output(args.output, report_md, force=args.force)
        else:
            print("\n--- Report ---")
            print(report_md)


if __name__ == "__main__":
    main()
