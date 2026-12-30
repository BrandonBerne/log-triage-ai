import argparse
import sys
import os
import asyncio
from datetime import datetime

from scrubber import Scrubber, generate_key
from parser import LogParser
from llm_client import LLMClient
from reporter import Reporter
from db import Database


def main():
    parser = argparse.ArgumentParser(description="Log Triage CLI")
    parser.add_argument("--stdin", action="store_true", help="Read logs from stdin")
    parser.add_argument("--file", type=str, help="Read logs from a file")
    parser.add_argument("--dry-run", action="store_true", help="Do not save to DB or call LLM")
    parser.add_argument("--output", type=str, help="Output report to a file instead of stdout")
    parser.add_argument("--source", type=str, default="cli", help="Source name for the log")
    parser.add_argument("--mode", choices=("mask", "pseudo"), default="mask", help="Redaction mode: mask or pseudo")
    parser.add_argument("--keep-private-ips", action="store_true", help="Leave RFC 1918 private IPs unredacted")
    parser.add_argument("--key-env", default="LOG_TRIAGE_KEY", help="Env var holding a 64-hex-char HMAC key")
    parser.add_argument("--show-scrub-report", action="store_true", help="Print per-rule redaction counts to stderr")

    args = parser.parse_args()

    # Load configuration
    db_path = os.getenv("DATABASE_URL", "sqlite:///./triage_history.db")
    db = Database(db_path)
    hmac_key = (os.getenv(args.key_env) or generate_key()) if args.mode == "pseudo" else None
    scrubber = Scrubber(key=hmac_key, mode=args.mode, keep_private_ips=args.keep_private_ips)
    log_parser = LogParser()
    llm_client = LLMClient()

    # Read input
    lines = []
    if args.stdin:
        lines = sys.stdin.readlines()
    elif args.file:
        with open(args.file, 'r') as f:
            lines = f.readlines()
    else:
        print("Error: No input source provided (--stdin or --file)")
        sys.exit(1)

    if not lines:
        print("No logs to process.")
        return

    # 1. Scrub PII (full text so multiline PEM blocks are caught)
    scrubbed_text, scrub_report = scrubber.scrub_with_report("".join(lines))
    scrubbed_lines = scrubbed_text.splitlines(keepends=True)

    if args.show_scrub_report:
        print(f"[scrub] total={scrub_report['total']} counts={scrub_report['counts']}", file=sys.stderr)

    # 2. Parse and Group Errors
    counts = log_parser.group_errors(scrubbed_lines)

    if not counts:
        print("No error signatures found.")
        return

    print(f"Found {len(counts)} unique error signatures.")

    for (signature, level, component), count in counts.items():
        print(f"[{level}] {component}: {signature} (occurs {count} times)")

        if args.dry_run:
            continue

        # 3. Get Analysis from LLM
        context_snippet = f"Log entry that triggered this: {scrubbed_lines[0]}" # Simplification for MVP
        print(f"Requesting analysis for: {signature}...")
        analysis = asyncio.run(llm_client.get_analysis(f"Analyze this log error: {signature}\nContext: {context_snippet}"))

        # 4. Generate Report
        reporter = Reporter(signature, context_snippet)
        report_md = reporter.generate_markdown(analysis)

        # 5. Save to DB
        db.save_triage(signature, context_strip(context_snippet), analysis, args.source)

        # 6. Output
        if args.output:
            with open(args.output, 'w') as f:
                f.write(report_md)
        else:
            print("\n--- Report ---")
            print(report_md)

def context_strip(text):
    return text.strip()

if __name__ == "__main__":
    main()
