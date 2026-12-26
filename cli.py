import argparse
import sys
import os
import asyncio
from datetime import datetime

from scrubber import Scrubber
from parser import LogParser
from llm_client import LLMClient
from reporter import Reporter
from db import Database
from dotenv import load_dotenv

load_dotenv()

def main():
    parser = argparse.ArgumentParser(description="Log Triage CLI")
    parser.add_argument("--stdin", action="store_true", help="Read logs from stdin")
    parser.add_argument("--file", type=str, help="Read logs from a file")
    parser.add_argument("--dry-run", action="store_true", help="Do not save to DB or call LLM")
    parser.add_argument("--output", type=str, help="Output report to a file instead of stdout")
    parser.add_argument("--source", type=str, default="cli", help="Source name for the log")

    args = parser.parse_args()

    # Load configuration
    db_path = os.getenv("DATABASE_URL", "sqlite:///./triage_history.db")
    db = Database(db_path)
    scrubber = Scrubber()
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

    # 1. Scrub PII
    scrubbed_lines = [scrubber.scrub(line) for line in lines]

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
        context_snippet = f"Log entry that triggered this: {lines[0]}" # Simplification for MVP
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
