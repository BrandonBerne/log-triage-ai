import re
from collections import Counter

class LogParser:
    def __init__(self):
        # Simple pattern for log lines: [TIMESTAMP] LEVEL [COMPONENT] MESSAGE
        self.log_pattern = re.compile(r'^\[(?P<timestamp>.*?)\]\s+(?P<level>\w+)\s+\[(?P<component>.*?)\]\s+(?P<message>.*)$')

    def parse_line(self, line: str):
        match = self.log_pattern.match(line)
        if match:
            return match.groupdict()
        return None

    def group_errors(self, lines: list[str]):
        """
        Groups similar error messages by stripping variable parts (like IDs or hex)
        to find repeated error signatures.
        """
        parsed_lines = []
        for line in lines:
            parsed = self.parse_line(line)
            if parsed:
                parsed_lines.append(parsed)

        # Deduplication logic: group by message pattern
        signatures = []
        for entry in parsed_lines:
            if entry['level'] in ['ERROR', 'CRITICAL']:
                # Simplify message by removing hex/numbers to find common patterns
                sig = re.sub(r'0x[a-fA-F0-9]+', '<HEX>', entry['message'])
                sig = re\.sub(r'\d+', '<NUM>', sig)
                signatures.append((sig, entry['level'], entry['component']))

        counts = Counter(signatures)
        return counts

if __name__ == "__main__":
    parser = LogParser()
    sample_log = "[2023-10-27 10:00:00] ERROR [auth] Failed login for user 123\n[2023-10-27 10:00:01] ERROR [auth] Failed login for user 456"
    print(f"Parsed: {parser.parse_line('[2023-10-27 10:00:00] ERROR [auth] Failed login')}")
    print(f"Counts: {parser.group_errors(sample_log.splitlines())}")
