import re

class Scrubber:
    def __init__(self, patterns=None):
        # Default patterns for common secrets and PII
        self.patterns = patterns or [
            r'(?i)api[_-]?key[:\s]+[a-z0-9\-]+',
            r'(?i)password[:\s]+[^\s]+',
            r'(?i)secret[:\s]+[a-z0-9\-]+',
            r'(?i)(?:db_user|user(?:name)?|pass(?:word)?|pwd):[^\s@]+',  # user:pass / credential pairs
            r'\b\d{4}-\d{4}-\d{4}-\d{4}\b',  # Credit Card-ish
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # Email
        ]

    def scrub(self, text: str) -> str:
        scrubbed_text = text
        for pattern in self.patterns:
            scrubbed_text = re.sub(pattern, "[REDACTED]", scrubbed_text)
        return scrubbed_text

if __name__ == "__main__":
    # Quick test
    scrubber = Scrubber()
    test_log = "User logged in with email user@example.com and api_key: abc-123-def"
    print(f"Original: {test_log}")
    print(f"Scrubbed: {scrubber.scrub(test_log)}")
