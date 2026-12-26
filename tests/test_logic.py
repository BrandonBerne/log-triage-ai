import pytest
from scrubber import Scrubber
from parser import LogParser

def test_scrubber():
    scrubber = Scrubber()
    text = "User logged in with email user@example.com and api_key: abc-123-def"
    scrubbed = scrubber.scrub(text)
    assert "user@example.com" not in scrubbed
    assert "abc-123-def" not in scrubbed
    assert "[REDACTED]" in scrubbed

def test_parser():
    parser = LogParser()
    line = "[2023-10-27 10:00:00] ERROR [auth] Failed login for user 123"
    parsed = parser.parse_line(line)
    assert parsed is not None
    assert parsed['level'] == 'ERROR'
    assert parsed['component'] == 'auth'
    assert parsed['message'] == 'Failed login for user 123'

def test_parser_invalid():
    parser = LogParser()
    line = "Invalid log line"
    assert parser.parse_line(line) is None

def test_group_errors():
    parser = LogParser()
    lines = [
        "[2023-10-27 10:00:00] ERROR [auth] Failed login for user 123",
        "[2023-10_27 10:00:01] ERROR [auth] Failed login for user 456"
    ]
    counts = parser.group_errors(lines)
    # The signature should be stripped of numbers
    sig = "<NUM>" # Based on the parser implementation logic
    assert any("<NUM>" in sig for sig, level, comp in counts.keys())
