import json
from scrubber import Scrubber, generate_key


def test_mask_mode_backward_compatibility():
    scrubber = Scrubber(mode="mask")
    result = scrubber.scrub("User logged in with email user@example.com and api_key: abc-123-def")
    assert "user@example.com" not in result
    assert "abc-123-def" not in result
    assert "[REDACTED]" in result


def test_user_pass_credential_pairs():
    scrubber = Scrubber(mode="mask")
    result = scrubber.scrub("connect failed db_user:supersecretpass user:admin pass:hunter2")
    assert "supersecretpass" not in result
    assert "hunter2" not in result
    assert result.count("[REDACTED]") >= 2


def test_hmac_pseudonymization_is_stable():
    scrubber = Scrubber(key=generate_key(), mode="pseudo")
    cleaned, report = scrubber.scrub_with_report(
        "attempt 1 from 203.0.113.42 by alice@example.com\n"
        "attempt 2 from 203.0.113.42 by bob@example.com\n"
    )
    lines = cleaned.strip().splitlines()
    ip1 = [t for t in lines[0].split() if t.startswith("[IP_")][0]
    ip2 = [t for t in lines[1].split() if t.startswith("[IP_")][0]
    assert ip1 == ip2
    assert report["counts"]["ips"] == 2
    assert report["counts"]["users"] == 2


def test_keep_private_ips():
    scrubber = Scrubber(key=generate_key(), mode="pseudo", keep_private_ips=True)
    cleaned = scrubber.scrub("pod 10.244.1.15 reached internal 192.168.1.10 and external 198.51.100.7")
    assert "10.244.1.15" in cleaned
    assert "192.168.1.10" in cleaned
    assert "198.51.100.7" not in cleaned


def test_luhn_validator_avoids_false_positives():
    scrubber = Scrubber(key=generate_key(), mode="pseudo")
    cleaned, report = scrubber.scrub_with_report("card=4111-1111-1111-1111 request_id=4111-1111-1111-1112")
    assert "4111-1111-1111-1111" not in cleaned
    assert "4111-1111-1111-1112" in cleaned
    assert report["counts"].get("payment_info") == 1


def test_priority_never_and_always_redact():
    scrubber = Scrubber(
        key=generate_key(), mode="pseudo",
        never_redact=["198.51.100.99", "TICKET-000"],
        always_redact=["acme-internal-cluster"],
        always_redact_patterns=[r"TICKET-\d+"],
    )
    cleaned, report = scrubber.scrub_with_report("node acme-internal-cluster hit 198.51.100.99 for TICKET-123 and TICKET-000")
    assert "acme-internal-cluster" not in cleaned
    assert "TICKET-123" not in cleaned
    assert "198.51.100.99" in cleaned
    assert "TICKET-000" in cleaned
    assert report["counts"]["custom"] == 2


def test_ecs_aware_json_handling():
    scrubber = Scrubber(key=generate_key(), mode="pseudo", keep_private_ips=True)
    record = {
        "event": {"action": "logon", "duration_ms": 42},
        "process": {"name": "sshd"},
        "user": {"name": "alice"},
        "winlog": {"subject_user": "SYSTEM"},
        "source": {"ip": "203.0.113.10"},
        "destination": {"ip": "10.0.0.5"},
    }
    cleaned, report = scrubber.scrub_with_report(json.dumps(record))
    parsed = json.loads(cleaned)
    assert parsed["event"]["action"] == "logon"
    assert parsed["process"]["name"] == "sshd"
    assert parsed["winlog"]["subject_user"] == "SYSTEM"
    assert parsed["destination"]["ip"] == "10.0.0.5"
    assert parsed["user"]["name"].startswith("[USER_")
    assert parsed["source"]["ip"].startswith("[IP_")
    assert report["counts"]["users"] == 1
    assert report["counts"]["ips"] == 1
