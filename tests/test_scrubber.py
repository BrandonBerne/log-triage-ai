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


def test_cloud_keys_jwt_and_pem():
    scrubber = Scrubber(key=generate_key(), mode="pseudo")
    sample = (
        "aws_key=AKIAIOSFODNN7EXAMPLE\n"
        "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
    )
    cleaned, report = scrubber.scrub_with_report(sample)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in cleaned
    assert "MIIEowIBAAKCAQEA" not in cleaned
    assert report["counts"]["secrets"] == 3


def test_session_cookies():
    scrubber = Scrubber(key=generate_key(), mode="pseudo")
    sample = "Cookie: session=abc123; theme=dark\nJSESSIONID=9F8E7D6C5B4A"
    cleaned, report = scrubber.scrub_with_report(sample)
    assert "abc123" not in cleaned
    assert "9F8E7D6C5B4A" not in cleaned
    assert report["counts"]["session_cookies"] == 2


def test_ipv6_mapped_and_ptr_bypass():
    scrubber = Scrubber(key=generate_key(), mode="pseudo", keep_private_ips=True)
    sample = (
        "mapped=::ffff:10.0.0.5 "
        "ptr_priv=1.2.168.192.in-addr.arpa "
        "ptr_pub=42.113.0.203.in-addr.arpa "
        "ipv6=2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    )
    cleaned, report = scrubber.scrub_with_report(sample)
    assert "::ffff:10.0.0.5" in cleaned
    assert "1.2.168.192.in-addr.arpa" in cleaned
    assert "42.113.0.203.in-addr.arpa" not in cleaned
    assert "2001:0db8:85a3:0000:0000:8a2e:0370:7334" not in cleaned
    assert report["counts"]["ips"] >= 2
