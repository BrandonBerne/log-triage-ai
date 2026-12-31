import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


def _luhn_valid(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    for idx, d in enumerate(digits[::-1]):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _iban_mod97_valid(value: str) -> bool:
    cleaned = re.sub(r"[\s-]", "", value).upper()
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned[:2].isalpha():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

def _is_private_ip(value: str) -> bool:
    candidate = value.strip()
    if candidate.lower().endswith(".in-addr.arpa"):
        octets = candidate.lower().replace(".in-addr.arpa", "").split(".")
        if len(octets) == 4 and all(o.isdigit() for o in octets):
            candidate = ".".join(reversed(octets))
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    if ":" in candidate and candidate.count(":") == 1:
        candidate = candidate.split(":", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(candidate)
        if ip_obj.is_loopback:
            return True
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return any(ip_obj in net for net in _RFC1918)
        return ip_obj in ipaddress.ip_network("fc00::/7") or ip_obj.is_link_local
    except ValueError:
        return False


_SAFE_KEY_SUFFIXES = (".keyword", ".text", ".raw")
_NON_SENSITIVE_SUFFIXES = ("_count", "_age", "_time", "_bytes", "_ms", "_ns")
_NON_SENSITIVE_EXACT = {"hostosname", "processname", "processparentname", "dllname", "filename"}
_WINDOWS_SYSTEM_PRINCIPALS = {"SYSTEM", "NT AUTHORITY", "LOCAL SERVICE", "NETWORK SERVICE", "S-1-5-18", "S-1-5-19", "S-1-5-20"}
_JSON_KEY_RULE_MAP = {
    "user": "users", "username": "users", "usereffectivename": "users", "useremail": "users", "email": "users",
    "sourceip": "ips", "destinationip": "ips", "clientip": "ips", "serverip": "ips", "hostip": "ips", "ip": "ips",
    "hostname": "hosts", "agentname": "hosts", "dnsquestionname": "hosts",
    "password": "secrets", "apikey": "secrets", "token": "secrets", "secret": "secrets", "authorization": "secrets",
}


def _normalize_key(key: str) -> str:
    lowered = key.lower()
    for suffix in _SAFE_KEY_SUFFIXES:
        if lowered.endswith(suffix):
            lowered = lowered[: -len(suffix)]
            break
    return re.sub(r"[-_.\s]", "", lowered)


def _classify_json_key(key: str, parent_key: str = "") -> Optional[str]:
    full = f"{parent_key}.{key}".lower() if parent_key else key.lower()
    if full.startswith("event.") or any(full.endswith(s) for s in _NON_SENSITIVE_SUFFIXES):
        return None
    norm, norm_full = _normalize_key(key), _normalize_key(full)
    if norm_full in _NON_SENSITIVE_EXACT or norm in _NON_SENSITIVE_EXACT:
        return None
    return _JSON_KEY_RULE_MAP.get(norm_full) or _JSON_KEY_RULE_MAP.get(norm)


class Rule:
    def __init__(self, rule_id: str, token_prefix: str, patterns: List[str], validator: Optional[Callable[[str], bool]] = None):
        self.rule_id = rule_id
        self.token_prefix = token_prefix
        self.compiled = [re.compile(p) for p in patterns]
        self.validator = validator


def generate_key() -> str:
    return secrets.token_hex(32)


class Scrubber:
    def __init__(
        self,
        patterns: Optional[List[str]] = None,
        key: Optional[str] = None,
        mode: str = "mask",
        keep_private_ips: bool = False,
        json_mode: str = "auto",
        never_redact: Optional[Iterable[str]] = None,
        always_redact: Optional[Iterable[str]] = None,
        always_redact_patterns: Optional[Iterable[str]] = None,
        token_len: int = 8,
    ):
        self.key_bytes = bytes.fromhex(key) if key else bytes.fromhex(generate_key())
        self.mode = mode
        self.keep_private_ips = keep_private_ips
        self.json_mode = json_mode
        self.token_len = token_len
        self.never_redact = set(never_redact or [])
        self.always_redact = set(always_redact or [])
        self.always_redact_patterns = [re.compile(p) for p in (always_redact_patterns or [])]
        if patterns is not None:
            self.rules = [Rule("custom", "REDACTED", patterns)]
        else:
            self.rules = [
                Rule("secrets", "SECRET", [
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                    r"(?i)bearer\s+[a-z0-9._\-]{8,}",
                    r"(?i)api[_-]?key[:=\s]+[a-z0-9\-_]+",
                    r"(?i)password[:=\s]+[^\s,;\"']+",
                    r"(?i)secret[:=\s]+[a-z0-9\-_]+",
                    r"(?i)(?:db_user|user(?:name)?|pass(?:word)?|pwd):[^\s@,;]+",
                ]),
                Rule("session_cookies", "COOKIE", [
                    r"(?i)\b(?:set-cookie|cookie):\s*[^\r\n]+",
                    r"(?i)\b(?:JSESSIONID|PHPSESSID|connect\.sid)=[^\s;,]+",
                ]),
                Rule("payment_info", "CARD", [r"\b(?:\d{4}[-\s]?){3}\d{4}\b"], validator=_luhn_valid),
                Rule("iban", "IBAN", [r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"], validator=_iban_mod97_valid),
                Rule("users", "EMAIL", [r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"]),
                Rule("ips", "IP", [
                    r"\b(?:\d{1,3}\.){3}\d{1,3}\.in-addr\.arpa\b",
                    r"(?i)::ffff:(?:\d{1,3}\.){3}\d{1,3}\b",
                    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b",
                    r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b(?!\.in-addr\.arpa)",
                ]),
                Rule("paths", "PATH", [r"(?:/home/|C:\\Users\\)[A-Za-z0-9._-]+"]),
            ]

    def _token_for(self, rule_id: str, prefix: str, value: str) -> str:
        if self.mode == "mask":
            return "[REDACTED]"
        digest = hmac.new(self.key_bytes, f"{rule_id}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[: self.token_len]
        return f"[{prefix}_{digest}]"

    def _should_skip(self, rule_id: str, value: str) -> bool:
        if value in self.never_redact or value.upper() in _WINDOWS_SYSTEM_PRINCIPALS:
            return True
        if rule_id == "ips" and self.keep_private_ips and _is_private_ip(value):
            return True
        return False

    def _record(self, report: Dict[str, Any], rule_id: str) -> None:
        report["counts"][rule_id] = report["counts"].get(rule_id, 0) + 1
        report["total"] += 1

    def _scrub_plain(self, text: str, report: Dict[str, Any]) -> str:
        out = text
        for literal in self.always_redact:
            if literal and literal in out and literal not in self.never_redact:
                token = self._token_for("custom", "CUSTOM", literal)
                occurrences = out.count(literal)
                out = out.replace(literal, token)
                for _ in range(occurrences):
                    self._record(report, "custom")
        for pat in self.always_redact_patterns:
            def _custom_repl(m: re.Match) -> str:
                val = m.group(0)
                if val in self.never_redact:
                    return val
                self._record(report, "custom")
                return self._token_for("custom", "CUSTOM", val)
            out = pat.sub(_custom_repl, out)
        for rule in self.rules:
            for pat in rule.compiled:
                def _rule_repl(m: re.Match, r: Rule = rule) -> str:
                    val = m.group(0)
                    if self._should_skip(r.rule_id, val):
                        return val
                    if r.validator and not r.validator(val):
                        return val
                    self._record(report, r.rule_id)
                    return self._token_for(r.rule_id, r.token_prefix, val)
                out = pat.sub(_rule_repl, out)
        return out

    def _scrub_json_obj(self, obj: Any, report: Dict[str, Any], parent_key: str = "") -> Any:
        if isinstance(obj, dict):
            new_dict = {}
            for k, v in obj.items():
                rule_id = _classify_json_key(str(k), parent_key)
                if isinstance(v, (dict, list)):
                    new_dict[k] = self._scrub_json_obj(v, report, str(k))
                elif isinstance(v, str) and v not in ("", "-"):
                    if rule_id and not self._should_skip(rule_id, v):
                        prefix = rule_id.upper().rstrip("S")
                        self._record(report, rule_id)
                        new_dict[k] = self._token_for(rule_id, prefix, v)
                    else:
                        new_dict[k] = self._scrub_plain(v, report)
                else:
                    new_dict[k] = v
            return new_dict
        if isinstance(obj, list):
            return [self._scrub_json_obj(item, report, parent_key) for item in obj]
        return obj

    def scrub_with_report(self, text: str) -> Tuple[str, Dict[str, Any]]:
        report: Dict[str, Any] = {"total": 0, "counts": {}}
        pem_pat = re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        )
        def _pem_repl(m: re.Match) -> str:
            val = m.group(0)
            if val in self.never_redact:
                return val
            self._record(report, "secrets")
            return self._token_for("secrets", "SECRET", val)
        text = pem_pat.sub(_pem_repl, text)

        out_lines: List[str] = []
        for line in text.splitlines(keepends=True):
            stripped = line.strip()
            newline = line[len(line.rstrip("\r\n")) :]
            if self.json_mode == "auto" and stripped.startswith(("{", "[")):
                try:
                    out_lines.append(json.dumps(self._scrub_json_obj(json.loads(stripped), report)) + newline)
                    continue
                except json.JSONDecodeError:
                    pass
            out_lines.append(self._scrub_plain(line, report))
        return "".join(out_lines), report

    def scrub(self, text: str) -> str:
        scrubbed, _ = self.scrub_with_report(text)
        return scrubbed
