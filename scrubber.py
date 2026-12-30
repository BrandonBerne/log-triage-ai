import ipaddress
import re
from urllib.parse import unquote


class Scrubber:
    def __init__(self, patterns=None):
        if patterns:
            self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        else:
            raw_patterns = [
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
                r"\bsk[-_](?:live|test|proj)[-_][A-Za-z0-9_-]{16,}\b|\brk_live_[A-Za-z0-9]{16,}\b",
                r"\bya29\.[A-Za-z0-9_-]{20,}\b",
                r"\bssh-(?:rsa|ed25519|dss)\s+AAAA[A-Za-z0-9+/=]{20,}\b",
                r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s@]+@[^\s/]+",
                r"(?<![\w-])authorization[\"']?\s*[:=]\s*[\"']?bearer\s+[^\s\"',;}\])]+",
                r"(?<![\w-])(?:api[_-]?key|x-api-key|client_secret|access_token|refresh_token|password|passwd|pwd|secret|token|cookie|set-cookie|session|otp|pin)[\"']?\s*[:=]\s*[\"']?([^\s\"',;}\])]+)",
                r"(?<![\w-])(?:db_user|user(?:name)?|pass(?:word)?|pwd):[^\s@]+",
                r"\b\d{4}-\d{4}-\d{4}-\d{4}\b",
                r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,63}\b",
            ]
            self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in raw_patterns]

        self._ip_candidate = re.compile(
            r"(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:.]{0,}(?:%\w+)?"
        )

    def _normalize(self, text: str) -> str:
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        text = text.replace("\x00", "").replace("\u200b", "")
        text = text.encode("utf-8", errors="surrogateescape").decode("utf-8", errors="replace")
        if "%" in text:
            for _ in range(3):
                decoded = unquote(text)
                if decoded == text:
                    break
                text = decoded
        return text

    @staticmethod
    def _is_ip(candidate: str) -> bool:
        cleaned = candidate.lstrip("[").rstrip("]").split("%")[0]
        if "." in cleaned and ":" not in cleaned:
            parts = cleaned.split(".")
            return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
        try:
            ipaddress.ip_address(cleaned)
            return True
        except ValueError:
            return False

    def scrub(self, text: str) -> str:
        if not text:
            return text
        scrubbed_text = self._normalize(text)
        for pattern in self.compiled_patterns:
            scrubbed_text = pattern.sub("[REDACTED]", scrubbed_text)
        scrubbed_text = self._ip_candidate.sub(
            lambda m: "[REDACTED]" if self._is_ip(m.group()) else m.group(),
            scrubbed_text,
        )
        return scrubbed_text


if __name__ == "__main__":
    scrubber = Scrubber()
    test_log = "User logged in with email user@example.com and api_key: sk_live_51HxYzAbCdEfGhIj"
    print(f"Original: {test_log}")
    print(f"Scrubbed: {scrubber.scrub(test_log)}")
