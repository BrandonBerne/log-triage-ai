import ipaddress
import os
from urllib.parse import urlparse
import httpx


class LLMClient:
    def __init__(self, base_url=None, model=None, api_key=None):
        raw_url = base_url or os.getenv("LLM_BASE_URL", "http://localhost:1234/v1")
        self.base_url = self._validate_base_url(raw_url)
        self.model = model or os.getenv("LLM_MODEL", "local-model")
        self.api_key = api_key or os.getenv("LLM_API_KEY")

    @staticmethod
    def _is_local_or_internal(hostname: str) -> bool:
        if not hostname:
            return False
        # Allow localhost, *.local, and single-label Docker/internal hostnames (e.g. custom-llm)
        if hostname in ("localhost", "::1") or hostname.endswith(".local") or "." not in hostname:
            return True
        try:
            ip = ipaddress.ip_address(hostname)
            if ip.is_loopback:
                return True
            if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
                return True
        except ValueError:
            pass
        return False

    def _validate_base_url(self, url: str) -> str:
        parsed = urlparse(url.rstrip("/"))
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported LLM_BASE_URL scheme: '{parsed.scheme}'")
        if parsed.username or parsed.password:
            raise ValueError("Do not embed credentials in LLM_BASE_URL. Use LLM_API_KEY instead.")
        if parsed.scheme == "http" and not self._is_local_or_internal(parsed.hostname or ""):
            raise ValueError(
                f"Refusing plaintext HTTP to non-local host '{parsed.hostname}'. Use HTTPS."
            )
        return url.rstrip("/")

    async def get_analysis(self, prompt: str) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a helpful log analysis assistant. Provide concise Root Cause Analysis (RCA) in Markdown format.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }

        async with httpx.AsyncClient() as client:
            try:
                response = await client.post(url, json=payload, headers=headers, timeout=30.0)
                response.raise_for_status()
                data = response.json()
                return data["choices"][0]["message"]["content"]
            except httpx.HTTPStatusError as e:
                return f"Error communicating with LLM: HTTP {e.response.status_code}"
            except (httpx.HTTPError, ConnectionError, TimeoutError, IndexError, KeyError, ValueError) as e:
                return f"Error communicating with LLM: {type(e).__name__}"
