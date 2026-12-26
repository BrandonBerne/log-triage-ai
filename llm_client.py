import httpx
import os
from dotenv import load_dotenv

load_dotenv()

class LLMClient:
    def __init__(self, base_url=None, model=None):
        self.base_url = base_url or os.getenv("LLM_BASE_URL", "http://localhost:1234/v1")
        self.model = model or os.getenv("LLM_MODEL", "local-model")

    async def get_analysis(self, prompt: str) -> str:
        """Sends a prompt to the LLM and returns the response."""
        url = f"{self.base(self.base_url)}/chat/completions"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a helpful log analysis assistant. Provide concise Root Cause Analysis (RCA) in Markdown format."},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.2,
        }

        async with httpx.AsyncClient() as client:
            try:
                response = await client.post(url, json=payload, timeout=30.0)
                response.raise_for_status()
                data = response.json()
                return data['choices'][0]['message']['content']
            except Exception as e:
                return f"Error communicating with LLM: {str(e)}"

    def _base(self, url):
        # Helper to ensure URL doesn't have double slashes
        return url.rstrip('/')

if __name__ == "__main__":
    import asyncio
    client = LLMClient()
    print("Testing LLM Client (this might fail if no server is running)...")
    asyncio.run(client.get_analysis("Hello!"))
