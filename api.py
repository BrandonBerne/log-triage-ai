import os
from fastapi import FastAPI, HTTPException, Request, Form
from pydantic import BaseModel
import uvicorn
from datetime import datetime

from scrubber import Scrubber
from parser import LogParser
from llm_client import LLMClient
from reporter import Reporter
from db import Database
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="Log Triage API")
db_path = os.getenv("DATABASE_URL", "sqlite:///./triage_history.db")
db = Database(db_path)
scrubber = Scrubber()
log_parser = LogParser()
llm_client = LLMClient()

class TriageRequest(BaseModel):
    logs: str
    source: str = "api"

@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}

@app.post("/triage")
async def triage_logs(request: TriageRequest):
    """
s
    # 1. Scrub PII
    scrubbed_lines = [scrubber.scrub(line) for line in request.logs.splitlines()]

    # 2. Parse and Group Errors
    counts = log_parser.group_errors(scrubbed_lines)

    if not counts:
        return {"message": "No error signatures found", "count": 0}

    results = []
    for (signature, level, component), count in counts.items():
        # 3. Get Analysis from LLM
        context_snippet = f"Log entry that triggered this: {request.logs.splitlines()[0]}"
        print(f"Requesting analysis for: {signature}...")
        analysis = await llm_client.get_analysis(f"Analyze this log error: {signature}\nContext: {context_snippet}")

        # 4. Generate Report
        reporter = Reporter(signature, context_snippet)
        report_md = reporter.generate_markdown(analysis)

        # 5. Save to DB
        db.save_triage(signature, context_snippet, analysis, request.source)

        results.append({
            "signature": signature,
            "level": level,
            "component": component,
t            "count": count,
            "analysis": analysis
        })

    return {"message": "Triage complete", "results": results}

@app.get("/history")
async def get_history(limit: int = 10):
    """Retrieves recent triage history."""
    return db.get_history(limit)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
