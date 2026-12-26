# log-triage-ai

A privacy-first CLI and FastAPI tool for intelligent log triage.

## Features

- **Privacy-First**: Scrubber removes PII/secrets using regex before processing.
- **Intelligent Parsing**: Deduplicates repeated error signatures with context.
- **LLM-Powered RCA**: Generates Root Cause Analysis (RCA) Markdown reports using a local OpenAI-compatible LLM.
- **Flexible Ingestion**: Supports stdin, files, and Kubernetes/Docker logs.
- **History Tracking**: Stores run history in SQLite for easy auditing.
- **API Access**: Minimal FastAPI server for remote triage requests and history retrieval.

## Components

- `cli.py`: Command-line interface.
- `api.py`: FastAPI server.
- `scrubber.py`: Regex-based PII/secret scrubber.
- `parser.py`: Log parser and deduplicator.
- `llm_client.py`: Interface for OpenAI-compatible LLM endpoints.
- `reporter.py`: Markdown report generator.
- `db.py`: SQLite database management.

## Setup

1. **Clone the repository**:
   ```bash
   git clone <repository-url>
   cd log-triage-ai
   ```

2. **Create a virtual environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**:
   Copy `.env.example` to `.env` and update `LLM_BASE_URL` if necessary.
   ```bash
   cp .env.example .env
   ```

5. **Run the CLI**:
   ```bash
   python cli.py --help
   ```

6. **Run the API server**:
   ```bash
   uvicorn api:app --host 0.0.0.0 --port 8000
   ```

## Docker Support

Run the entire stack with Docker Compose:

```bash
docker-compose up --build
```

## Testing

Run unit tests using `pytest`:

```bash
pytest
```

## Sample Dry-Run Output

    python3 cli.py --file samples/sample_k8s.log --dry-run

Output:

    Found 3 unique error signatures.
    [ERROR] auth: Failed login for user [REDACTED] ([REDACTED]) (occurs 2 times)
    [ERROR] db: Connection failed for [REDACTED] (occurs 1 times)
    [CRITICAL] api: High latency detected in request to /v<NUM>/process (occurs 1 times)
