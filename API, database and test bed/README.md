# Member 2 – Task 2: API, Database and Test Bed

This folder contains a runnable FastAPI service, SQLite storage, and labeled sample test data. It includes a copy of the scoring module so this folder can run independently.

## Setup (Python 3.10+)

```bash
python -m venv .venv
```

Windows PowerShell:
```powershell
.venv\Scripts\Activate.ps1
```

Linux/macOS:
```bash
source .venv/bin/activate
```

Install and start:
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for interactive API documentation.
Health check: `http://127.0.0.1:8000/health`.

## API endpoints
- `POST /runs` – create a scan run.
- `GET /runs` – list saved runs.
- `POST /runs/{run_id}/findings` – save a finding and calculate its risk score.
- `GET /runs/{run_id}` – retrieve saved findings.
- `GET /runs/{run_id}/scores` – retrieve risk and readiness summary.

The SQLite database (`cryptobom.db`) is created automatically when the API starts.

## Test bed
- `testbed/code/vulnerable_sample.py` – labeled weak-algorithm code sample.
- `testbed/code/clean_control.py` – clean code control.
- `testbed/tls/labeled_tls_finding.json` – labeled weak TLS example.
- `testbed/tls/clean_tls_control.json` – clean TLS control.
- `testbed/sample_findings.json` – combined sample records, including illustrative binary scanner-result records.

**Important:** Binary records in the sample data are illustrative expected-result records. Replace their evidence locations with actual output from your completed Binary Scanner. The API does not perform binary scanning itself.

## Example API workflow
Create a run using `POST /runs`:
```json
{"label":"Week 3 lab run","source":"binary"}
```
Then submit a finding to `POST /runs/{run_id}/findings` (replace the run ID):
```json
{
  "asset":"legacy-payment-service",
  "owner":"payments-team",
  "source_type":"binary",
  "evidence_location":"ELF/.rodata:0x1200",
  "algorithm":"MD5",
  "data_sensitivity":"high",
  "retention_days":730,
  "confidence":0.95,
  "fix_status":"open"
}
```
