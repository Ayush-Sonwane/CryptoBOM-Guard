from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import Optional
import sqlite3, json, os, uuid
from datetime import datetime, timezone
from .scoring import score_finding

DB_PATH = os.getenv("CRYPTOBOM_DB", os.path.join(os.path.dirname(__file__), "..", "cryptobom.db"))
app = FastAPI(title="CryptoBOM-Guard Member 2 API", version="1.0.0", description="Stores scanner runs/findings and exposes risk and readiness scores.")


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with db() as con:
        con.execute('''CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, label TEXT, source TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'completed')''')
        con.execute('''CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, asset TEXT NOT NULL, owner TEXT,
            source_type TEXT NOT NULL, evidence_location TEXT, algorithm TEXT, key_size INTEGER,
            data_sensitivity TEXT NOT NULL, retention_days INTEGER, confidence REAL,
            fix_status TEXT NOT NULL DEFAULT 'open', raw_json TEXT NOT NULL,
            risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, readiness_score INTEGER NOT NULL,
            score_json TEXT NOT NULL, FOREIGN KEY(run_id) REFERENCES runs(run_id))''')
        con.commit()

init_db()

class RunIn(BaseModel):
    label: Optional[str] = "Manual scanner run"
    source: str = "binary"

class FindingIn(BaseModel):
    asset: str
    owner: Optional[str] = None
    source_type: str = Field(description="code, binary, or tls")
    evidence_location: Optional[str] = None
    algorithm: Optional[str] = "UNKNOWN"
    key_size: Optional[int] = None
    data_sensitivity: str = "medium"
    retention_days: Optional[int] = None
    confidence: Optional[float] = Field(default=None, ge=0, le=1)
    fix_status: str = "open"

@app.get("/health")
def health():
    return {"status": "ok", "service": "CryptoBOM-Guard Member 2 API"}

@app.post("/runs", status_code=201)
def create_run(payload: RunIn):
    run_id = "run-" + uuid.uuid4().hex[:12]
    created = datetime.now(timezone.utc).isoformat()
    with db() as con:
        con.execute("INSERT INTO runs(run_id,created_at,label,source) VALUES(?,?,?,?)", (run_id, created, payload.label, payload.source))
    return {"run_id": run_id, "created_at": created, "label": payload.label, "source": payload.source}

@app.get("/runs")
def list_runs():
    with db() as con:
        rows = con.execute("SELECT r.*, COUNT(f.finding_id) AS finding_count FROM runs r LEFT JOIN findings f ON f.run_id=r.run_id GROUP BY r.run_id ORDER BY r.created_at DESC").fetchall()
    return [dict(row) for row in rows]

@app.post("/runs/{run_id}/findings", status_code=201)
def add_finding(run_id: str, payload: FindingIn):
    data = payload.model_dump()
    if data["source_type"].lower() not in {"code", "binary", "tls"}:
        raise HTTPException(400, "source_type must be code, binary, or tls")
    if data["data_sensitivity"].lower() not in {"low", "medium", "high", "critical"}:
        raise HTTPException(400, "data_sensitivity must be low, medium, high, or critical")
    with db() as con:
        if not con.execute("SELECT 1 FROM runs WHERE run_id=?", (run_id,)).fetchone():
            raise HTTPException(404, "Run not found")
        score = score_finding(data)
        finding_id = "finding-" + uuid.uuid4().hex[:12]
        con.execute('''INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
            finding_id, run_id, data["asset"], data["owner"], data["source_type"].lower(),
            data["evidence_location"], data["algorithm"], data["key_size"], data["data_sensitivity"].lower(),
            data["retention_days"], data["confidence"], data["fix_status"], json.dumps(data),
            score["risk_score"], score["risk_level"], score["readiness_score"], json.dumps(score)))
    return {"finding_id": finding_id, "run_id": run_id, **data, **score}

@app.get("/runs/{run_id}")
def get_run(run_id: str):
    with db() as con:
        run = con.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not run: raise HTTPException(404, "Run not found")
        rows = con.execute("SELECT * FROM findings WHERE run_id=? ORDER BY risk_score DESC", (run_id,)).fetchall()
    findings = []
    for row in rows:
        item = dict(row); item["score"] = json.loads(item.pop("score_json")); item.pop("raw_json")
        findings.append(item)
    return {"run": dict(run), "finding_count": len(findings), "findings": findings}

@app.get("/runs/{run_id}/scores")
def get_scores(run_id: str):
    with db() as con:
        run = con.execute("SELECT run_id FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not run: raise HTTPException(404, "Run not found")
        rows = con.execute("SELECT risk_score,risk_level,readiness_score FROM findings WHERE run_id=?", (run_id,)).fetchall()
    if not rows:
        return {"run_id": run_id, "finding_count": 0, "average_risk": None, "readiness_score": None, "risk_levels": {}}
    scores = [r["risk_score"] for r in rows]
    levels = {level: sum(1 for r in rows if r["risk_level"] == level) for level in ("CRITICAL","HIGH","MEDIUM","LOW")}
    average = round(sum(scores) / len(scores))
    return {"run_id": run_id, "finding_count": len(rows), "average_risk": average,
            "readiness_score": 100-average, "risk_levels": levels,
            "readiness_calculation": "100 - average risk score across findings"}
