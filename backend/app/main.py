import ipaddress
import os

import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
ALLOWED_CIDRS = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.getenv("ALLOWED_CIDRS", "192.0.2.0/24").split(",")
    if x.strip()
]
MAX_SCAN_RATE = int(os.getenv("MAX_SCAN_RATE", "100"))

app = FastAPI(
    title="ZNetwork API",
    description="Scan orchestration for explicitly authorized IP ranges.",
    version="0.1.0",
)

class ScanRequest(BaseModel):
    target_cidr: str
    port: int = Field(default=443, ge=1, le=65535)
    packets_per_second: int = Field(default=50, ge=1)

def validate_target(value: str):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP/CIDR.")
    if network.prefixlen < 24:
        raise HTTPException(
            status_code=400,
            detail="This initial version limits scans to /24 or smaller networks."
        )
    if not any(network.subnet_of(allowed) for allowed in ALLOWED_CIDRS):
        raise HTTPException(
            status_code=403,
            detail="Target is outside ALLOWED_CIDRS. Configure only owned or authorized ranges."
        )
    return network

def connect():
    return psycopg.connect(DATABASE_URL)

@app.get("/health")
def health():
    try:
        with connect() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "database": "connected"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

@app.get("/api/scans")
def list_scans():
    with connect() as conn:
        rows = conn.execute("""
            SELECT id, target_cidr::text, port, status, requested_at,
                   started_at, finished_at, result_count, packets_per_second
            FROM scans ORDER BY requested_at DESC LIMIT 100
        """).fetchall()
    return [
        {
            "id": r[0], "target_cidr": r[1], "port": r[2], "status": r[3],
            "requested_at": r[4], "started_at": r[5], "finished_at": r[6],
            "result_count": r[7], "packets_per_second": r[8]
        } for r in rows
    ]

@app.post("/api/scans", status_code=202)
def create_scan(req: ScanRequest):
    network = validate_target(req.target_cidr)
    if req.packets_per_second > MAX_SCAN_RATE:
        raise HTTPException(
            status_code=400,
            detail=f"Configured maximum is {MAX_SCAN_RATE} packets per second."
        )
    with connect() as conn:
        row = conn.execute("""
            INSERT INTO scans (target_cidr, port, packets_per_second)
            VALUES (%s, %s, %s)
            RETURNING id, target_cidr::text, port, status, requested_at
        """, (str(network), req.port, req.packets_per_second)).fetchone()
    return {
        "id": row[0], "target_cidr": row[1], "port": row[2],
        "status": row[3], "requested_at": row[4],
        "message": "Task queued. Start the optional ZMap worker to process it."
    }

@app.get("/api/stats")
def stats():
    with connect() as conn:
        scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        hits = conn.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0]
        unique_ips = conn.execute("SELECT COUNT(DISTINCT ip) FROM scan_results").fetchone()[0]
        statuses = conn.execute("SELECT status, COUNT(*) FROM scans GROUP BY status").fetchall()
    return {
        "scans_total": scans,
        "open_port_observations": hits,
        "unique_ips": unique_ips,
        "scans_by_status": {r[0]: r[1] for r in statuses}
    }
