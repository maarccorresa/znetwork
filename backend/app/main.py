import ipaddress
import os
from typing import Any

import httpx
import psycopg
from psycopg.types.json import Jsonb
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
ALLOWED_CIDRS = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.getenv("ALLOWED_CIDRS", "192.0.2.0/24").split(",")
    if x.strip()
]
MAX_SCAN_RATE = int(os.getenv("MAX_SCAN_RATE", "100"))
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "").strip()
SHODAN_API = "https://api.shodan.io"

app = FastAPI(
    title="ZNetwork API",
    description=(
        "Internet intelligence search powered by licensed third-party datasets, "
        "with a local searchable index. Active scans are restricted to explicitly "
        "authorized ranges."
    ),
    version="0.2.0",
)


class ScanRequest(BaseModel):
    target_cidr: str
    port: int = Field(default=443, ge=1, le=65535)
    packets_per_second: int = Field(default=50, ge=1)


def connect():
    return psycopg.connect(DATABASE_URL)


def ensure_intel_schema():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS host_observations (
                id BIGSERIAL PRIMARY KEY,
                provider TEXT NOT NULL,
                ip INET NOT NULL,
                port INTEGER NOT NULL,
                transport TEXT,
                product TEXT,
                version TEXT,
                banner TEXT,
                country_code TEXT,
                organization TEXT,
                hostnames TEXT[] NOT NULL DEFAULT '{}',
                observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                raw JSONB NOT NULL DEFAULT '{}'::jsonb,
                UNIQUE (provider, ip, port)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_host_obs_ip ON host_observations(ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_host_obs_port ON host_observations(port)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_host_obs_country ON host_observations(country_code)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_host_obs_product ON host_observations(product)")


@app.on_event("startup")
def startup():
    ensure_intel_schema()


def validate_target(value: str):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP/CIDR.")
    if network.prefixlen < 24:
        raise HTTPException(
            status_code=400,
            detail="Active scans are limited to /24 or smaller authorized networks."
        )
    if not any(network.subnet_of(allowed) for allowed in ALLOWED_CIDRS):
        raise HTTPException(
            status_code=403,
            detail="Target is outside ALLOWED_CIDRS. Configure only owned or authorized ranges."
        )
    return network


def require_shodan_key():
    if not SHODAN_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Shodan is not configured. Set SHODAN_API_KEY in .env and restart the API."
        )


def save_shodan_matches(matches: list[dict[str, Any]]) -> int:
    saved = 0
    with connect() as conn:
        for item in matches:
            ip = item.get("ip_str")
            port = item.get("port")
            if not ip or not isinstance(port, int):
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            location = item.get("location") or {}
            conn.execute("""
                INSERT INTO host_observations (
                    provider, ip, port, transport, product, version, banner,
                    country_code, organization, hostnames, observed_at, raw
                )
                VALUES ('shodan', %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), %s)
                ON CONFLICT (provider, ip, port) DO UPDATE SET
                    transport = EXCLUDED.transport,
                    product = EXCLUDED.product,
                    version = EXCLUDED.version,
                    banner = EXCLUDED.banner,
                    country_code = EXCLUDED.country_code,
                    organization = EXCLUDED.organization,
                    hostnames = EXCLUDED.hostnames,
                    observed_at = NOW(),
                    raw = EXCLUDED.raw
            """, (
                ip, port, item.get("transport"), item.get("product"),
                item.get("version"), item.get("data"),
                location.get("country_code"), item.get("org"),
                item.get("hostnames") or [], Jsonb(item)
            ))
            saved += 1
    return saved


def shodan_get(path: str, params: dict[str, Any] | None = None):
    require_shodan_key()
    query = dict(params or {})
    query["key"] = SHODAN_API_KEY
    try:
        response = httpx.get(f"{SHODAN_API}{path}", params=query, timeout=30)
        if response.status_code == 401:
            raise HTTPException(status_code=502, detail="Shodan rejected the API key.")
        if response.status_code == 429:
            raise HTTPException(status_code=429, detail="Shodan API rate limit reached. Try again later.")
        response.raise_for_status()
        return response.json()
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        detail = "Shodan API request failed."
        try:
            detail = exc.response.json().get("error", detail)
        except Exception:
            pass
        raise HTTPException(status_code=502, detail=detail)
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="Could not connect to the Shodan API.")


@app.get("/health")
def health():
    try:
        with connect() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "database": "connected", "shodan_configured": bool(SHODAN_API_KEY)}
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
        "message": "Authorized-range scan queued. Start the optional ZMap worker to process it."
    }


@app.get("/api/intel/search")
def search_global_intelligence(
    q: str = Query(min_length=1, max_length=200),
    page: int = Query(default=1, ge=1, le=100),
):
    """Search Shodan's global dataset and cache returned service observations locally."""
    data = shodan_get("/shodan/host/search", {"query": q, "page": page})
    matches = data.get("matches") or []
    indexed = save_shodan_matches(matches)
    return {
        "provider": "shodan",
        "query": q,
        "total": data.get("total", 0),
        "page": page,
        "indexed": indexed,
        "matches": [
            {
                "ip": m.get("ip_str"),
                "port": m.get("port"),
                "transport": m.get("transport"),
                "product": m.get("product"),
                "version": m.get("version"),
                "country": (m.get("location") or {}).get("country_name"),
                "country_code": (m.get("location") or {}).get("country_code"),
                "organization": m.get("org"),
                "hostnames": m.get("hostnames") or [],
                "banner": m.get("data"),
                "timestamp": m.get("timestamp"),
            } for m in matches
        ],
    }


@app.get("/api/intel/hosts/{ip}")
def lookup_global_host(ip: str):
    """Retrieve a host record from Shodan and update the local index."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address.")
    data = shodan_get(f"/shodan/host/{ip}")
    services = data.get("data") or []
    indexed = save_shodan_matches(services)
    return {
        "provider": "shodan",
        "ip": data.get("ip_str", ip),
        "organization": data.get("org"),
        "country": (data.get("country_name") or ""),
        "country_code": data.get("country_code"),
        "hostnames": data.get("hostnames") or [],
        "ports": data.get("ports") or [],
        "indexed": indexed,
        "services": [
            {
                "port": s.get("port"),
                "transport": s.get("transport"),
                "product": s.get("product"),
                "version": s.get("version"),
                "banner": s.get("data"),
                "timestamp": s.get("timestamp"),
            } for s in services
        ],
    }


@app.get("/api/intel/index")
def search_local_index(
    q: str | None = Query(default=None, max_length=200),
    port: int | None = Query(default=None, ge=1, le=65535),
    country: str | None = Query(default=None, min_length=2, max_length=2),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """Search observations already imported into the local database."""
    conditions = []
    values: list[Any] = []
    if q:
        conditions.append("(COALESCE(product, '') ILIKE %s OR COALESCE(version, '') ILIKE %s OR COALESCE(banner, '') ILIKE %s OR COALESCE(organization, '') ILIKE %s OR array_to_string(hostnames, ' ') ILIKE %s)")
        pattern = f"%{q}%"
        values.extend([pattern] * 5)
    if port is not None:
        conditions.append("port = %s")
        values.append(port)
    if country:
        conditions.append("country_code = %s")
        values.append(country.upper())
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    with connect() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM host_observations {where}", values
        ).fetchone()[0]
        rows = conn.execute(f"""
            SELECT ip::text, port, transport, product, version, country_code,
                   organization, hostnames, observed_at
            FROM host_observations {where}
            ORDER BY observed_at DESC LIMIT %s OFFSET %s
        """, values + [limit, offset]).fetchall()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "results": [
            {
                "ip": r[0], "port": r[1], "transport": r[2], "product": r[3],
                "version": r[4], "country_code": r[5], "organization": r[6],
                "hostnames": r[7], "observed_at": r[8]
            } for r in rows
        ],
    }


@app.get("/api/intel/stats")
def intel_stats():
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM host_observations").fetchone()[0]
        hosts = conn.execute("SELECT COUNT(DISTINCT ip) FROM host_observations").fetchone()[0]
        providers = conn.execute(
            "SELECT provider, COUNT(*) FROM host_observations GROUP BY provider"
        ).fetchall()
        ports = conn.execute("""
            SELECT port, COUNT(*) AS observations
            FROM host_observations GROUP BY port ORDER BY observations DESC LIMIT 10
        """).fetchall()
    return {
        "indexed_services": total,
        "unique_hosts": hosts,
        "providers": {r[0]: r[1] for r in providers},
        "top_ports": [{"port": r[0], "observations": r[1]} for r in ports],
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
