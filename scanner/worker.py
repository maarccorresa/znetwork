import ipaddress
import os
import subprocess
import tempfile
import time

import psycopg

DB = os.environ["DATABASE_URL"]
ALLOWED = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.getenv("ALLOWED_CIDRS", "192.0.2.0/24").split(",")
    if x.strip()
]
MAX_RATE = int(os.getenv("MAX_SCAN_RATE", "100"))
POLL = int(os.getenv("POLL_SECONDS", "5"))

def allowed_target(value):
    net = ipaddress.ip_network(value, strict=False)
    return net.prefixlen >= 24 and any(net.subnet_of(a) for a in ALLOWED)

def run_one(conn, row):
    scan_id, cidr, port, rate = row
    if not allowed_target(cidr) or rate > MAX_RATE:
        conn.execute(
            "UPDATE scans SET status='failed', error=%s WHERE id=%s",
            ("Target/rate not allowed by current configuration.", scan_id)
        )
        conn.commit()
        return

    conn.execute("UPDATE scans SET status='running', started_at=NOW() WHERE id=%s", (scan_id,))
    conn.commit()
    target_path = output_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as target_file:
            target_file.write(cidr + "\n")
            target_path = target_file.name
        with tempfile.NamedTemporaryFile(mode="w+", delete=False) as output_file:
            output_path = output_file.name

        cmd = [
            "zmap", "-p", str(port), "-w", target_path,
            "-r", str(rate), "-o", output_path,
            "--output-fields", "saddr"
        ]
        subprocess.run(cmd, check=True, timeout=3600, capture_output=True, text=True)

        count = 0
        with open(output_path, "r") as result_file:
            for line in result_file:
                ip = line.strip()
                if not ip:
                    continue
                try:
                    parsed = ipaddress.ip_address(ip)
                    if parsed not in ipaddress.ip_network(cidr):
                        continue
                except ValueError:
                    continue
                conn.execute("""
                    INSERT INTO scan_results (scan_id, ip, port)
                    VALUES (%s, %s, %s) ON CONFLICT DO NOTHING
                """, (scan_id, ip, port))
                count += 1

        conn.execute("""
            UPDATE scans SET status='completed', finished_at=NOW(), result_count=%s
            WHERE id=%s
        """, (count, scan_id))
        conn.commit()
    except Exception as exc:
        conn.execute("""
            UPDATE scans SET status='failed', finished_at=NOW(), error=%s WHERE id=%s
        """, (str(exc)[:2000], scan_id))
        conn.commit()
    finally:
        for path in (target_path, output_path):
            if path and os.path.exists(path):
                os.unlink(path)

def main():
    while True:
        try:
            with psycopg.connect(DB) as conn:
                row = conn.execute("""
                    SELECT id, target_cidr::text, port, packets_per_second
                    FROM scans WHERE status='queued'
                    ORDER BY requested_at LIMIT 1
                    FOR UPDATE SKIP LOCKED
                """).fetchone()
                if row:
                    run_one(conn, row)
        except Exception as exc:
            print(f"Worker error: {exc}", flush=True)
        time.sleep(POLL)

if __name__ == "__main__":
    main()
