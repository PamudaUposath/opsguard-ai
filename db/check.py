"""Database check: connect, write, read back and resolve. Run: uv run python -m db.check

Uses a temporary database next to the real one, so no test rows reach your data.
"""

import sys

from db.store import connect, db_path, list_incidents, resolve_incident, save_incident
from services.detector import build_incident


def main() -> int:
    real = db_path()
    with connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    print(f"[PASS] 1 connected: {real} ({count} incidents stored)")

    tmp = real.with_name("opsguard-check.db")
    tmp.unlink(missing_ok=True)
    try:
        signals = [{"signal": "health_unhealthy", "value": "unhealthy", "threshold": "healthy"}]
        new_id = save_incident(build_incident("payments", signals), tmp)
        saved = list_incidents(path=tmp)
        checks = [("2 incident saved and read back", len(saved) == 1 and saved[0]["signals"] == signals),
                  ("3 incident resolved", resolve_incident(new_id, tmp)
                   and list_incidents(path=tmp)[0]["status"] == "resolved")]
    finally:
        tmp.unlink(missing_ok=True)
    for name, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    ok = all(c[1] for c in checks)
    print(f"RESULT: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
