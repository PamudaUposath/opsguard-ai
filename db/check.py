"""Database check: open the real store (migrating it if needed, with a backup), then write,
read back and resolve in a temporary copy so no test rows reach your data.
Run: uv run python -m db.check
"""

import sys

from db.store import SCHEMA_VERSION, Store, db_path
from services.detector import build_incident


def main() -> int:
    real = Store()
    print(f"[PASS] 1 connected: {real.path} (schema v{SCHEMA_VERSION}, {len(real.list_incidents(limit=10000))} incidents)")
    tmp = db_path().with_name("opsguard-check.db")
    for p in (tmp, tmp.with_suffix(".db-wal"), tmp.with_suffix(".db-shm")):
        p.unlink(missing_ok=True)
    try:
        s = Store(tmp)
        signals = [{"signal": "health_unhealthy", "value": "unhealthy", "threshold": "healthy"}]
        new_id, _ = s.save_incident(build_incident("payments", signals))
        checks = [("2 incident saved and read back", s.list_incidents()[0]["signals"] == signals),
                  ("3 incident resolved", s.resolve_incident(new_id, "check")
                   and s.list_incidents()[0]["status"] == "resolved")]
    finally:
        for p in (tmp, tmp.with_suffix(".db-wal"), tmp.with_suffix(".db-shm")):
            p.unlink(missing_ok=True)
    for name, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    ok = all(c[1] for c in checks)
    print(f"RESULT: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
