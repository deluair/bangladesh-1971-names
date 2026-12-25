import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "tools"))
db = str(Path(tempfile.mkdtemp()) / "test.db")
for name in ("BDFACTS_1971_ADMIN_TOKEN", "BDFACTS_1971_SEAL_SECRET", "RECKONING_1971_IDENTITY_HMAC_SECRET",
             "RECKONING_1971_IDENTITY_SALT", "ROSTER_1971_HASH_SALT"):
    os.environ[name] = f"test-only-{name.lower()}-0123456789"
for name in ("RECKONING_1971_ROSTER_DB_PATH", "BDFACTS_1971_MULTILEVEL_DB_PATH", "BDFACTS_1971_AUDIT_DB_PATH", "BDFACTS_1971_DB_PATH"):
    os.environ[name] = db
os.environ["RECKONING_1971_DESK_EMAIL"] = "editor@example.org"
os.environ["RECKONING_1971_DAILY_UNVERIFIED_IP_CAP"] = "20"
os.environ["RECKONING_1971_DAILY_TARGET_CAP"] = "100"
