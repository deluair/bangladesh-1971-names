"""Check that no accepted or pending record was changed after it was submitted.

  uv run --env-file .env --with-requirements backend/requirements.txt python tools/verify.py [--head HASH]

--head: a head hash you published earlier. It must still be in the chain.
"""
import argparse
import os
import sqlite3
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "backend"))
os.chdir(root / "backend")
from routers.reckoning_1971_roster import CONTENT_COLUMNS, _verify_audit_chain, content_sha256  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--head")
a = ap.parse_args()


def db(name):
    conn = sqlite3.connect(f"file:{Path(os.environ[name]).resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


audit, reports = db("BDFACTS_1971_AUDIT_DB_PATH"), db("BDFACTS_1971_MULTILEVEL_DB_PATH")
chain = _verify_audit_chain(audit)
recorded, repeated, status = {}, set(), {}
STATUS = {"ADMIN_ADJUDICATION_APPROVE": "approved", "ADMIN_ADJUDICATION_REJECT": "rejected",
          "ADMIN_ADJUDICATION_SUPPRESS": "suppressed", "TAKEDOWN_SELF_SERVICE_SUPPRESSED": "suppressed"}
for rid, event, digest in audit.execute("SELECT record_id, event_type, payload_sha256 FROM audit_chain ORDER BY seq"):
    if event == "CONTENT_RECORDED":
        if rid in recorded:
            repeated.add(rid)
        recorded.setdefault(rid, digest)  # the first fingerprint is the one that counts
    elif event in STATUS:
        status[rid] = STATUS[event]
rows = {r["report_id"]: r for r in reports.execute(f"SELECT {', '.join(CONTENT_COLUMNS)}, moderation_status FROM multilevel_reports")}
problems = [] if chain["chain_verified"] else [f"chain broken at entry {chain['broken_at_seq']}"]
problems += [f"{i}: changed after submission" for i, r in rows.items() if i in recorded and content_sha256(r) != recorded[i]]
problems += [f"{i}: a second fingerprint was added" for i in sorted(repeated)]
problems += [f"{i}: marked {r['moderation_status']}, but the log says {status.get(i, 'pending_review')}"
             for i, r in rows.items() if r["moderation_status"] != status.get(i, "pending_review")]
problems += [f"{i}: no fingerprint" for i in rows if i not in recorded]
problems += [f"{i}: record missing" for i in recorded if i not in rows]
if a.head and not audit.execute("SELECT 1 FROM audit_chain WHERE entry_hash = ?", (a.head,)).fetchone():
    problems.append("the published head hash is not in this chain: history was rewritten")
print("\n".join(problems) or f"OK: {len(rows)} records, {chain['entry_count']} chain entries")
print("head hash:", chain["head_hash"])
sys.exit(bool(problems))
