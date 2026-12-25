"""Check that no accepted or pending record was changed after it was submitted.

  uv run --env-file .env --with-requirements backend/requirements.txt python tools/verify.py [--head HASH]

--head: a head hash you published earlier. It must still be in the chain.
"""

from __future__ import annotations

import argparse
import hmac
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATUS = {
    "ADMIN_ADJUDICATION_APPROVE": "approved",
    "ADMIN_ADJUDICATION_REJECT": "rejected",
    "ADMIN_ADJUDICATION_SUPPRESS": "suppressed",
    "TAKEDOWN_SELF_SERVICE_SUPPRESSED": "suppressed",
}


def _open_ro(path: Path) -> sqlite3.Connection:
    resolved = path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Database not found: {resolved}")
    conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone() is not None


def main(argv: list[str] | None = None) -> None:
    backend_dir = ROOT / "backend"
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))

    from routers.reckoning_1971_roster import (
        AUDIT_CHAIN_GENESIS_HASH,
        CONTENT_COLUMNS,
        _verify_audit_chain,
        content_sha256,
    )
    from services.reckoning_1971_multilevel import compute_perpetrator_note_seal

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--head")
    a = ap.parse_args(argv)

    audit_env = (os.getenv("BDFACTS_1971_AUDIT_DB_PATH") or "").strip()
    reports_env = (os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or "").strip()
    if not audit_env or not reports_env:
        sys.exit("Set BDFACTS_1971_AUDIT_DB_PATH and BDFACTS_1971_MULTILEVEL_DB_PATH (e.g. via uv run --env-file .env).")

    try:
        audit_conn = _open_ro(backend_dir / audit_env)
        reports_conn = _open_ro(backend_dir / reports_env)
    except (FileNotFoundError, sqlite3.Error) as exc:
        sys.exit(str(exc))

    with closing(audit_conn) as audit, closing(reports_conn) as reports:
        has_audit = _has_table(audit, "audit_chain")
        has_reports = _has_table(reports, "multilevel_reports")

        chain = (
            _verify_audit_chain(audit)
            if has_audit
            else {"chain_verified": True, "entry_count": 0, "head_hash": AUDIT_CHAIN_GENESIS_HASH, "broken_at_seq": None}
        )
        recorded, repeated, status = {}, set(), {}
        if has_audit:
            for rid, event, digest in audit.execute(
                "SELECT record_id, event_type, payload_sha256 FROM audit_chain ORDER BY seq"
            ):
                if event == "CONTENT_RECORDED":
                    if rid in recorded:
                        repeated.add(rid)
                    recorded.setdefault(rid, digest)  # the first fingerprint is the one that counts
                elif event in STATUS:
                    status[rid] = STATUS[event]

        select_cols = list(
            dict.fromkeys(
                [
                    *CONTENT_COLUMNS,
                    "moderation_status",
                    "perpetrator_note_sealed",
                    "perpetrator_note_hmac",
                    "has_sealed_perpetrator_note",
                ]
            )
        )
        rows = (
            {
                r["report_id"]: r
                for r in reports.execute(f"SELECT {', '.join(select_cols)} FROM multilevel_reports")
            }
            if has_reports
            else {}
        )

        problems = [] if chain["chain_verified"] else [f"chain broken at entry {chain['broken_at_seq']}"]
        problems += [f"{i}: changed after submission" for i, r in rows.items() if i in recorded and content_sha256(r) != recorded[i]]
        problems += [f"{i}: a second fingerprint was added" for i in sorted(repeated)]
        problems += [
            f"{i}: marked {r['moderation_status']}, but the log says {status.get(i, 'pending_review')}"
            for i, r in rows.items()
            if r["moderation_status"] != status.get(i, "pending_review")
        ]
        problems += [f"{i}: no fingerprint" for i in rows if i not in recorded]
        problems += [f"{i}: record missing" for i in recorded if i not in rows]

        seal_secret_set = bool((os.getenv("BDFACTS_1971_SEAL_SECRET") or "").strip())
        for i, r in rows.items():
            note = str(r["perpetrator_note_sealed"] or "")
            stored_hmac = str(r["perpetrator_note_hmac"] or "")
            flagged = int(r["has_sealed_perpetrator_note"] or 0)
            if note or stored_hmac or flagged:
                if not note or not stored_hmac or not flagged:
                    problems.append(f"{i}: sealed perpetrator note HMAC invalid")
                elif not seal_secret_set:
                    problems.append(f"{i}: sealed perpetrator note cannot be verified (BDFACTS_1971_SEAL_SECRET unset)")
                else:
                    expected_hmac = compute_perpetrator_note_seal(i, note)
                    if not hmac.compare_digest(stored_hmac, expected_hmac):
                        problems.append(f"{i}: sealed perpetrator note HMAC invalid")

        if a.head is not None and (
            not a.head.strip()
            or not has_audit
            or not audit.execute("SELECT 1 FROM audit_chain WHERE entry_hash = ?", (a.head.strip(),)).fetchone()
        ):
            problems.append("the published head hash is not in this chain: history was rewritten")

    print("\n".join(problems) or f"OK: {len(rows)} records, {chain['entry_count']} chain entries")
    print("head hash:", chain["head_hash"])
    sys.exit(bool(problems))


if __name__ == "__main__":
    main()
