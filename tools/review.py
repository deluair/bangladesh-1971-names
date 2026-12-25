"""Editor's desk in the terminal. The server must be running.

  python3 tools/review.py                      list what is waiting
  python3 tools/review.py approve MLR-... --by "Your name" --note "why"
  python3 tools/review.py reject  MLR-... --by "Your name" --note "why"
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

try:
    from services.reckoning_1971_guard import normalize_bangla_martyr_name
except ImportError:  # pragma: no cover
    normalize_bangla_martyr_name = None


def sanitize_terminal_text(value) -> str:
    """Strip terminal control and bidi override codes while keeping Bangla conjunct joiners."""
    return "".join(
        " " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c
        for c in str(value)
        if unicodedata.category(c) != "Cf" or c in "\u200c\u200d"
    )


def show(*parts) -> None:
    """Print a submitter's text on one line, without codes that could control the terminal."""
    print(*(sanitize_terminal_text(p) for p in parts))


def key(name: str) -> str:
    """Phonetic/orthographic key for same-district similar-name hints (never auto-merges)."""
    text = str(name or "")
    if normalize_bangla_martyr_name is not None:
        phonetic = normalize_bangla_martyr_name(text)["phonetic_key"]
        if phonetic:
            text = phonetic
    return "".join(
        c for c in unicodedata.normalize("NFC", text)
        if c.isalnum() or unicodedata.category(c).startswith("M")
    )


def _read_admin_token(root: Path) -> str:
    token = (os.getenv("BDFACTS_1971_ADMIN_TOKEN") or "").strip()
    env = root / ".env"
    if not token and env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("BDFACTS_1971_ADMIN_TOKEN="):
                token = line.split("=", 1)[1].strip().strip("'\"")
                break
    return token


def _call(server: str, token: str, path: str, body=None):
    base = server.rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise SystemExit(f"Unsupported --server URL scheme (use http:// or https://): {base!r}")
    req = urllib.request.Request(
        f"{base}/api/1971-roster{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"x-admin-token": token, "content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Server refused ({e.code}): {e.read().decode(errors='replace')[:300]!r}") from None
    except urllib.error.URLError as e:
        raise SystemExit(f"Could not reach {base}: {e.reason}") from None
    except (json.JSONDecodeError, TimeoutError) as e:
        raise SystemExit(f"Invalid or timed-out response from {base}: {e}") from None


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", default="list", choices=["list", "approve", "reject", "suppress"])
    ap.add_argument("record", nargs="?")
    ap.add_argument("--by", default="")
    ap.add_argument("--note", default="")
    ap.add_argument("--family-agreed", action="store_true", help="approve a record its family had withdrawn")
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    a = ap.parse_args(argv)

    token = _read_admin_token(Path(__file__).resolve().parents[1])
    if not token:
        raise SystemExit("Missing BDFACTS_1971_ADMIN_TOKEN (set env or run: python3 tools/new_env.py).")

    if a.action == "list":
        items, appeals, seen_rids = [], [], set()
        while True:
            page = _call(a.server, token, f"/admin/queue?limit=200&offset={len(items)}")
            appeals = page["open_appeals"]
            batch = page["items"]
            added = 0
            for item in batch:
                rid = item.get("record_id")
                if rid not in seen_rids:
                    seen_rids.add(rid)
                    items.append(item)
                    added += 1
            if len(batch) < 200 or added == 0:
                break
        for ap_ in appeals:
            show("APPEAL FROM A FAMILY:", ap_["record_id"], "|", ap_["reason_text"])
        seen = []
        for it in items:
            rid = it["record_id"]
            place = " > ".join(
                x for x in (it.get("district_slug"), it.get("upazila"), it.get("union_or_ward"), it.get("settlement_name_bn")) if x
            )
            print()
            show(rid, f"[{place}]")
            for m in it.get("named_martyrs") or []:
                age_val = m["age_1971"] if m.get("age_1971") is not None else "-"
                m_name = m.get("name") or ""
                show("  name:", m_name, "| father/husband:", m.get("father_or_husband_name") or "-", "| age:", age_val)
                m_key = key(m_name)
                warned = set()
                if m_key:
                    for district, name, other in seen:
                        if (
                            district == it.get("district_slug")
                            and other != rid
                            and other not in warned
                            and difflib.SequenceMatcher(None, name, m_key).ratio() >= 0.85
                        ):
                            show("  ! similar name in the same district:", other)
                            warned.add(other)
                    seen.append((it.get("district_slug"), m_key, rid))
            if (it.get("named_martyrs_count") or 0) > len(it.get("named_martyrs") or []):
                show("  ! claims", it["named_martyrs_count"], "names but gives", len(it.get("named_martyrs") or []))
            show("  killed:", it.get("estimated_killed") if it.get("estimated_killed") is not None else "-", "| date:", it.get("incident_date") or "-")
            show("  story:", it.get("narrative_bn") or "-")
            show("  source:", it.get("citation_bn") or "-", *(it.get("source_urls") or []))
        print(f"\n{len(items)} waiting, {len(appeals)} appeals. A similar name is only a hint: check father's name and village.")
    else:
        if not a.record or not a.by or not a.note:
            ap.error("give the record number, --by and --note")
        r = _call(
            a.server,
            token,
            "/admin/adjudicate",
            {"record_id": a.record, "action": a.action, "reviewer": a.by, "note": a.note, "override_withdrawal": a.family_agreed},
        )
        show(r["record_id"], "->", r["moderation_status"])


if __name__ == "__main__":
    main()
