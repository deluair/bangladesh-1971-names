"""Hardened 7-Layer Anti-Spam, Anti-Exploit & 5-Stage Zero-Cost ($0) AI Archival
Verification Service for the 1971 Citizen Archive .

Architecture (100% SQLite-backed, survives restarts, zero paid API calls):
  Layer 1 — Server-Signed Single-Use Proof-of-Work (Hashcash) Challenge
  Layer 2 — Human Dwell-Time & Honeypot Trap
  Layer 3 — Persistent Multi-Window SQLite Rate Limits (privacy-preserving subnet hashes)
  Layer 4 — Strict Sanitization & Injection / Exploit / Living-PII Defense
  Layer 5 — Coordinated Brigading & Near-Duplicate Detector (SHA-256 + 3-gram Jaccard)
  Layer 6 — 5-Stage Zero-Cost ($0) AI Archival Verification Engine (0–100 pts, 5 tiers)
  Layer 7 — Quarantine Storage & Chapman / Sekar-Deming MSE + 104,820-Village Coverage
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger("names1971.guard")

# ── Paths & Defaults ─────────────────────────────────────────────────────────

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DATA_DIR = _REPO_ROOT / "public" / "data" / "reckoning-1971"


def _resolve_default_db_path() -> Path:
    env_path = os.getenv("BDFACTS_1971_DB_PATH")
    if env_path:
        return Path(env_path)
    prod_dir = Path("/var/lib/names-1971")
    if prod_dir.exists() and os.access(prod_dir, os.W_OK):
        return prod_dir / "reckoning_1971.db"
    return _REPO_ROOT / "backend" / "data" / "reckoning_1971.db"


def get_data_dir(data_dir: str | Path | None = None) -> Path:
    if data_dir is not None:
        return Path(data_dir)
    env_dir = os.getenv("BDFACTS_1971_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    return _DEFAULT_DATA_DIR


def get_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    return _resolve_default_db_path()


DEFAULT_POW_BITS = 16
DEFAULT_CHALLENGE_TTL_SEC = 600
DEFAULT_MIN_DWELL_SEC = 6.0

DEFAULT_RATE_LIMITS: dict[str, int] = {
    "per_subnet_hour": 3,
    "per_subnet_day": 10,
    "per_subnet_30d": 25,
    "per_village_day": 5,
    "global_daily_cap": 250,
}

DEFAULT_JACCARD_THRESHOLD = 0.82
DEFAULT_BRIGADE_WINDOW_HOURS = 72
DEFAULT_SPATIAL_RADIUS_KM = 10.0

WAR_WINDOW_START = date(1971, 3, 1)
WAR_WINDOW_END = date(1972, 1, 31)
POST_LIBERATION_TOLERANCE_DAYS = 2

MAX_DEATHS_BOUND = 100_000
IMPLAUSIBLE_RURAL_TOLL_THRESHOLD = 15_000

VALID_REPORT_TYPES: frozenset[str] = frozenset(
    {
        "INDIVIDUAL_KILLING",
        "FORCED_DISAPPEARANCE",
        "TORTURE_CUSTODY_DEATH",
        "KILLING_OR_MASSACRE",
        "COMBAT_MARTYR",
        "BOMBING_SHELLING_ARSON",
        "REFUGEE_CAMP_DEATH",
        "BODDHOBHUMI_SITE",
        "MASS_GRAVE",
        "MARTYR_NAME_RECORD",
        "TORTURE_CAMP",
        "MEMORIAL_OR_PLAQUE",
        "CONFIRMED_NO_KILLINGS_1971",
        "CORRECTION_OR_ADDENDUM",
    }
)

KILLING_CLAIM_REPORT_TYPES: frozenset[str] = frozenset(
    {
        "INDIVIDUAL_KILLING",
        "FORCED_DISAPPEARANCE",
        "TORTURE_CUSTODY_DEATH",
        "KILLING_OR_MASSACRE",
        "COMBAT_MARTYR",
        "BOMBING_SHELLING_ARSON",
        "REFUGEE_CAMP_DEATH",
        "BODDHOBHUMI_SITE",
        "MASS_GRAVE",
        "MARTYR_NAME_RECORD",
        "TORTURE_CAMP",
    }
)

HONEYPOT_FIELD_NAMES: tuple[str, ...] = ("website", "confirm_email")

URL_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "shorturl.at",
        "cutt.ly",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
        "s.id",
        "bl.ink",
        "v.gd",
        "qr.ae",
        "bit.do",
        "adf.ly",
        "mcaf.ee",
        "su.pr",
        "x.co",
        "short.io",
        "clck.ru",
    }
)

VERDICT_TIERS: tuple[str, ...] = (
    "TIER_1_CORROBORATED_PRIMARY",
    "TIER_2_PLAUSIBLE_PARTIAL",
    "TIER_3_NEEDS_HUMAN_REVIEW",
    "TIER_4_CONFIRMED_ZERO",
    "TIER_5_FLAGGED_REJECTED",
)

# ── Bangla Formatting & Normalization Helpers ────────────────────────────────

_EN_TO_BN_DIGITS = str.maketrans("0123456789", "০১২৩৪৫৬৭৮৯")
_BN_TO_EN_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")


def to_bengali_digits(value: Any) -> str:
    """Convert ASCII digits in a string/number to Bengali digits (০-৯)."""
    return str(value).translate(_EN_TO_BN_DIGITS)


def to_ascii_digits(value: str) -> str:
    """Convert Bengali digits (০-৯) to ASCII digits (0-9)."""
    return value.translate(_BN_TO_EN_DIGITS)


_DISTRICT_ALIASES: dict[str, str] = {
    "chapai nawabganj": "chapainababganj",
    "chapainawabganj": "chapainababganj",
    "chapainababganj": "chapainababganj",
    "nawabganj": "chapainababganj",
    "netrakona": "netrokona",
    "netrokona": "netrokona",
    "jessore": "jashore",
    "jashore": "jashore",
    "chittagong": "chattogram",
    "chattogram": "chattogram",
    "comilla": "cumilla",
    "cumilla": "cumilla",
    "barisal": "barishal",
    "barishal": "barishal",
    "bogra": "bogura",
    "bogura": "bogura",
    "cox's bazar": "cox-s-bazar",
    "coxs bazar": "cox-s-bazar",
    "coxsbazar": "cox-s-bazar",
    "cox-s-bazar": "cox-s-bazar",
    "brahmanbaria": "brahmanbaria",
    "b. baria": "brahmanbaria",
    "jhalokati": "jhalokathi",
    "jhalokathi": "jhalokathi",
    "jhalakati": "jhalokathi",
    "jhalakathi": "jhalokathi",
    "maulvibazar": "moulvibazar",
    "moulvibazar": "moulvibazar",
    "narsingdi": "narsingdi",
    "narshingdi": "narsingdi",
    "habiganj": "habiganj",
    "hobiganj": "habiganj",
    "kishoreganj": "kishoreganj",
    "kishorganj": "kishoreganj",
    "manikganj": "manikganj",
    "manikgonj": "manikganj",
    "munshiganj": "munshiganj",
    "munshigonj": "munshiganj",
    "narayanganj": "narayanganj",
    "narayangonj": "narayanganj",
    "sirajganj": "sirajganj",
    "sirajgonj": "sirajganj",
    "sunamganj": "sunamganj",
    "sunamgonj": "sunamganj",
    "gopalganj": "gopalganj",
    "gopalgonj": "gopalganj",
    "lakshmipur": "lakshmipur",
    "laxmipur": "lakshmipur",
    "khagrachhari": "khagrachhari",
    "khagrachari": "khagrachhari",
    "panchagarh": "panchagarh",
    "panchagar": "panchagarh",
    "satkhira": "satkhira",
    "shatkhira": "satkhira",
    "shariatpur": "shariatpur",
    "shariotpur": "shariatpur",
    "gaibandha": "gaibandha",
    "gaibanda": "gaibandha",
    "joypurhat": "joypurhat",
    "jaipurhat": "joypurhat",
    "jhenaidah": "jhenaidah",
    "jhenaidaha": "jhenaidah",
    "jhenidah": "jhenaidah",
    "chuadanga": "chuadanga",
    "chuyadanga": "chuadanga",
    "meherpur": "meherpur",
    "kushtia": "kushtia",
    "kustia": "kushtia",
    "khulna": "khulna",
    "dhaka": "dhaka",
    "dacca": "dhaka",
}


def normalize_district_key(name: str | None) -> str:
    """Normalize English/slug district name to canonical sampling-frame slug."""
    if not name:
        return ""
    raw = unicodedata.normalize("NFC", str(name)).strip().lower()
    raw = re.sub(r"\s+district$", "", raw)
    raw = re.sub(r"\s+জেলা$", "", raw)
    if raw in _DISTRICT_ALIASES:
        return _DISTRICT_ALIASES[raw]
    slug = re.sub(r"[^a-z0-9\u0980-\u09ff]+", "-", raw).strip("-")
    if slug in _DISTRICT_ALIASES:
        return _DISTRICT_ALIASES[slug]
    plain = raw.replace("'", "").replace("-", " ")
    plain = re.sub(r"\s+", " ", plain).strip()
    if plain in _DISTRICT_ALIASES:
        return _DISTRICT_ALIASES[plain]
    return slug


def normalize_upazila_key(name: str | None) -> str:
    """Normalize upazila/thana name for spatial & archive matching."""
    if not name:
        return ""
    raw = unicodedata.normalize("NFC", str(name)).strip().lower()
    raw = re.sub(r"\b(upazila|thana|model thana|pourashava|municipality|উপজেলা|থানা)\b", "", raw)
    raw = re.sub(r"[^a-z0-9\u0980-\u09ff]+", " ", raw).strip()
    return raw


# ── SQLite Schema & Persistence ──────────────────────────────────────────────

CREATE_GUARD_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS roster_guard_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS roster_used_nonces (
    nonce TEXT PRIMARY KEY,
    issued_at INTEGER NOT NULL,
    redeemed_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    subnet_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_used_nonces_expires
    ON roster_used_nonces(expires_at);

CREATE TABLE IF NOT EXISTS roster_rate_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subnet_hash TEXT NOT NULL,
    village_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_review',
    device_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_rate_log_subnet_time
    ON roster_rate_log(subnet_hash, created_at);

CREATE INDEX IF NOT EXISTS idx_rate_log_village_time
    ON roster_rate_log(village_id, status, created_at);

CREATE INDEX IF NOT EXISTS idx_rate_log_status_time
    ON roster_rate_log(status, created_at);

CREATE TABLE IF NOT EXISTS roster_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id TEXT UNIQUE NOT NULL,
    village_id TEXT NOT NULL,
    district TEXT NOT NULL DEFAULT '',
    upazila TEXT NOT NULL DEFAULT '',
    report_type TEXT NOT NULL,
    event_date_1971 TEXT NOT NULL DEFAULT '',
    deaths_min INTEGER NOT NULL DEFAULT 0,
    deaths_max INTEGER NOT NULL DEFAULT 0,
    martyr_names_json TEXT NOT NULL DEFAULT '[]',
    summary_text TEXT NOT NULL,
    normalized_summary TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_citation TEXT NOT NULL DEFAULT '',
    submitter_relation TEXT NOT NULL DEFAULT '',
    subnet_hash TEXT NOT NULL,
    device_hash TEXT NOT NULL DEFAULT '',
    verification_score INTEGER NOT NULL DEFAULT 0,
    verification_tier TEXT NOT NULL,
    verification_flags_json TEXT NOT NULL DEFAULT '[]',
    verification_detail_json TEXT NOT NULL DEFAULT '{}',
    corroborated_sites_json TEXT NOT NULL DEFAULT '[]',
    independent_witness_overlap INTEGER NOT NULL DEFAULT 0,
    matched_submission_ids_json TEXT NOT NULL DEFAULT '[]',
    moderation_status TEXT NOT NULL DEFAULT 'pending_review',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_village
    ON roster_submissions(village_id);

CREATE INDEX IF NOT EXISTS idx_submissions_sha256
    ON roster_submissions(content_sha256);

CREATE INDEX IF NOT EXISTS idx_submissions_created
    ON roster_submissions(created_at);

CREATE INDEX IF NOT EXISTS idx_submissions_moderation
    ON roster_submissions(moderation_status);

CREATE INDEX IF NOT EXISTS idx_submissions_subnet
    ON roster_submissions(subnet_hash);

CREATE TABLE IF NOT EXISTS roster_villages (
    village_id TEXT PRIMARY KEY,
    name_bn TEXT NOT NULL DEFAULT '',
    name_en TEXT NOT NULL DEFAULT '',
    village_type TEXT NOT NULL DEFAULT 'r',
    union_or_ward TEXT NOT NULL DEFAULT '',
    uow_type TEXT NOT NULL DEFAULT 'u',
    upazila TEXT NOT NULL DEFAULT '',
    district TEXT NOT NULL DEFAULT '',
    district_slug TEXT NOT NULL DEFAULT '',
    division TEXT NOT NULL DEFAULT '',
    sector_1971 INTEGER NOT NULL DEFAULT 0,
    liberation_date TEXT NOT NULL DEFAULT '',
    lat REAL,
    lon REAL,
    status TEXT NOT NULL DEFAULT 'U',
    nearest_site_km REAL,
    sites_5km INTEGER NOT NULL DEFAULT 0,
    nearest_site TEXT NOT NULL DEFAULT ''
);
"""


def required_setting(*names: str) -> str:
    """Return the first setting that is present. There are no built-in fallback keys."""
    for name in names:
        value = (os.getenv(name) or "").strip()
        if value:
            return value
    raise RuntimeError(f"Set {names[0]} before running (see .env.example).")


def add_column(conn: sqlite3.Connection, sql: str) -> None:
    """Run ALTER TABLE ... ADD COLUMN; another request may have just added the same column."""
    try:
        conn.execute(sql)
    except sqlite3.OperationalError as exc:
        if "duplicate column name" not in str(exc):
            raise


def _connect_sqlite(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = get_db_path(db_path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def guard_db_connection(db_path: str | Path | None = None):
    """Context manager yielding an initialized SQLite connection."""
    conn = _connect_sqlite(db_path)
    try:
        conn.executescript(CREATE_GUARD_TABLES_SQL)
        # Forward-compatible additive schema migrations for existing SQLite DBs
        rate_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(roster_rate_log)").fetchall()
        }
        if "device_hash" not in rate_cols:
            add_column(conn,
                "ALTER TABLE roster_rate_log ADD COLUMN device_hash TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_log_device_time "
            "ON roster_rate_log(device_hash, created_at)"
        )
        sub_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(roster_submissions)").fetchall()
        }
        if "device_hash" not in sub_cols:
            add_column(conn,
                "ALTER TABLE roster_submissions ADD COLUMN device_hash TEXT NOT NULL DEFAULT ''"
            )
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_guard_db(db_path: str | Path | None = None) -> Path:
    """Create all SQLite tables for the 7-layer 1971 guard service."""
    path = get_db_path(db_path)
    with guard_db_connection(path):
        pass
    return path


def _get_or_create_secret(
    conn: sqlite3.Connection,
    secret_key: str,
    now_ts: int,
) -> str:
    row = conn.execute(
        "SELECT secret_value FROM roster_guard_secrets WHERE secret_key = ?",
        (secret_key,),
    ).fetchone()
    if row is not None:
        return str(row["secret_value"])
    value = secrets.token_hex(32)
    conn.execute(
        "INSERT OR IGNORE INTO roster_guard_secrets (secret_key, secret_value, created_at) "
        "VALUES (?, ?, ?)",
        (secret_key, value, now_ts),
    )
    row = conn.execute(
        "SELECT secret_value FROM roster_guard_secrets WHERE secret_key = ?",
        (secret_key,),
    ).fetchone()
    return str(row["secret_value"]) if row is not None else value


def _get_hmac_secret(conn: sqlite3.Connection, now_ts: int) -> str:
    env_secret = os.getenv("BDFACTS_1971_HMAC_SECRET", "").strip()
    if env_secret:
        return env_secret
    return _get_or_create_secret(conn, "hmac_secret", now_ts)


def _get_pow_bits(difficulty: int | None = None) -> int:
    if difficulty is not None:
        return max(0, min(32, int(difficulty)))
    raw = os.getenv("BDFACTS_1971_POW_BITS", str(DEFAULT_POW_BITS)).strip()
    try:
        return max(0, min(32, int(raw)))
    except ValueError:
        return DEFAULT_POW_BITS


def _get_min_dwell_sec(min_dwell_sec: float | None = None) -> float:
    if min_dwell_sec is not None:
        return max(0.0, float(min_dwell_sec))
    raw = os.getenv("BDFACTS_1971_MIN_DWELL_SEC", str(DEFAULT_MIN_DWELL_SEC)).strip()
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_MIN_DWELL_SEC


def _get_challenge_ttl_sec(ttl_sec: int | None = None) -> int:
    if ttl_sec is not None:
        return max(10, int(ttl_sec))
    raw = os.getenv("BDFACTS_1971_CHALLENGE_TTL_SEC", str(DEFAULT_CHALLENGE_TTL_SEC)).strip()
    try:
        return max(10, int(raw))
    except ValueError:
        return DEFAULT_CHALLENGE_TTL_SEC


# ── Layer 1: Server-Signed Single-Use Proof-of-Work (Hashcash) ──────────────


def _sign_challenge_fields(
    hmac_secret: str,
    nonce: str,
    issued_at: int,
    difficulty: int,
) -> str:
    msg = f"names-1971-pow:v1:{nonce}:{issued_at}:{difficulty}"
    return hmac.new(hmac_secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def verify_pow_solution(nonce: str, solution: str | int, difficulty: int) -> tuple[bool, str]:
    """Verify SHA-256(f'{nonce}:{solution}') has at least `difficulty` leading zero bits."""
    if not isinstance(nonce, str) or not nonce or difficulty < 0 or difficulty > 256:
        return False, ""
    if solution is None or isinstance(solution, bool):
        return False, ""
    sol_str = str(solution).strip()
    if not sol_str or len(sol_str) > 128:
        return False, ""
    digest = hashlib.sha256(f"{nonce}:{sol_str}".encode()).digest()
    hex_digest = digest.hex()
    if difficulty == 0:
        return True, hex_digest
    digest_int = int.from_bytes(digest, "big")
    ok = (digest_int >> (256 - difficulty)) == 0
    return ok, hex_digest


def solve_challenge_pow(
    nonce: str,
    difficulty: int,
    max_iterations: int = 5_000_000,
) -> tuple[str, str]:
    """Solve a Hashcash challenge locally (useful for verification suites and tooling)."""
    for counter in range(max_iterations):
        sol = str(counter)
        ok, hex_digest = verify_pow_solution(nonce, sol, difficulty)
        if ok:
            return sol, hex_digest
    raise RuntimeError(f"Could not solve PoW (difficulty={difficulty}) within {max_iterations} iterations")


def issue_challenge(
    difficulty: int | None = None,
    *,
    db_path: str | Path | None = None,
    now: float | None = None,
    ttl_sec: int | None = None,
) -> dict[str, Any]:
    """Layer 1: Issue a server-signed, single-use Hashcash PoW challenge."""
    now_ts = int(now if now is not None else time.time())
    bits = _get_pow_bits(difficulty)
    ttl = _get_challenge_ttl_sec(ttl_sec)
    nonce = secrets.token_hex(16)
    with guard_db_connection(db_path) as conn:
        secret = _get_hmac_secret(conn, now_ts)
    signature = _sign_challenge_fields(secret, nonce, now_ts, bits)
    return {
        "nonce": nonce,
        "issued_at": now_ts,
        "expires_at": now_ts + ttl,
        "ttl_sec": ttl,
        "difficulty": bits,
        "algorithm": "sha256-leading-zero-bits",
        "pow_format": "sha256(nonce + ':' + solution)",
        "min_dwell_sec": _get_min_dwell_sec(),
        "signature": signature,
    }


# ── Layer 2: Human Dwell-Time & Honeypot Trap ───────────────────────────────


def check_honeypot_and_dwell(
    issued_at: float,
    honeypot_fields: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    min_dwell_sec: float | None = None,
) -> dict[str, Any]:
    """Layer 2: Reject non-empty honeypot fields and sub-human dwell times."""
    if honeypot_fields:
        for field_name in HONEYPOT_FIELD_NAMES:
            val = honeypot_fields.get(field_name)
            if val is not None and str(val).strip() != "":
                return {
                    "ok": False,
                    "code": "HONEYPOT_TRIGGERED",
                    "triggered_field": field_name,
                    "message_bn": "স্বয়ংক্রিয় বট জমা শনাক্ত হওয়ায় অনুরোধটি গ্রহণ করা হয়নি।",
                    "message_en": f"Honeypot trap field '{field_name}' was populated.",
                }

    now_ts = float(now if now is not None else time.time())
    if isinstance(issued_at, bool):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_TIMESTAMP",
            "message_bn": "চ্যালেঞ্জের সময়সূচি সঠিক নয়। অনুগ্রহ করে নতুন করে চেষ্টা করুন।",
            "message_en": "Invalid challenge issued_at timestamp.",
        }
    try:
        issued_ts = float(issued_at)
    except (TypeError, ValueError):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_TIMESTAMP",
            "message_bn": "চ্যালেঞ্জের সময়সূচি সঠিক নয়। অনুগ্রহ করে নতুন করে চেষ্টা করুন।",
            "message_en": "Invalid challenge issued_at timestamp.",
        }
    if not (math.isfinite(issued_ts) and math.isfinite(now_ts)):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_TIMESTAMP",
            "message_bn": "চ্যালেঞ্জের সময়সূচি সঠিক নয়। অনুগ্রহ করে নতুন করে চেষ্টা করুন।",
            "message_en": "Non-finite challenge timestamp.",
        }

    elapsed = now_ts - issued_ts
    min_dwell = _get_min_dwell_sec(min_dwell_sec)
    if elapsed < -5.0:
        return {
            "ok": False,
            "code": "CHALLENGE_FUTURE_TIMESTAMP",
            "elapsed_sec": round(elapsed, 3),
            "message_bn": "চ্যালেঞ্জের সময় অসংগতিপূর্ণ। অনুগ্রহ করে পৃষ্ঠাটি রিলোড করুন।",
            "message_en": "Challenge issued_at timestamp is in the future.",
        }
    if elapsed < min_dwell:
        min_bn = to_bengali_digits(math.ceil(min_dwell))
        return {
            "ok": False,
            "code": "BOT_TOO_FAST",
            "elapsed_sec": round(elapsed, 3),
            "min_dwell_sec": min_dwell,
            "message_bn": f"ফর্মটি খুব দ্রুত জমা দেওয়া হয়েছে। অনুগ্রহ করে অন্তত {min_bn} সেকেন্ড সময় নিয়ে তথ্য যাচাই করে আবার জমা দিন।",
            "message_en": f"Submission arrived in {elapsed:.2f}s, below minimum dwell time ({min_dwell:.1f}s).",
        }

    return {
        "ok": True,
        "code": "OK",
        "elapsed_sec": round(elapsed, 3),
        "min_dwell_sec": min_dwell,
        "message_bn": "মানব যাচাইকরণ ধাপ সফল হয়েছে।",
        "message_en": "Dwell-time and honeypot checks passed.",
    }


def verify_challenge(
    nonce: str,
    issued_at: int,
    difficulty: int,
    signature: str,
    pow_solution: str | int,
    *,
    honeypot_fields: dict[str, Any] | None = None,
    subnet_hash: str = "",
    db_path: str | Path | None = None,
    now: float | None = None,
    min_dwell_sec: float | None = None,
    ttl_sec: int | None = None,
    required_difficulty: int | None = None,
    consume: bool = True,
) -> dict[str, Any]:
    """Layers 1 & 2: Verify HMAC signature, honeypot, dwell time, expiry, PoW, and single-use replay."""
    now_ts = float(now if now is not None else time.time())
    now_int = int(now_ts)
    ttl = _get_challenge_ttl_sec(ttl_sec)
    min_required_bits = _get_pow_bits(required_difficulty) if required_difficulty is not None else 0

    # Layer 2a: Honeypot trap first (immediate bot drop)
    if honeypot_fields:
        for field_name in HONEYPOT_FIELD_NAMES:
            val = honeypot_fields.get(field_name)
            if val is not None and str(val).strip() != "":
                return {
                    "ok": False,
                    "code": "HONEYPOT_TRIGGERED",
                    "triggered_field": field_name,
                    "message_bn": "স্বয়ংক্রিয় বট জমা শনাক্ত হওয়ায় অনুরোধটি গ্রহণ করা হয়নি।",
                    "message_en": f"Honeypot trap field '{field_name}' was populated.",
                }

    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-fA-F]{16,128}", nonce):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_NONCE",
            "message_bn": "সুরক্ষা টোকেন সঠিক নয়। অনুগ্রহ করে নতুন করে চেষ্টা করুন।",
            "message_en": "Malformed challenge nonce.",
        }

    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", signature):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_SIGNATURE",
            "message_bn": "সুরক্ষা স্বাক্ষর যাচাই করা যায়নি। অনুগ্রহ করে পৃষ্ঠাটি রিলোড করুন।",
            "message_en": "Malformed HMAC challenge signature.",
        }

    if isinstance(issued_at, bool) or isinstance(difficulty, bool):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_PARAMS",
            "message_bn": "সুরক্ষা চ্যালেঞ্জের তথ্য অসম্পূর্ণ।",
            "message_en": "Invalid issued_at or difficulty.",
        }
    try:
        issued_int = int(issued_at)
        diff_int = int(difficulty)
    except (TypeError, ValueError, OverflowError):
        return {
            "ok": False,
            "code": "INVALID_CHALLENGE_PARAMS",
            "message_bn": "সুরক্ষা চ্যালেঞ্জের তথ্য অসম্পূর্ণ।",
            "message_en": "Invalid issued_at or difficulty.",
        }

    if diff_int < min_required_bits or diff_int > 32:
        return {
            "ok": False,
            "code": "INSUFFICIENT_POW_DIFFICULTY",
            "message_bn": "সুরক্ষা চ্যালেঞ্জের মানদণ্ড পূরণ হয়নি। নতুন চ্যালেঞ্জ নিন।",
            "message_en": f"Challenge difficulty {diff_int} is below required {min_required_bits}.",
        }

    with guard_db_connection(db_path) as conn:
        secret = _get_hmac_secret(conn, now_int)
        expected_sig = _sign_challenge_fields(secret, nonce, issued_int, diff_int)
        if not hmac.compare_digest(expected_sig, signature.lower()):
            return {
                "ok": False,
                "code": "INVALID_CHALLENGE_SIGNATURE",
                "message_bn": "সুরক্ষা স্বাক্ষর মেলেনি। অনুগ্রহ করে নতুন চ্যালেঞ্জ নিয়ে চেষ্টা করুন।",
                "message_en": "HMAC-SHA256 signature mismatch.",
            }

        elapsed = now_ts - issued_int
        if elapsed < -5.0:
            return {
                "ok": False,
                "code": "CHALLENGE_FUTURE_TIMESTAMP",
                "elapsed_sec": round(elapsed, 3),
                "message_bn": "চ্যালেঞ্জের সময় অসংগতিপূর্ণ। অনুগ্রহ করে নতুন চ্যালেঞ্জ নিন।",
                "message_en": "Challenge timestamp is in the future.",
            }

        if elapsed > ttl:
            return {
                "ok": False,
                "code": "CHALLENGE_EXPIRED",
                "elapsed_sec": round(elapsed, 3),
                "ttl_sec": ttl,
                "message_bn": "সুরক্ষা চ্যালেঞ্জটির মেয়াদ শেষ হয়ে গেছে। অনুগ্রহ করে নতুন করে জমা দিন।",
                "message_en": f"Challenge expired after {elapsed:.1f}s (TTL {ttl}s).",
            }

        # Layer 2b: Human dwell-time check
        dwell_res = check_honeypot_and_dwell(
            issued_int,
            honeypot_fields=None,
            now=now_ts,
            min_dwell_sec=min_dwell_sec,
        )
        if not dwell_res["ok"]:
            return dwell_res

        # Check PoW before burning nonce so bad solutions cannot silently burn a valid nonce
        pow_ok, pow_hash = verify_pow_solution(nonce, pow_solution, diff_int)
        if not pow_ok:
            return {
                "ok": False,
                "code": "INVALID_POW_SOLUTION",
                "pow_hash": pow_hash,
                "message_bn": "ব্রাউজার সুরক্ষা যাচাই (প্রুফ-অব-ওয়ার্ক) সম্পন্ন হয়নি। অনুগ্রহ করে আবার চেষ্টা করুন।",
                "message_en": f"SHA-256 PoW solution does not satisfy {diff_int} leading zero bits.",
            }

        # Opportunistic pruning of long-expired nonces (keep 24h after expiry for audit)
        conn.execute(
            "DELETE FROM roster_used_nonces WHERE expires_at < ?",
            (now_int - 86_400,),
        )

        # Atomic single-use replay protection
        if consume:
            try:
                conn.execute(
                    "INSERT INTO roster_used_nonces (nonce, issued_at, redeemed_at, expires_at, subnet_hash) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (nonce, issued_int, now_int, issued_int + ttl, subnet_hash[:64]),
                )
            except sqlite3.IntegrityError:
                return {
                    "ok": False,
                    "code": "CHALLENGE_REPLAYED",
                    "message_bn": "এই সুরক্ষা টোকেনটি আগেই ব্যবহৃত হয়েছে। নতুন করে চেষ্টা করুন।",
                    "message_en": "Challenge nonce has already been redeemed (replay blocked).",
                }
        else:
            existing = conn.execute(
                "SELECT 1 FROM roster_used_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            if existing is not None:
                return {
                    "ok": False,
                    "code": "CHALLENGE_REPLAYED",
                    "message_bn": "এই সুরক্ষা টোকেনটি আগেই ব্যবহৃত হয়েছে। নতুন করে চেষ্টা করুন।",
                    "message_en": "Challenge nonce has already been redeemed (replay blocked).",
                }

    return {
        "ok": True,
        "code": "OK",
        "elapsed_sec": round(elapsed, 3),
        "difficulty": diff_int,
        "pow_hash": pow_hash,
        "message_bn": "সুরক্ষা চ্যালেঞ্জ ও প্রুফ-অব-ওয়ার্ক সফলভাবে যাচাই হয়েছে।",
        "message_en": "Challenge signature, dwell time, PoW, and single-use check passed.",
    }


# ── Layer 3: Persistent Multi-Window SQLite Rate Limits ──────────────────────


def extract_ip_subnet(client_ip: str | None) -> str:
    """Normalize client IP to /24 (IPv4) or /48 (IPv6) CIDR without storing raw IP."""
    if not client_ip:
        return "unknown/0"
    raw = str(client_ip).split(",")[0].strip()
    if not raw:
        return "unknown/0"
    # Strip bracketed IPv6 with port or IPv4:port
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    elif raw.count(":") == 1 and "." in raw:
        raw = raw.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return "unknown/0"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        net = ipaddress.ip_network(f"{addr}/24", strict=False)
        return str(net)
    net = ipaddress.ip_network(f"{addr}/48", strict=False)
    return str(net)


def _utc_day_str(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")


def _hmac_subnet(salt: str, subnet_cidr: str) -> str:
    return hmac.new(
        salt.encode(),
        f"names-1971-subnet:{subnet_cidr}".encode(),
        hashlib.sha256,
    ).hexdigest()[:32]


def _hmac_device(salt: str, device_token: str) -> str:
    return hmac.new(
        salt.encode(),
        f"names-1971-device:{device_token}".encode(),
        hashlib.sha256,
    ).hexdigest()[:32]


def hash_ip_subnet(
    client_ip: str | None,
    *,
    day_utc: str | None = None,
    db_path: str | Path | None = None,
    now: float | None = None,
) -> str:
    """Hash client IP /24 (IPv4) or /48 (IPv6) with a daily rotating secret salt."""
    now_ts = float(now if now is not None else time.time())
    day = day_utc or _utc_day_str(now_ts)
    subnet = extract_ip_subnet(client_ip)
    with guard_db_connection(db_path) as conn:
        salt = _get_or_create_secret(conn, f"ip_salt:{day}", int(now_ts))
    return _hmac_subnet(salt, subnet)


def _get_window_subnet_hashes(
    conn: sqlite3.Connection,
    subnet_cidr: str,
    now_ts: float,
    lookback_days: int = 31,
) -> tuple[str, list[str]]:
    """Return (today_hash, all_hashes_over_lookback_window) using daily rotating salts.

    Salts older than 32 days are pruned so historical subnet hashes become permanently unlinkable.
    """
    now_int = int(now_ts)
    today_dt = datetime.fromtimestamp(now_ts, tz=UTC).date()
    today_str = today_dt.strftime("%Y-%m-%d")
    today_salt = _get_or_create_secret(conn, f"ip_salt:{today_str}", now_int)
    today_hash = _hmac_subnet(today_salt, subnet_cidr)

    cutoff_dt = today_dt - timedelta(days=lookback_days + 1)
    cutoff_key = f"ip_salt:{cutoff_dt.strftime('%Y-%m-%d')}"
    conn.execute(
        "DELETE FROM roster_guard_secrets WHERE secret_key LIKE 'ip_salt:%' AND secret_key < ?",
        (cutoff_key,),
    )

    min_key = f"ip_salt:{(today_dt - timedelta(days=lookback_days)).strftime('%Y-%m-%d')}"
    rows = conn.execute(
        "SELECT secret_key, secret_value FROM roster_guard_secrets "
        "WHERE secret_key >= ? AND secret_key LIKE 'ip_salt:%'",
        (min_key,),
    ).fetchall()
    hashes: list[str] = []
    seen: set[str] = set()
    for row in rows:
        h = _hmac_subnet(str(row["secret_value"]), subnet_cidr)
        if h not in seen:
            seen.add(h)
            hashes.append(h)
    if today_hash not in seen:
        hashes.append(today_hash)
    return today_hash, hashes


def _get_window_device_hashes(
    conn: sqlite3.Connection,
    device_token: str,
    now_ts: float,
    lookback_days: int = 31,
) -> tuple[str, list[str]]:
    """Return (today_device_hash, all_device_hashes_over_lookback_window) using daily rotating salts."""
    now_int = int(now_ts)
    today_dt = datetime.fromtimestamp(now_ts, tz=UTC).date()
    today_str = today_dt.strftime("%Y-%m-%d")
    today_salt = _get_or_create_secret(conn, f"ip_salt:{today_str}", now_int)
    today_hash = _hmac_device(today_salt, device_token)

    min_key = f"ip_salt:{(today_dt - timedelta(days=lookback_days)).strftime('%Y-%m-%d')}"
    rows = conn.execute(
        "SELECT secret_key, secret_value FROM roster_guard_secrets "
        "WHERE secret_key >= ? AND secret_key LIKE 'ip_salt:%'",
        (min_key,),
    ).fetchall()
    hashes: list[str] = []
    seen: set[str] = set()
    for row in rows:
        h = _hmac_device(str(row["secret_value"]), device_token)
        if h not in seen:
            seen.add(h)
            hashes.append(h)
    if today_hash not in seen:
        hashes.append(today_hash)
    return today_hash, hashes


def check_rate_limits(
    client_ip: str | None,
    village_id: str = "",
    *,
    db_path: str | Path | None = None,
    now: float | None = None,
    limits: dict[str, int] | None = None,
    soft_queue: bool = False,
    device_token: str | None = None,
) -> dict[str, Any]:
    """Layer 3: Enforce subnet 1h/24h/30d, per-village 24h flood lock, and global 24h circuit-breaker.

    Supports CGNAT rural fairness & viral-day soft-queueing: when ``soft_queue=True``,
    over-limit submissions (e.g. shared Grameenphone/Robi/Banglalink carrier NAT courtyard
    gatherings or high-volume commemorative days) return ``allowed=True, queued_for_review=True``
    with ``queue_reason="CGNAT_OR_HIGH_VOLUME_SOFT_QUEUE"`` instead of hard-dropping testimony.
    When ``soft_queue=False`` (default), strict deterministic per-IP/per-village limits apply.
    """
    cfg = dict(DEFAULT_RATE_LIMITS)
    if limits:
        cfg.update(limits)
    now_ts = float(now if now is not None else time.time())
    now_int = int(now_ts)
    subnet_cidr = extract_ip_subnet(client_ip)
    clean_vid = (village_id or "").strip()
    clean_device_token = (device_token or "").strip()

    t_1h = now_int - 3_600
    t_24h = now_int - 86_400
    t_30d = now_int - 30 * 86_400

    today_device_hash = ""
    device_1h = 0
    device_24h = 0
    device_30d = 0

    with guard_db_connection(db_path) as conn:
        today_hash, window_hashes = _get_window_subnet_hashes(conn, subnet_cidr, now_ts, lookback_days=31)
        placeholders = ",".join("?" for _ in window_hashes)

        subnet_1h = int(
            conn.execute(
                f"SELECT COUNT(*) FROM roster_rate_log WHERE subnet_hash IN ({placeholders}) AND created_at >= ?",
                (*window_hashes, t_1h),
            ).fetchone()[0]
        )
        subnet_24h = int(
            conn.execute(
                f"SELECT COUNT(*) FROM roster_rate_log WHERE subnet_hash IN ({placeholders}) AND created_at >= ?",
                (*window_hashes, t_24h),
            ).fetchone()[0]
        )
        subnet_30d = int(
            conn.execute(
                f"SELECT COUNT(*) FROM roster_rate_log WHERE subnet_hash IN ({placeholders}) AND created_at >= ?",
                (*window_hashes, t_30d),
            ).fetchone()[0]
        )

        if clean_device_token:
            today_device_hash, device_window_hashes = _get_window_device_hashes(
                conn, clean_device_token, now_ts, lookback_days=31
            )
            dev_placeholders = ",".join("?" for _ in device_window_hashes)
            device_1h = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM roster_rate_log "
                    f"WHERE device_hash IN ({dev_placeholders}) AND created_at >= ?",
                    (*device_window_hashes, t_1h),
                ).fetchone()[0]
            )
            device_24h = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM roster_rate_log "
                    f"WHERE device_hash IN ({dev_placeholders}) AND created_at >= ?",
                    (*device_window_hashes, t_24h),
                ).fetchone()[0]
            )
            device_30d = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM roster_rate_log "
                    f"WHERE device_hash IN ({dev_placeholders}) AND created_at >= ?",
                    (*device_window_hashes, t_30d),
                ).fetchone()[0]
            )

        village_24h = 0
        if clean_vid:
            village_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM roster_rate_log "
                    "WHERE village_id = ? AND status IN ('pending_review', 'needs_human_review') AND created_at >= ?",
                    (clean_vid, t_24h),
                ).fetchone()[0]
            )

        global_24h = int(
            conn.execute(
                "SELECT COUNT(*) FROM roster_rate_log "
                "WHERE status IN ('pending_review', 'needs_human_review') AND created_at >= ?",
                (t_24h,),
            ).fetchone()[0]
        )

    counts = {
        "subnet_1h": subnet_1h,
        "subnet_24h": subnet_24h,
        "subnet_30d": subnet_30d,
        "village_24h": village_24h,
        "global_24h": global_24h,
        "device_1h": device_1h,
        "device_24h": device_24h,
        "device_30d": device_30d,
    }

    triggered: tuple[str, int, str, str] | None = None

    if global_24h >= cfg["global_daily_cap"]:
        triggered = (
            "GLOBAL_DAILY_CIRCUIT_BREAKER",
            3600,
            (
                f"আজকের জাতীয় পর্যালোচনা সীমা ({to_bengali_digits(cfg['global_daily_cap'])}টি প্রতিবেদন) "
                "পূর্ণ হয়েছে। অনুগ্রহ করে কিছু সময় পর আবার চেষ্টা করুন।"
            ),
            f"Global daily unreviewed submission cap ({cfg['global_daily_cap']}/24h) reached.",
        )
    elif clean_vid and village_24h >= cfg["per_village_day"]:
        triggered = (
            "VILLAGE_FLOOD_LOCK",
            3600,
            (
                f"এই গ্রাম/মহল্লার জন্য গত ২৪ ঘণ্টায় সর্বোচ্চ {to_bengali_digits(cfg['per_village_day'])}টি "
                "প্রতিবেদন জমা পড়েছে। সম্পাদকীয় পর্যালোচনা শেষে আবার জমা দেওয়া যাবে।"
            ),
            f"Per-village flood lock triggered ({cfg['per_village_day']} pending/24h for {clean_vid}).",
        )
    elif today_device_hash and device_1h >= cfg["per_subnet_hour"]:
        triggered = (
            "RATE_LIMIT_DEVICE_HOUR",
            3600,
            (
                f"একই ডিভাইস থেকে ঘণ্টায় সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_hour'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়। অনুগ্রহ করে এক ঘণ্টা পর চেষ্টা করুন।"
            ),
            f"Hourly device rate limit reached ({cfg['per_subnet_hour']}/hour).",
        )
    elif today_device_hash and device_24h >= cfg["per_subnet_day"]:
        triggered = (
            "RATE_LIMIT_DEVICE_DAY",
            86400,
            (
                f"একই ডিভাইস থেকে ২৪ ঘণ্টায় সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_day'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়। অনুগ্রহ করে আগামীকাল চেষ্টা করুন।"
            ),
            f"Daily device rate limit reached ({cfg['per_subnet_day']}/24h).",
        )
    elif today_device_hash and device_30d >= cfg["per_subnet_30d"]:
        triggered = (
            "RATE_LIMIT_DEVICE_30D",
            86400,
            (
                f"একই ডিভাইস থেকে ৩০ দিনে সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_30d'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়।"
            ),
            f"30-day device rate limit reached ({cfg['per_subnet_30d']}/30d).",
        )
    elif subnet_1h >= cfg["per_subnet_hour"]:
        triggered = (
            "RATE_LIMIT_SUBNET_HOUR",
            3600,
            (
                f"একই নেটওয়ার্ক থেকে ঘণ্টায় সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_hour'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়। অনুগ্রহ করে এক ঘণ্টা পর চেষ্টা করুন।"
            ),
            f"Hourly subnet rate limit reached ({cfg['per_subnet_hour']}/hour).",
        )
    elif subnet_24h >= cfg["per_subnet_day"]:
        triggered = (
            "RATE_LIMIT_SUBNET_DAY",
            86400,
            (
                f"একই নেটওয়ার্ক থেকে ২৪ ঘণ্টায় সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_day'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়। অনুগ্রহ করে আগামীকাল চেষ্টা করুন।"
            ),
            f"Daily subnet rate limit reached ({cfg['per_subnet_day']}/24h).",
        )
    elif subnet_30d >= cfg["per_subnet_30d"]:
        triggered = (
            "RATE_LIMIT_SUBNET_30D",
            86400,
            (
                f"একই নেটওয়ার্ক থেকে ৩০ দিনে সর্বোচ্চ {to_bengali_digits(cfg['per_subnet_30d'])}টি "
                "প্রতিবেদন জমা দেওয়া যায়।"
            ),
            f"30-day subnet rate limit reached ({cfg['per_subnet_30d']}/30d).",
        )

    if triggered is not None:
        limit_code, retry_after_sec, msg_bn, msg_en = triggered
        if soft_queue:
            return {
                "ok": True,
                "allowed": True,
                "queued_for_review": True,
                "queue_reason": "CGNAT_OR_HIGH_VOLUME_SOFT_QUEUE",
                "code": "CGNAT_OR_HIGH_VOLUME_SOFT_QUEUE",
                "triggered_limit_code": limit_code,
                "subnet_hash": today_hash,
                "device_hash": today_device_hash,
                "counts": counts,
                "limits": cfg,
                "retry_after_sec": 0,
                "message_bn": (
                    "একই মোবাইল নেটওয়ার্ক বা অধিক চাপের কারণে আপনার সাক্ষ্য বাতিল না করে "
                    "নিরাপদে পর্যালোচনা সারিতে সংরক্ষণ করা হয়েছে।"
                ),
                "message_en": (
                    f"Soft-queued for review instead of hard-dropping ({limit_code}); "
                    "preserves testimony from shared carrier NAT networks and high-volume days."
                ),
            }
        return {
            "ok": False,
            "allowed": False,
            "queued_for_review": False,
            "queue_reason": None,
            "code": limit_code,
            "subnet_hash": today_hash,
            "device_hash": today_device_hash,
            "counts": counts,
            "limits": cfg,
            "retry_after_sec": retry_after_sec,
            "message_bn": msg_bn,
            "message_en": msg_en,
        }

    return {
        "ok": True,
        "allowed": True,
        "queued_for_review": False,
        "queue_reason": None,
        "code": "OK",
        "subnet_hash": today_hash,
        "device_hash": today_device_hash,
        "counts": counts,
        "limits": cfg,
        "retry_after_sec": 0,
        "message_bn": "হার-সীমা যাচাই সফল হয়েছে।",
        "message_en": "All rate limit windows within bounds.",
    }


check_rate_limit = check_rate_limits


def record_rate_event(
    subnet_hash: str,
    village_id: str = "",
    status: str = "pending_review",
    *,
    device_hash: str = "",
    db_path: str | Path | None = None,
    now: float | None = None,
) -> None:
    """Record a submission event into `roster_rate_log`."""
    now_int = int(now if now is not None else time.time())
    with guard_db_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO roster_rate_log (subnet_hash, village_id, created_at, status, device_hash) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                subnet_hash[:64],
                (village_id or "").strip()[:64],
                now_int,
                status,
                (device_hash or "").strip()[:64],
            ),
        )


# ── Layer 4: Strict Sanitization & Injection / Exploit / Living-PII Defense ──

_SCRIPT_STYLE_RE = re.compile(r"<(script|style|iframe|object|embed)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_UNCLOSED_TAG_RE = re.compile(r"<[A-Za-z/!][^>]*\Z")
_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)
_NON_BN_ZW_RE = re.compile(r"(?<![\u0980-\u09ff])[\u200b\u200c\u200d]+|[\u200b\u200c\u200d]+(?![\u0980-\u09ff])")
_EXPLOIT_PAYLOAD_RE = re.compile(
    r"(?:javascript\s*:|vbscript\s*:|data\s*:\s*text/html|on(?:error|load|click|mouseover)\s*=|<\s*script\b)",
    re.IGNORECASE,
)

# Living-person PII patterns (BD mobile in ASCII or Bengali digits, email, BD 10/13/17-digit NID)
_BD_PHONE_RE = re.compile(
    r"(?<![0-9০-৯])"
    r"(?:\(?(?:\+|00|০০)?\s?(?:88|৮৮)[\s\-.)]{0,2}[0০]|\(?(?:\+|00|০০)?\s?(?:880|৮৮০)[\s\-.)]{0,2}|\(?[0০])"
    r"[1১][\s\-.)]{0,2}[3-9৩-৯][\s\-.)]{0,2}[0-9০-৯](?:[\s\-.]?[0-9০-৯]){7}"
    r"(?![0-9০-৯])"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")
_BD_NID_LABELED_RE = re.compile(
    r"(?:nid|national\s*id|এনআইডি|জাতীয়\s*পরিচয়পত্র|পরিচয়পত্র\s*নং?)[\s:#\-]*([0-9০-৯]{10}|[0-9০-৯]{13}|[0-9০-৯]{17})(?![0-9০-৯])",
    re.IGNORECASE,
)
_BD_NID_BARE_RE = re.compile(r"(?<![0-9০-৯])(?:[0-9০-৯]{17}|[0-9০-৯]{13}|[0-9০-৯]{10})(?![0-9০-৯])")

_PII_REDACTION_TOKEN = "[ব্যক্তিগত তথ্য অপসারিত]"

_MARTYR_NAME_SAFE_RE = re.compile(r"[^\u0980-\u09ff\u200c\u200dA-Za-z0-9\s.\-'(),/ঃংঁ]")


def strip_unsafe_markup(text: str) -> tuple[str, list[str]]:
    """Strip HTML/script/control chars while preserving valid Bengali Unicode conjuncts."""
    flags: list[str] = []
    raw = unicodedata.normalize("NFC", str(text))
    decoded = html.unescape(raw)
    if _EXPLOIT_PAYLOAD_RE.search(decoded) or _SCRIPT_STYLE_RE.search(decoded):
        flags.append("STRIPPED_SCRIPT_OR_EVENT_PAYLOAD")
    cleaned = _SCRIPT_STYLE_RE.sub(" ", decoded)
    if _HTML_TAG_RE.search(cleaned):
        flags.append("STRIPPED_HTML_TAGS")
        cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _UNCLOSED_TAG_RE.sub(" ", cleaned)
    cleaned = _EXPLOIT_PAYLOAD_RE.sub(" ", cleaned)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _NON_BN_ZW_RE.sub("", cleaned)
    cleaned = re.sub(r"[ \t\r\f\v]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip(), flags


def redact_living_pii(text: str) -> tuple[str, list[str]]:
    """Redact living-person BD phone numbers, emails, and NIDs from public text."""
    detected: list[str] = []
    out = text

    if _EMAIL_RE.search(out):
        detected.append("EMAIL")
        out = _EMAIL_RE.sub(_PII_REDACTION_TOKEN, out)

    if _BD_PHONE_RE.search(out):
        detected.append("BD_PHONE")
        out = _BD_PHONE_RE.sub(_PII_REDACTION_TOKEN, out)

    if _BD_NID_LABELED_RE.search(out):
        detected.append("BD_NID")
        out = _BD_NID_LABELED_RE.sub(_PII_REDACTION_TOKEN, out)

    # Check bare 10/13/17-digit sequences (excluding years or formatted phone-like already redacted)
    def _nid_repl(match: re.Match[str]) -> str:
        digits = to_ascii_digits(match.group(0))
        # Avoid false-positive on 10-digit ISO-like compact strings starting with 1971 if clearly a year-pair
        if len(digits) in (10, 13, 17):
            if "BD_NID" not in detected:
                detected.append("BD_NID")
            return _PII_REDACTION_TOKEN
        return match.group(0)

    out = _BD_NID_BARE_RE.sub(_nid_repl, out)
    return out, detected


def validate_source_url(url: str | None) -> tuple[bool, str, str]:
    """Strictly validate optional source_url: https:// only, no localhost/private IPs/shorteners."""
    if url is None:
        return True, "", ""
    raw = str(url).strip()
    if not raw:
        return True, "", ""
    if len(raw) > 1000:
        return False, "", "SOURCE_URL_TOO_LONG"
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return False, "", "INVALID_SOURCE_URL_CHARS"

    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:", "file:", "ftp:", "http:")):
        return False, "", "SOURCE_URL_HTTPS_ONLY"

    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False, "", "INVALID_SOURCE_URL"

    if parsed.scheme.lower() != "https":
        return False, "", "SOURCE_URL_HTTPS_ONLY"
    if parsed.username or parsed.password:
        return False, "", "SOURCE_URL_CREDENTIALS_FORBIDDEN"

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return False, "", "INVALID_SOURCE_URL_HOST"

    if host in ("localhost", "localhost.localdomain") or host.endswith(
        (".local", ".internal", ".localhost", ".home.arpa", ".lan")
    ):
        return False, "", "SOURCE_URL_PRIVATE_HOST"

    # Reject any raw IP literal (especially private/loopback/link-local/reserved)
    try:
        ipaddress.ip_address(host)
        return False, "", "SOURCE_URL_IP_LITERAL_FORBIDDEN"
    except ValueError:
        pass

    # Reject known URL shorteners (including subdomains of shorteners)
    for shortener in URL_SHORTENER_DOMAINS:
        if host == shortener or host.endswith("." + shortener):
            return False, "", "SOURCE_URL_SHORTENER_FORBIDDEN"

    return True, raw, ""


def _parse_int_bound(value: Any, field_name: str) -> tuple[bool, int, str]:
    if value is None or value == "":
        return True, 0, ""
    if isinstance(value, bool):
        return False, 0, f"INVALID_{field_name.upper()}"
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return False, 0, f"INVALID_{field_name.upper()}"
        num = int(value)
    elif isinstance(value, int):
        num = value
    elif isinstance(value, str):
        ascii_val = to_ascii_digits(value.strip()).replace(",", "")
        if not re.fullmatch(r"-?\d+", ascii_val):
            return False, 0, f"INVALID_{field_name.upper()}"
        num = int(ascii_val)
    else:
        return False, 0, f"INVALID_{field_name.upper()}"

    if num < 0 or num > MAX_DEATHS_BOUND:
        return False, 0, f"{field_name.upper()}_OUT_OF_BOUNDS"
    return True, num, ""


def _normalize_report_type(raw: Any) -> str:
    if not raw:
        return "KILLING_OR_MASSACRE"
    val = re.sub(r"[^A-Za-z0-9]+", "_", str(raw).strip().upper()).strip("_")
    aliases = {
        "KILLING": "KILLING_OR_MASSACRE",
        "MASSACRE": "KILLING_OR_MASSACRE",
        "BODDHOBHUMI": "BODDHOBHUMI_SITE",
        "KILLING_FIELD": "BODDHOBHUMI_SITE",
        "MARTYR": "MARTYR_NAME_RECORD",
        "MARTYRS": "MARTYR_NAME_RECORD",
        "NO_KILLINGS": "CONFIRMED_NO_KILLINGS_1971",
        "NO_KILLING_1971": "CONFIRMED_NO_KILLINGS_1971",
        "ZERO_KILLINGS": "CONFIRMED_NO_KILLINGS_1971",
        "PLAQUE": "MEMORIAL_OR_PLAQUE",
        "MEMORIAL": "MEMORIAL_OR_PLAQUE",
        "CORRECTION": "CORRECTION_OR_ADDENDUM",
    }
    return aliases.get(val, val)


def sanitize_submission(
    payload: dict[str, Any],
    *,
    block_on_pii: bool = False,
) -> dict[str, Any]:
    """Layer 4: Strictly sanitize and validate a citizen archive submission payload."""
    errors: list[str] = []
    security_flags: list[str] = []
    pii_redacted: list[str] = []

    if not isinstance(payload, dict):
        return {
            "ok": False,
            "code": "INVALID_PAYLOAD",
            "errors": ["INVALID_PAYLOAD"],
            "sanitized": None,
            "security_flags": [],
            "pii_redacted": [],
            "message_bn": "জমা দেওয়া তথ্যের কাঠামো সঠিক নয়।",
            "message_en": "Submission payload must be a JSON object.",
        }

    # Village ID
    raw_vid = str(payload.get("village_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", raw_vid):
        errors.append("INVALID_VILLAGE_ID_FORMAT")

    # Report type
    report_type = _normalize_report_type(payload.get("report_type"))
    if report_type not in VALID_REPORT_TYPES:
        errors.append("INVALID_REPORT_TYPE")

    # Summary text (accepts summary_text or summary)
    raw_summary = payload.get("summary_text")
    if raw_summary is None:
        raw_summary = payload.get("summary", "")
    summary_clean, s_flags = strip_unsafe_markup(str(raw_summary))
    security_flags.extend(s_flags)
    summary_clean, s_pii = redact_living_pii(summary_clean)
    pii_redacted.extend(s_pii)

    if len(summary_clean) > 2500:
        summary_clean = summary_clean[:2500].rstrip()
        security_flags.append("SUMMARY_TRUNCATED_TO_MAX_LEN")

    min_len = 10 if report_type == "CONFIRMED_NO_KILLINGS_1971" else 15
    if len(summary_clean) < min_len:
        errors.append("SUMMARY_TOO_SHORT")

    # Optional text fields
    district_clean, d_flags = strip_unsafe_markup(str(payload.get("district") or ""))
    security_flags.extend(d_flags)
    district_clean = district_clean[:120]

    upazila_clean, u_flags = strip_unsafe_markup(str(payload.get("upazila") or ""))
    security_flags.extend(u_flags)
    upazila_clean = upazila_clean[:120]

    citation_clean, c_flags = strip_unsafe_markup(str(payload.get("source_citation") or ""))
    security_flags.extend(c_flags)
    citation_clean, c_pii = redact_living_pii(citation_clean)
    pii_redacted.extend(c_pii)
    citation_clean = citation_clean[:500]

    relation_clean, r_flags = strip_unsafe_markup(str(payload.get("submitter_relation") or ""))
    security_flags.extend(r_flags)
    relation_clean, r_pii = redact_living_pii(relation_clean)
    pii_redacted.extend(r_pii)
    relation_clean = relation_clean[:120]

    # Event date string (normalized to ASCII digits for parsing)
    raw_date = str(payload.get("event_date_1971") or payload.get("date_1971") or "").strip()
    date_clean, _ = strip_unsafe_markup(raw_date)
    date_clean = to_ascii_digits(date_clean)[:32]

    # Source URL strict HTTPS check
    url_ok, url_clean, url_err = validate_source_url(payload.get("source_url"))
    if not url_ok:
        errors.append(url_err)

    # Integer death bounds: 0 <= deaths_min <= deaths_max <= 100000
    min_ok, deaths_min, min_err = _parse_int_bound(payload.get("deaths_min"), "deaths_min")
    if not min_ok:
        errors.append(min_err)

    raw_dmax = payload.get("deaths_max")
    if raw_dmax is None or raw_dmax == "":
        deaths_max = deaths_min
        max_ok, max_err = True, ""
    else:
        max_ok, deaths_max, max_err = _parse_int_bound(raw_dmax, "deaths_max")
    if not max_ok:
        errors.append(max_err)

    if min_ok and max_ok and deaths_min > deaths_max:
        errors.append("INVALID_DEATH_BOUNDS")

    # Deceased 1971 martyr names (Bangla + English welcomed, living PII stripped!)
    raw_martyrs = payload.get("martyr_names") or []
    if isinstance(raw_martyrs, str):
        raw_martyrs = [part.strip() for part in re.split(r"[\n,;]+", raw_martyrs) if part.strip()]
    elif not isinstance(raw_martyrs, list):
        errors.append("INVALID_MARTYR_NAMES_TYPE")
        raw_martyrs = []

    martyr_names: list[str] = []
    seen_martyrs: set[str] = set()
    for item in raw_martyrs[:50]:
        name_clean, m_flags = strip_unsafe_markup(str(item))
        security_flags.extend(m_flags)
        name_clean, m_pii = redact_living_pii(name_clean)
        pii_redacted.extend(m_pii)
        if _PII_REDACTION_TOKEN in name_clean:
            continue
        name_clean = _MARTYR_NAME_SAFE_RE.sub("", name_clean).strip()
        name_clean = re.sub(r"\s+", " ", name_clean)[:120]
        if len(name_clean) >= 2:
            norm_key = name_clean.lower()
            if norm_key not in seen_martyrs:
                seen_martyrs.add(norm_key)
                martyr_names.append(name_clean)

    # Deduplicate flags preserving order
    security_flags = list(dict.fromkeys(security_flags))
    pii_redacted = list(dict.fromkeys(pii_redacted))

    if pii_redacted and block_on_pii:
        errors.append("LIVING_PII_DETECTED")

    sanitized = {
        "village_id": raw_vid,
        "district": district_clean,
        "upazila": upazila_clean,
        "report_type": report_type,
        "event_date_1971": date_clean,
        "deaths_min": deaths_min,
        "deaths_max": deaths_max,
        "martyr_names": martyr_names,
        "summary_text": summary_clean,
        "source_url": url_clean,
        "source_citation": citation_clean,
        "submitter_relation": relation_clean,
    }

    if errors:
        return {
            "ok": False,
            "code": errors[0],
            "errors": errors,
            "sanitized": sanitized,
            "security_flags": security_flags,
            "pii_redacted": pii_redacted,
            "message_bn": "জমা দেওয়া তথ্যে অগ্রহণযোগ্য মান বা অসংগতি পাওয়া গেছে। অনুগ্রহ করে তথ্য সংশোধন করে আবার চেষ্টা করুন।",
            "message_en": f"Validation failed: {', '.join(errors)}.",
        }

    return {
        "ok": True,
        "code": "OK",
        "errors": [],
        "sanitized": sanitized,
        "security_flags": security_flags,
        "pii_redacted": pii_redacted,
        "message_bn": "তথ্য পরিশোধন ও নিরাপত্তা যাচাই সফল হয়েছে।",
        "message_en": "Sanitization and validation passed.",
    }


# ── Bangla Martyr Name Normalizer & Person Deduplication Scorer ──────────────

_HONORIFIC_PUNCT_PREFIX_RE = re.compile(
    r"^(?:মোঃ|মো\.|মো:|ডাঃ|ডা\.|ডঃ|ড\.|ড:|mohd\.|md\.|dr\.|prof\.)\s*",
    re.IGNORECASE,
)

_HONORIFIC_WORD_PREFIX_RE = re.compile(
    r"^(?:মোহাম্মদ|মুহাম্মদ|মোহম্মদ|শহীদ|শহিদ|শ্রী|হাজী|হাজি|অধ্যাপক|আলহাজ্ব|আলহাজ|"
    r"mohammad|muhammad|shaheed|shahid|prof|dr|md|shree|sri|haji|alhaj)\s+",
    re.IGNORECASE,
)

_UDDIN_VARIANT_RE = re.compile(r"উ(?:দ্দ[িী]|দদ[িী])ন")
_PLAIN_ANTASTHA_JA_RE = re.compile(r"(?<!\u09cd)\u09af(?!\u09bc)")
_PHONETIC_FOLD_TRANS = str.maketrans(
    {
        "\u09c0": "\u09bf",  # ী -> ি
        "\u0988": "\u0987",  # ঈ -> ই
        "\u09c2": "\u09c1",  # ূ -> ু
        "\u098a": "\u0989",  # ঊ -> উ
        "\u09a3": "\u09a8",  # ণ -> ন
        "\u09b6": "\u09b8",  # শ -> স
        "\u09b7": "\u09b8",  # ষ -> স
        "\u09dc": "\u09b0",  # precomposed ড় -> র
        "\u09dd": "\u09b0",  # precomposed ঢ় -> র
    }
)


def normalize_bangla_martyr_name(name: str) -> dict[str, str]:
    """Normalize a Bangla/English martyr name without ever discarding the raw witness spelling.

    - Preserves ``raw_name`` verbatim (outer whitespace trimmed).
    - Strips stacked Bangla & English honorific prefixes (মোঃ, মো., মোহাম্মদ, মুহাম্মদ,
      শহীদ, শ্রী, হাজী, ড., অধ্যাপক, আলহাজ্ব, Md., Shaheed, Dr., Prof., etc.).
    - Normalizes orthographic variants in ``phonetic_key`` (ি/ী->ি, ু/ূ->ু, ন/ণ->ন,
      শ/ষ/স->স, জ/য->জ preserving য়/্য, ড়/র->র, উদ্দিন/উদ্দীন/উদদিন->উদ্দিন)
      while keeping ``\u200c``/``\u200d`` conjunct joiners intact.
    """
    raw_name = str(name or "").strip()
    if not raw_name:
        return {"raw_name": "", "canonical_name": "", "phonetic_key": ""}

    cleaned = unicodedata.normalize("NFC", raw_name)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    # Iteratively strip honorific prefixes, never stripping to an empty string
    while True:
        stripped = _HONORIFIC_PUNCT_PREFIX_RE.sub("", cleaned, count=1).strip()
        if stripped != cleaned and stripped:
            cleaned = stripped
            continue
        stripped = _HONORIFIC_WORD_PREFIX_RE.sub("", cleaned, count=1).strip()
        if stripped != cleaned and stripped:
            cleaned = stripped
            continue
        break

    # Standardize উদ্দিন spelling variants while keeping human-readable canonical_name
    canonical = _UDDIN_VARIANT_RE.sub("উদ্দিন", cleaned)
    canonical = re.sub(r"[^\u0980-\u09ff\u200c\u200dA-Za-z0-9\s\-']", " ", canonical)
    canonical = re.sub(r"\s+", " ", canonical).strip()

    # Build orthographic/phonetic blocking key
    phonetic = canonical.lower()
    phonetic = to_ascii_digits(phonetic)
    # Handle NFC decomposed ড় (\u09a1\u09bc) and ঢ় (\u09a2\u09bc) BEFORE single-char map
    phonetic = phonetic.replace("\u09a1\u09bc", "\u09b0").replace("\u09a2\u09bc", "\u09b0")
    phonetic = phonetic.translate(_PHONETIC_FOLD_TRANS)
    # Map plain য -> জ while preserving য় (\u09af\u09bc) and ya-phala ্য (\u09cd\u09af)
    phonetic = _PLAIN_ANTASTHA_JA_RE.sub("\u099c", phonetic)
    phonetic = _UDDIN_VARIANT_RE.sub("উদ্দিন", phonetic)
    phonetic = re.sub(r"[^\u0980-\u09ff\u200c\u200da-z0-9\s]+", " ", phonetic)
    phonetic = re.sub(r"\s+", " ", phonetic).strip()

    return {
        "raw_name": raw_name,
        "canonical_name": canonical,
        "phonetic_key": phonetic,
    }


def _extract_person_field(record: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = record.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _parse_person_age(record: dict[str, Any]) -> int | None:
    for key in ("age", "age_1971", "martyr_age"):
        val = record.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
            continue
        if isinstance(val, (int, float)):
            age_val = int(val)
            if 0 <= age_val <= 120:
                return age_val
            continue
        s = to_ascii_digits(str(val)).strip()
        if not s or re.search(r"-\s*\d", s):
            continue
        m = re.search(r"(?<!\d)(\d+)(?!\d)", s)
        if m:
            age_val = int(m.group(1))
            if 0 <= age_val <= 120:
                return age_val
    return None


def score_person_dedup_candidate(
    record_a: dict[str, Any],
    record_b: dict[str, Any],
) -> dict[str, Any]:
    """Score whether two martyr records may represent the same person.

    Blocking rule: strictly blocks on ``(village_id, phonetic_key)``.
    Never auto-merges two people on name alone (``auto_merge`` is always ``False``);
    compares father/spouse name, age, and 1971 incident date to separate probable
    duplicates for human archival review from distinct residents sharing a common name.
    """
    village_a = _extract_person_field(record_a, ("village_id", "settlement_id"))
    village_b = _extract_person_field(record_b, ("village_id", "settlement_id"))

    name_raw_a = _extract_person_field(record_a, ("name", "name_bn", "martyr_name", "raw_name", "name_en"))
    name_raw_b = _extract_person_field(record_b, ("name", "name_bn", "martyr_name", "raw_name", "name_en"))
    norm_a = normalize_bangla_martyr_name(name_raw_a)
    norm_b = normalize_bangla_martyr_name(name_raw_b)

    same_block = bool(
        village_a
        and village_b
        and village_a == village_b
        and norm_a["phonetic_key"]
        and norm_a["phonetic_key"] == norm_b["phonetic_key"]
    )

    if not same_block:
        return {
            "same_block": False,
            "block_key": (village_a, norm_a["phonetic_key"]),
            "score": 0.0,
            "auto_merge": False,
            "name_only_match": False,
            "needs_human_review": False,
            "recommendation": "NO_BLOCK_MATCH",
            "corroborating_signals": 0,
            "conflicting_signals": 0,
            "comparisons": {
                "name_a": norm_a,
                "name_b": norm_b,
                "father_spouse": {"status": "SKIPPED"},
                "age": {"status": "SKIPPED"},
                "date": {"status": "SKIPPED"},
            },
            "reason_en": "Records do not share the same (village_id, phonetic_key) block.",
        }

    raw_score = 0.35
    corroborating = 0
    conflicts = 0

    # 1. Father / spouse comparison
    rel_keys = (
        "father_or_husband_name",
        "father_or_husband_name_bn",
        "father_or_spouse",
        "father_spouse",
        "father_name",
        "father_name_bn",
        "spouse_name",
        "spouse_name_bn",
        "guardian_name",
    )
    rel_a = normalize_bangla_martyr_name(_extract_person_field(record_a, rel_keys))
    rel_b = normalize_bangla_martyr_name(_extract_person_field(record_b, rel_keys))
    if rel_a["phonetic_key"] and rel_b["phonetic_key"]:
        if rel_a["phonetic_key"] == rel_b["phonetic_key"]:
            raw_score += 0.40
            corroborating += 1
            father_spouse_cmp: dict[str, Any] = {
                "status": "MATCH",
                "a": rel_a["phonetic_key"],
                "b": rel_b["phonetic_key"],
            }
        else:
            tok_a = set(rel_a["phonetic_key"].split())
            tok_b = set(rel_b["phonetic_key"].split())
            tok_sim = jaccard_similarity(tok_a, tok_b)
            if tok_sim >= 0.6:
                raw_score += 0.25
                corroborating += 1
                father_spouse_cmp = {
                    "status": "PARTIAL_MATCH",
                    "similarity": round(tok_sim, 3),
                    "a": rel_a["phonetic_key"],
                    "b": rel_b["phonetic_key"],
                }
            else:
                raw_score -= 0.35
                conflicts += 1
                father_spouse_cmp = {
                    "status": "CONFLICT",
                    "similarity": round(tok_sim, 3),
                    "a": rel_a["phonetic_key"],
                    "b": rel_b["phonetic_key"],
                }
    else:
        father_spouse_cmp = {"status": "MISSING"}

    # 2. Age comparison
    age_a = _parse_person_age(record_a)
    age_b = _parse_person_age(record_b)
    if age_a is not None and age_b is not None:
        age_diff = abs(age_a - age_b)
        if age_diff <= 2:
            raw_score += 0.20
            corroborating += 1
            age_cmp: dict[str, Any] = {"status": "MATCH", "diff_years": age_diff}
        elif age_diff <= 5:
            raw_score += 0.10
            corroborating += 1
            age_cmp = {"status": "CLOSE", "diff_years": age_diff}
        elif age_diff > 10:
            raw_score -= 0.25
            conflicts += 1
            age_cmp = {"status": "CONFLICT", "diff_years": age_diff}
        else:
            raw_score -= 0.05
            age_cmp = {"status": "MISMATCH", "diff_years": age_diff}
    else:
        age_cmp = {"status": "MISSING"}

    # 3. 1971 incident date comparison
    date_keys = ("date", "event_date_1971", "date_1971", "incident_date", "martyrdom_date")
    d_a, _ = _parse_event_date(_extract_person_field(record_a, date_keys))
    d_b, _ = _parse_event_date(_extract_person_field(record_b, date_keys))
    if d_a is not None and d_b is not None:
        date_diff = abs((d_a - d_b).days)
        if date_diff == 0:
            raw_score += 0.25
            corroborating += 1
            date_cmp: dict[str, Any] = {"status": "EXACT_MATCH", "diff_days": 0}
        elif date_diff <= 7:
            raw_score += 0.15
            corroborating += 1
            date_cmp = {"status": "CLOSE_MATCH", "diff_days": date_diff}
        elif date_diff <= 30:
            raw_score += 0.05
            date_cmp = {"status": "MONTH_MATCH", "diff_days": date_diff}
        elif date_diff > 90:
            raw_score -= 0.20
            conflicts += 1
            date_cmp = {"status": "CONFLICT", "diff_days": date_diff}
        else:
            raw_score -= 0.05
            date_cmp = {"status": "MISMATCH", "diff_days": date_diff}
    else:
        date_cmp = {"status": "MISSING"}

    score = max(0.0, min(1.0, round(raw_score, 4)))
    name_only_match = corroborating == 0 and conflicts == 0

    if conflicts > 0 and score < 0.45:
        recommendation = "LIKELY_DISTINCT"
        needs_human_review = False
        reason_en = (
            "Same (village_id, phonetic_key) block, but father/spouse, age, or date conflicts "
            "indicate two distinct people; keep separate."
        )
    elif name_only_match:
        recommendation = "KEEP_SEPARATE_NAME_ONLY"
        needs_human_review = True
        reason_en = (
            "Only (village_id, phonetic_key) matched with no corroborating father/spouse, age, "
            "or date; never auto-merge on name alone."
        )
    elif corroborating >= 2 and conflicts == 0 and score >= 0.75:
        recommendation = "PROBABLE_DUPLICATE_HUMAN_REVIEW"
        needs_human_review = True
        reason_en = (
            "Same (village_id, phonetic_key) block corroborated by multiple secondary fields "
            "(father/spouse, age, date); escalate to human archival reviewer before any merge."
        )
    else:
        recommendation = "POSSIBLE_DUPLICATE_HUMAN_REVIEW"
        needs_human_review = True
        reason_en = (
            "Same (village_id, phonetic_key) block with partial secondary alignment; "
            "requires human editorial verification and never auto-merges."
        )

    return {
        "same_block": True,
        "block_key": (village_a, norm_a["phonetic_key"]),
        "score": score,
        "auto_merge": False,
        "name_only_match": name_only_match,
        "needs_human_review": needs_human_review,
        "recommendation": recommendation,
        "corroborating_signals": corroborating,
        "conflicting_signals": conflicts,
        "comparisons": {
            "name_a": norm_a,
            "name_b": norm_b,
            "father_spouse": father_spouse_cmp,
            "age": age_cmp,
            "date": date_cmp,
        },
        "reason_en": reason_en,
    }


# ── Layer 5: Coordinated Brigading & Near-Duplicate Detector ─────────────────


def normalize_for_fingerprint(text: str) -> str:
    """Canonical normalization for SHA-256 duplicate & 3-gram Jaccard brigade matching."""
    norm = unicodedata.normalize("NFC", str(text)).lower()
    norm = to_ascii_digits(norm)
    norm = re.sub(r"[^\u0980-\u09ff\u200c\u200da-z0-9\s]+", " ", norm)
    norm = re.sub(r"\s+", " ", norm).strip()
    return norm


def compute_submission_hash(village_id: str, report_type: str, normalized_summary: str) -> str:
    """Exact SHA-256 fingerprint of (village_id, report_type, normalized_summary)."""
    canonical = f"{village_id.strip().lower()}|{report_type.strip().upper()}|{normalized_summary}"
    return hashlib.sha256(canonical.encode()).hexdigest()


def char_ngrams(text: str, n: int = 3) -> set[str]:
    """Extract character n-grams from normalized text."""
    clean = re.sub(r"\s+", " ", text).strip()
    if not clean:
        return set()
    if len(clean) <= n:
        return {clean}
    return {clean[i : i + n] for i in range(len(clean) - n + 1)}


def jaccard_similarity(set_a: set[str], set_b: set[str]) -> float:
    """Compute Jaccard similarity |A ∩ B| / |A ∪ B|."""
    if not set_a or not set_b:
        return 0.0
    union_len = len(set_a | set_b)
    if union_len == 0:
        return 0.0
    return len(set_a & set_b) / union_len


def _is_same_submitter_origin(
    subnet_hash: str,
    other_subnet: str,
    device_hash: str = "",
    other_device: str = "",
) -> bool:
    """Return True if two submissions originate from the same subnet/device (or origin is unknown)."""
    if device_hash and other_device:
        return device_hash == other_device
    if not subnet_hash or not other_subnet:
        return True
    return subnet_hash == other_subnet


def check_duplicate_or_brigade(
    village_id: str,
    report_type: str,
    summary_text: str,
    subnet_hash: str = "",
    *,
    device_hash: str = "",
    db_path: str | Path | None = None,
    now: float | None = None,
    window_hours: int = DEFAULT_BRIGADE_WINDOW_HOURS,
    jaccard_threshold: float = DEFAULT_JACCARD_THRESHOLD,
) -> dict[str, Any]:
    """Layer 5: Exact SHA-256 duplicate check + 3-gram Jaccard brigade vs. corroboration detector.

    Distinguishes:
    - Cross-village copy-paste (``row_village != village_id``) -> blocked as brigading.
    - Same-village exact/near-duplicate from the SAME subnet/device -> blocked.
    - Same-village identical/near-identical summary from a DIFFERENT subnet/device ->
      allowed and classified as independent corroboration (``is_corroboration=True,
      is_brigade=False, is_duplicate=False, blocked=False``).
    """
    now_int = int(now if now is not None else time.time())
    clean_vid = village_id.strip()
    clean_type = _normalize_report_type(report_type)
    clean_subnet = (subnet_hash or "").strip()
    clean_device = (device_hash or "").strip()
    norm_summary = normalize_for_fingerprint(summary_text)
    content_sha = compute_submission_hash(clean_vid, clean_type, norm_summary)
    target_grams = char_ngrams(norm_summary, n=3)

    since_ts = now_int - int(window_hours) * 3600

    corroboration_match: dict[str, Any] | None = None

    with guard_db_connection(db_path) as conn:
        # 1. Exact SHA-256 check (same village + report_type + normalized_summary)
        exact_rows = conn.execute(
            "SELECT submission_id, village_id, subnet_hash, device_hash, created_at "
            "FROM roster_submissions WHERE content_sha256 = ?",
            (content_sha,),
        ).fetchall()
        for exact in exact_rows:
            other_subnet = str(exact["subnet_hash"] or "")
            other_device = str(exact["device_hash"] or "")
            if _is_same_submitter_origin(clean_subnet, other_subnet, clean_device, other_device):
                return {
                    "ok": False,
                    "blocked": True,
                    "is_duplicate": True,
                    "is_brigade": False,
                    "is_corroboration": False,
                    "code": "EXACT_DUPLICATE_SUBMISSION",
                    "content_sha256": content_sha,
                    "normalized_summary": norm_summary,
                    "max_similarity": 1.0,
                    "similarity": 1.0,
                    "matched_submission_id": str(exact["submission_id"]),
                    "matched_village_id": str(exact["village_id"]),
                    "different_village": False,
                    "same_subnet": True,
                    "message_bn": "একই প্রতিবেদন আগে থেকেই সংরক্ষিত আছে; পুনরাবৃত্ত জমা গ্রহণ করা হয়নি।",
                    "message_en": f"Exact duplicate of submission {exact['submission_id']} from the same subnet/device.",
                }
            # Different subnet/device in the SAME village: record as corroboration,
            # then continue scanning recent rows in case the text was also brigaded across villages.
            if corroboration_match is None:
                corroboration_match = {
                    "submission_id": str(exact["submission_id"]),
                    "village_id": str(exact["village_id"]),
                    "similarity": 1.0,
                }

        # 2. Recent 72h 3-gram Jaccard scan
        recent_rows = conn.execute(
            "SELECT submission_id, village_id, subnet_hash, device_hash, normalized_summary "
            "FROM roster_submissions "
            "WHERE created_at >= ? "
            "ORDER BY created_at DESC LIMIT 2000",
            (since_ts,),
        ).fetchall()

    max_sim = 1.0 if corroboration_match is not None else 0.0
    brigade_match: dict[str, Any] | None = None

    for row in recent_rows:
        other_norm = str(row["normalized_summary"] or "")
        if not other_norm:
            continue
        other_grams = char_ngrams(other_norm, n=3)
        sim = jaccard_similarity(target_grams, other_grams)
        max_sim = max(max_sim, sim)
        if sim >= jaccard_threshold:
            other_vid = str(row["village_id"])
            other_subnet = str(row["subnet_hash"] or "")
            other_device = str(row["device_hash"] or "")
            diff_village = other_vid != clean_vid
            same_origin = _is_same_submitter_origin(clean_subnet, other_subnet, clean_device, other_device)
            if diff_village or same_origin:
                brigade_match = {
                    "submission_id": str(row["submission_id"]),
                    "village_id": other_vid,
                    "similarity": round(sim, 4),
                    "different_village": diff_village,
                    "same_subnet": same_origin,
                }
                break
            # Same village + different subnet/device -> independent corroboration!
            if corroboration_match is None or sim > corroboration_match["similarity"]:
                corroboration_match = {
                    "submission_id": str(row["submission_id"]),
                    "village_id": other_vid,
                    "similarity": round(sim, 4),
                }

    if brigade_match is not None:
        return {
            "ok": False,
            "blocked": True,
            "is_duplicate": (not brigade_match["different_village"] and brigade_match["similarity"] >= 0.999),
            "is_brigade": True,
            "is_corroboration": False,
            "code": "COORDINATED_COPYPASTE_BRIGADE",
            "content_sha256": content_sha,
            "normalized_summary": norm_summary,
            "max_similarity": brigade_match["similarity"],
            "similarity": brigade_match["similarity"],
            "matched_submission_id": brigade_match["submission_id"],
            "matched_village_id": brigade_match["village_id"],
            "different_village": brigade_match["different_village"],
            "same_subnet": brigade_match["same_subnet"],
            "message_bn": (
                "একই ধরনের কপি-পেস্ট প্রতিবেদন একাধিক গ্রাম বা একই নেটওয়ার্ক থেকে "
                "সাম্প্রতিক সময়ে জমা পড়ায় সমন্বিত অপচেষ্টা হিসেবে এটি আটকে দেওয়া হয়েছে।"
            ),
            "message_en": (
                f"Coordinated copy-paste brigade detected (3-gram Jaccard={brigade_match['similarity']:.2f} "
                f"against {brigade_match['submission_id']})."
            ),
        }

    if corroboration_match is not None:
        return {
            "ok": True,
            "blocked": False,
            "is_corroboration": True,
            "is_brigade": False,
            "is_duplicate": False,
            "code": "SAME_VILLAGE_INDEPENDENT_CORROBORATION",
            "content_sha256": content_sha,
            "normalized_summary": norm_summary,
            "max_similarity": corroboration_match["similarity"],
            "similarity": corroboration_match["similarity"],
            "matched_submission_id": corroboration_match["submission_id"],
            "matched_village_id": corroboration_match["village_id"],
            "different_village": False,
            "same_subnet": False,
            "message_bn": (
                "একই গ্রামের ভিন্ন পরিবার বা নেটওয়ার্ক থেকে সামঞ্জস্যপূর্ণ বিবরণ পাওয়া গেছে; "
                "এটি স্বাধীন সমর্থন হিসেবে গৃহীত হয়েছে।"
            ),
            "message_en": (
                f"Independent same-village corroboration detected (3-gram Jaccard="
                f"{corroboration_match['similarity']:.2f} against {corroboration_match['submission_id']} "
                "from a different subnet/device)."
            ),
        }

    return {
        "ok": True,
        "blocked": False,
        "is_corroboration": False,
        "is_brigade": False,
        "is_duplicate": False,
        "code": "OK",
        "content_sha256": content_sha,
        "normalized_summary": norm_summary,
        "max_similarity": round(max_sim, 4),
        "similarity": round(max_sim, 4),
        "matched_submission_id": None,
        "matched_village_id": None,
        "message_bn": "কোনো পুনরাবৃত্তি বা সমন্বিত স্প্যাম শনাক্ত হয়নি।",
        "message_en": "No duplicate or coordinated copy-paste brigade detected.",
    }


# ── Spatial & Archive Reference Index (Zero-Cost Local JSON Cache) ──────────


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two WGS84 coordinates."""
    r = 6371.0088
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lam = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lam / 2.0) ** 2
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


class ArchiveReferenceIndex:
    """Thread-safe lazy cache of the 104,820-village frame & 1,162 canonical killing fields."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self._lock = threading.Lock()
        self._loaded = False

        self.frame_meta: dict[str, Any] = {}
        self.districts_by_slug: dict[str, dict[str, Any]] = {}
        self.district_bn_to_slug: dict[str, str] = {}
        self.slug_to_district_bn: dict[str, str] = {}
        self.liberation_dates: dict[str, date] = {}
        self.villages_by_id: dict[str, dict[str, Any]] = {}
        self.upazila_centroids: dict[tuple[str, str], tuple[float, float]] = {}
        self.district_centroids: dict[str, tuple[float, float]] = {}
        self.sites: list[dict[str, Any]] = []
        self.sites_by_name: dict[str, dict[str, Any]] = {}
        self.sites_by_district: dict[str, list[dict[str, Any]]] = {}

    def ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            self._load()
            self._loaded = True

    def _load(self) -> None:
        frame_path = self.data_dir / "village_ward_sampling_frame.bn.json"
        sites_path = self.data_dir / "sites_districts_summary.bn.json"
        geo_path = self.data_dir / "geo_spatial_analysis.json"
        villages_dir = self.data_dir / "villages-bn"

        if frame_path.exists():
            frame = json.loads(frame_path.read_text(encoding="utf-8"))
            self.frame_meta = frame
            for dist in frame.get("districts", []):
                slug = normalize_district_key(dist.get("slug") or dist.get("district"))
                self.districts_by_slug[slug] = dist
                lib_str = dist.get("liberation_date", "")
                if lib_str:
                    try:
                        self.liberation_dates[slug] = date.fromisoformat(lib_str)
                    except ValueError:
                        pass

        if geo_path.exists():
            try:
                geo = json.loads(geo_path.read_text(encoding="utf-8"))
                for row in geo.get("district_spatial_stats", []):
                    slug = normalize_district_key(row.get("district"))
                    lat = row.get("lat")
                    lon = row.get("lon")
                    if slug and lat is not None and lon is not None:
                        self.district_centroids[slug] = (float(lat), float(lon))
            except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
                logger.warning("Failed to load optional geo_spatial_analysis.json: %s", exc)

        # Load all 64 village shards (104,820 settlements) & compute anchor coords + upazila centroids
        site_anchor_best: dict[str, tuple[float, float, float]] = {}
        upz_accum: dict[tuple[str, str], list[float]] = {}  # [sum_lat, sum_lon, count]

        if villages_dir.exists():
            for shard_file in sorted(villages_dir.glob("*.json")):
                shard = json.loads(shard_file.read_text(encoding="utf-8"))
                district_name = str(shard.get("district") or shard_file.stem)
                slug = normalize_district_key(district_name)
                division = str(shard.get("division") or "")
                sector = int(shard.get("sector_1971") or 0)
                lib_date = str(shard.get("liberation_date") or "")
                if lib_date and slug not in self.liberation_dates:
                    try:
                        self.liberation_dates[slug] = date.fromisoformat(lib_date)
                    except ValueError:
                        pass

                for row in shard.get("rows", []):
                    # [id, name_bn, name_en, type, union_or_ward, uow_type, upazila,
                    #  lat, lon, status, nearest_site_km, sites_5km, nearest_site]
                    if len(row) < 13:
                        continue
                    vid = str(row[0])
                    lat = float(row[7]) if row[7] is not None else None
                    lon = float(row[8]) if row[8] is not None else None
                    upazila = str(row[6] or "")
                    nearest_km = float(row[10]) if row[10] is not None else None
                    nearest_site = str(row[12] or "")

                    rec = {
                        "village_id": vid,
                        "name_bn": str(row[1] or ""),
                        "name_en": str(row[2] or ""),
                        "type": str(row[3] or "r"),
                        "union_or_ward": str(row[4] or ""),
                        "uow_type": str(row[5] or "u"),
                        "upazila": upazila,
                        "upazila_key": normalize_upazila_key(upazila),
                        "district": district_name,
                        "district_slug": slug,
                        "division": division,
                        "sector_1971": sector,
                        "liberation_date": lib_date,
                        "lat": lat,
                        "lon": lon,
                        "status": str(row[9] or "U"),
                        "nearest_site_km": nearest_km,
                        "sites_5km": None if row[11] is None else int(row[11]),
                        "nearest_site": nearest_site,
                    }
                    self.villages_by_id[vid] = rec

                    if lat is not None and lon is not None:
                        ukey = (slug, rec["upazila_key"])
                        if rec["upazila_key"]:
                            acc = upz_accum.get(ukey)
                            if acc is None:
                                upz_accum[ukey] = [lat, lon, 1.0]
                            else:
                                acc[0] += lat
                                acc[1] += lon
                                acc[2] += 1.0
                        if nearest_site and nearest_km is not None:
                            prev = site_anchor_best.get(nearest_site)
                            if prev is None or nearest_km < prev[0]:
                                site_anchor_best[nearest_site] = (nearest_km, lat, lon)

        for ukey, (sum_lat, sum_lon, cnt) in upz_accum.items():
            self.upazila_centroids[ukey] = (sum_lat / cnt, sum_lon / cnt)

        # Load all 1,162 canonical killing fields & enrich with Bangla district map + coordinates
        if sites_path.exists():
            sdata = json.loads(sites_path.read_text(encoding="utf-8"))
            for drow in sdata.get("districts", []):
                slug = normalize_district_key(drow.get("district_en"))
                bn_name = str(drow.get("district_bn") or "").strip()
                if slug and bn_name:
                    self.district_bn_to_slug[bn_name] = slug
                    self.slug_to_district_bn[slug] = bn_name

            for raw_site in sdata.get("sites", []):
                site = dict(raw_site)
                slug = normalize_district_key(site.get("district_en"))
                upz_key = normalize_upazila_key(site.get("upazila"))
                site["_district_slug"] = slug
                site["_upazila_key"] = upz_key

                # Coordinate resolution hierarchy: exact JSON -> nearest_site village anchor -> upazila centroid
                if site.get("lat") is not None and site.get("lon") is not None:
                    site["_lat"] = float(site["lat"])
                    site["_lon"] = float(site["lon"])
                    site["_coord_precision"] = "exact"
                elif site.get("name") in site_anchor_best:
                    _, a_lat, a_lon = site_anchor_best[site["name"]]
                    site["_lat"] = a_lat
                    site["_lon"] = a_lon
                    site["_coord_precision"] = "nearest_village_anchor"
                elif (slug, upz_key) in self.upazila_centroids:
                    c_lat, c_lon = self.upazila_centroids[(slug, upz_key)]
                    site["_lat"] = c_lat
                    site["_lon"] = c_lon
                    site["_coord_precision"] = "upazila_centroid"
                else:
                    site["_lat"] = None
                    site["_lon"] = None
                    site["_coord_precision"] = "district_only"

                # Precompute searchable tokens for fast cross-archive text corroboration
                token_src = " ".join(
                    [
                        str(site.get("name") or ""),
                        str(site.get("upazila") or ""),
                        str(site.get("summary") or ""),
                    ]
                )
                site["_tokens"] = _extract_meaningful_tokens(token_src)

                self.sites.append(site)
                if site.get("name"):
                    self.sites_by_name[str(site["name"])] = site
                self.sites_by_district.setdefault(slug, []).append(site)

    def resolve_district_slug(self, name: str | None) -> str:
        self.ensure_loaded()
        if not name:
            return ""
        stripped = unicodedata.normalize("NFC", str(name)).strip()
        if stripped in self.district_bn_to_slug:
            return self.district_bn_to_slug[stripped]
        no_jela = re.sub(r"\s*জেলা$", "", stripped).strip()
        if no_jela in self.district_bn_to_slug:
            return self.district_bn_to_slug[no_jela]
        return normalize_district_key(stripped)

    def lookup_village(
        self,
        village_id: str,
        db_path: str | Path | None = None,
    ) -> dict[str, Any] | None:
        self.ensure_loaded()
        rec = self.villages_by_id.get(village_id)
        if rec is not None:
            return dict(rec)
        # Fallback to SQLite `roster_villages` if populated externally or in unit tests
        if db_path is not None:
            try:
                with guard_db_connection(db_path) as conn:
                    row = conn.execute(
                        "SELECT * FROM roster_villages WHERE village_id = ? LIMIT 1",
                        (village_id,),
                    ).fetchone()
                    if row is not None:
                        return {
                            "village_id": str(row["village_id"]),
                            "name_bn": str(row["name_bn"]),
                            "name_en": str(row["name_en"]),
                            "type": str(row["village_type"]),
                            "union_or_ward": str(row["union_or_ward"]),
                            "uow_type": str(row["uow_type"]),
                            "upazila": str(row["upazila"]),
                            "upazila_key": normalize_upazila_key(str(row["upazila"])),
                            "district": str(row["district"]),
                            "district_slug": normalize_district_key(
                                str(row["district_slug"] or row["district"])
                            ),
                            "division": str(row["division"]),
                            "sector_1971": int(row["sector_1971"]),
                            "liberation_date": str(row["liberation_date"]),
                            "lat": row["lat"],
                            "lon": row["lon"],
                            "status": str(row["status"]),
                            "nearest_site_km": row["nearest_site_km"],
                            "sites_5km": int(row["sites_5km"]),
                            "nearest_site": str(row["nearest_site"]),
                        }
            except sqlite3.Error:
                pass
        return None


_INDEX_CACHE_LOCK = threading.Lock()
_INDEX_CACHE: dict[str, ArchiveReferenceIndex] = {}


def get_reference_index(data_dir: str | Path | None = None) -> ArchiveReferenceIndex:
    resolved = str(get_data_dir(data_dir).resolve())
    with _INDEX_CACHE_LOCK:
        idx = _INDEX_CACHE.get(resolved)
        if idx is None:
            idx = ArchiveReferenceIndex(Path(resolved))
            _INDEX_CACHE[resolved] = idx
    idx.ensure_loaded()
    return idx


# ── Layer 6: 5-Stage Zero-Cost ($0) AI Archival Verification Engine ──────────

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "with",
        "from",
        "were",
        "was",
        "this",
        "into",
        "near",
        "site",
        "village",
        "area",
        "killing",
        "field",
        "massacre",
        "boddhobhumi",
        "mass",
        "grave",
        "1971",
        "bangladesh",
        "district",
        "upazila",
        "এখানে",
        "এবং",
        "করে",
        "করা",
        "হয়",
        "হয়েছিল",
        "ছিল",
        "গ্রাম",
        "গ্রামে",
        "১৯৭১",
        "সালে",
        "সালের",
        "একটি",
        "থেকে",
        "মধ্যে",
        "হয়েছে",
        "বধ্যভূমি",
        "গণহত্যা",
        "হত্যা",
        "জেলা",
        "উপজেলা",
    }
)


def _extract_meaningful_tokens(text: str) -> set[str]:
    norm = normalize_for_fingerprint(text)
    tokens = [tok for tok in norm.split() if len(tok) >= 3 and tok not in _STOPWORDS]
    return set(tokens)


_PAK_PERPETRATOR_RE = re.compile(
    r"(?:pakistan(?:i)?\s*(?:army|military|soldiers|forces|troops)|pak\s*(?:army|military|forces|soldiers)|"
    r"razakar|rajakar|al[\s\-]?badr|al[\s\-]?shams|peace\s*committee|bihari\s*militia|"
    r"পাকিস্তানি?\s*(?:সেনা|বাহিনী|আর্মি|হানাদার)|পাক\s*(?:সেনা|বাহিনী|হানাদার)|"
    r"হানাদার\s*বাহিনী|রাজাকার|আল[\s\-]?বদর|আল[\s\-]?শামস|শান্তি\s*কমিটি)",
    re.IGNORECASE,
)

_POST_WAR_DISCOVERY_RE = re.compile(
    r"(?:exhum|discover|uncovered|found\s+after|memorial\s+built|"
    r"উদ্ধার|খনন|আবিষ্কৃত|স্বাধীনতার\s*পর\s*(?:পাওয়া|উদ্ধার)|স্মৃতিসৌধ\s*নির্মাণ)",
    re.IGNORECASE,
)

_KEYBOARD_MASH_PATTERNS: tuple[str, ...] = (
    "asdfgh",
    "sdfghj",
    "dfghjk",
    "fghjkl",
    "qwerty",
    "wertyu",
    "ertyui",
    "rtyuio",
    "tyuiop",
    "zxcvbn",
    "xcvbnm",
    "qazwsx",
    "12345678",
)

_REPEATED_CHAR_RE = re.compile(r"(.)\1{4,}")
_CONSONANT_MASH_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]{6,}", re.IGNORECASE)
_CHUKNAGAR_OR_DHAKA_RE = re.compile(
    r"(?:chuknagar|dumuria|dhaka|mirpur|jalladkhana|rayerbazar|rajarbagh|"
    r"চুকনগর|ডুমুরিয়া|ঢাকা|মিরপুর|জল্লাদখানা|রায়েরবাজার|রাজারবাগ)",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Calculate character-level Shannon entropy (bits/char) ignoring whitespace."""
    chars = [ch for ch in text if not ch.isspace()]
    if not chars:
        return 0.0
    counts: dict[str, int] = {}
    for ch in chars:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(chars)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total
        entropy -= p * math.log2(p)
    return entropy


def _parse_event_date(raw_date: str) -> tuple[date | None, str]:
    """Parse event_date_1971 into (date, precision: 'day'|'month'|'year'|'invalid'|'empty')."""
    if not raw_date:
        return None, "empty"
    cleaned = to_ascii_digits(raw_date.strip())
    if not cleaned:
        return None, "empty"

    # Full ISO date YYYY-MM-DD
    m_full = re.fullmatch(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", cleaned)
    if m_full:
        try:
            d = date(int(m_full.group(1)), int(m_full.group(2)), int(m_full.group(3)))
            return d, "day"
        except ValueError:
            return None, "invalid"

    # Year-Month YYYY-MM
    m_ym = re.fullmatch(r"(\d{4})[-/](\d{1,2})", cleaned)
    if m_ym:
        try:
            d = date(int(m_ym.group(1)), int(m_ym.group(2)), 1)
            return d, "month"
        except ValueError:
            return None, "invalid"

    # Year only YYYY
    m_y = re.fullmatch(r"(\d{4})", cleaned)
    if m_y:
        try:
            d = date(int(m_y.group(1)), 3, 26)
            return d, "year"
        except ValueError:
            return None, "invalid"

    return None, "invalid"


def verify_1971_report(
    report: dict[str, Any],
    *,
    subnet_hash: str = "",
    db_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    spatial_radius_km: float = DEFAULT_SPATIAL_RADIUS_KM,
) -> dict[str, Any]:
    """Layer 6: 5-Stage Zero-Cost ($0) AI Archival Verification Engine (0–100 pts, 5 tiers)."""
    idx = get_reference_index(data_dir)

    village_id = str(report.get("village_id") or "").strip()
    report_type = _normalize_report_type(report.get("report_type"))
    summary_text = str(report.get("summary_text") or report.get("summary") or "").strip()
    event_date_str = str(report.get("event_date_1971") or report.get("date_1971") or "").strip()
    source_url = str(report.get("source_url") or "").strip()
    source_citation = str(report.get("source_citation") or "").strip()
    submitted_district = str(report.get("district") or "").strip()
    submitted_upazila = str(report.get("upazila") or "").strip()
    martyr_names = list(report.get("martyr_names") or [])

    try:
        deaths_min = int(report.get("deaths_min") or 0)
    except (TypeError, ValueError):
        deaths_min = 0
    try:
        deaths_max = int(report.get("deaths_max") if report.get("deaths_max") is not None else deaths_min)
    except (TypeError, ValueError):
        deaths_max = deaths_min

    flags: list[str] = []

    # ── Stage A: Gazetteer Grounding (0–20 pts) ──────────────────────────
    village_rec = idx.lookup_village(village_id, db_path=db_path)
    stage_a = 0
    if village_rec is not None:
        stage_a = 15
        v_dist_slug = village_rec["district_slug"]
        v_upz_key = village_rec["upazila_key"]

        sub_dist_slug = idx.resolve_district_slug(submitted_district) if submitted_district else ""
        sub_upz_key = normalize_upazila_key(submitted_upazila) if submitted_upazila else ""

        if sub_dist_slug and sub_dist_slug != v_dist_slug:
            flags.append("DISTRICT_MISMATCH_WITH_VILLAGE_ID")
            stage_a = max(0, stage_a - 5)
        elif sub_dist_slug and sub_upz_key and sub_upz_key == v_upz_key:
            stage_a = 20
        elif not sub_dist_slug or not sub_upz_key:
            stage_a = 18
        else:
            # District matches, upazila slightly different spelling
            if v_upz_key and (sub_upz_key in v_upz_key or v_upz_key in sub_upz_key):
                stage_a = 20
            else:
                stage_a = 16
    else:
        flags.append("UNKNOWN_VILLAGE_ID")
        stage_a = 0

    # Resolve effective district slug & liberation date
    effective_district_slug = (
        village_rec["district_slug"]
        if village_rec is not None
        else idx.resolve_district_slug(submitted_district)
    )
    lib_date: date | None = idx.liberation_dates.get(effective_district_slug)
    if lib_date is None and village_rec and village_rec.get("liberation_date"):
        try:
            lib_date = date.fromisoformat(str(village_rec["liberation_date"]))
        except ValueError:
            lib_date = None

    # ── Stage B: Liberation-Date Chronology Audit (0–25 pts) ─────────────
    parsed_date, date_precision = _parse_event_date(event_date_str)
    stage_b = 10
    chronology_detail: dict[str, Any] = {
        "event_date_parsed": parsed_date.isoformat() if parsed_date else None,
        "date_precision": date_precision,
        "district_liberation_date": lib_date.isoformat() if lib_date else None,
        "days_after_liberation": None,
    }

    claims_pak_killing = (
        report_type in KILLING_CLAIM_REPORT_TYPES
        or bool(_PAK_PERPETRATOR_RE.search(summary_text))
    ) and not bool(_POST_WAR_DISCOVERY_RE.search(summary_text) and report_type == "MEMORIAL_OR_PLAQUE")

    if date_precision == "invalid":
        flags.append("INVALID_EVENT_DATE_FORMAT")
        stage_b = 4
    elif date_precision == "empty":
        if report_type == "CONFIRMED_NO_KILLINGS_1971":
            stage_b = 20
        else:
            flags.append("DATE_UNSPECIFIED")
            stage_b = 12
    elif parsed_date is not None:
        if date_precision == "year":
            if parsed_date.year != 1971:
                flags.append("OUT_OF_1971_WAR_WINDOW")
                stage_b = 0
            else:
                stage_b = 16
        elif parsed_date < WAR_WINDOW_START or parsed_date > WAR_WINDOW_END:
            flags.append("OUT_OF_1971_WAR_WINDOW")
            stage_b = 0
        else:
            if lib_date is not None:
                days_after = (parsed_date - lib_date).days
                chronology_detail["days_after_liberation"] = days_after
                if claims_pak_killing and (
                    (date_precision in ("day", "month") and days_after > POST_LIBERATION_TOLERANCE_DAYS)
                    or (date_precision == "month" and parsed_date.year == 1972)
                ):
                    flags.append("ANACHRONISTIC_POST_LIBERATION_DATE")
                    stage_b = 0
                elif days_after > 0:
                    # Within <=2 day fog-of-war tolerance
                    stage_b = 18
                elif parsed_date >= date(1971, 3, 25):
                    stage_b = 25 if date_precision == "day" else 18
                else:
                    # March 1–24, 1971 (Non-cooperation movement / early clashes)
                    stage_b = 20 if date_precision == "day" else 16
            else:
                stage_b = 22 if date_precision == "day" else 16

    # ── Stage C: Cross-Archive Spatial Corroboration (0–25 pts) ──────────
    corroborated_nearby_sites: list[dict[str, Any]] = []
    report_tokens = _extract_meaningful_tokens(
        " ".join(
            [
                summary_text,
                submitted_upazila,
                village_rec["name_en"] if village_rec else "",
                village_rec["name_bn"] if village_rec else "",
                village_rec["union_or_ward"] if village_rec else "",
                village_rec["upazila"] if village_rec else "",
            ]
        )
    )

    v_lat = village_rec["lat"] if village_rec else None
    v_lon = village_rec["lon"] if village_rec else None
    v_upz_key = village_rec["upazila_key"] if village_rec else normalize_upazila_key(submitted_upazila)
    v_nearest_name = village_rec["nearest_site"] if village_rec else ""
    v_nearest_km = village_rec["nearest_site_km"] if village_rec else None

    seen_site_ids: set[str] = set()
    closest_km: float | None = v_nearest_km if v_nearest_km is not None else None

    # First check direct precomputed nearest_site from the 104,820-village frame
    if v_nearest_name and v_nearest_km is not None and v_nearest_km <= spatial_radius_km:
        anchor_site = idx.sites_by_name.get(v_nearest_name)
        if anchor_site is not None:
            sid = str(anchor_site["id"])
            seen_site_ids.add(sid)
            overlap_toks = sorted(report_tokens & anchor_site.get("_tokens", set()))
            corroborated_nearby_sites.append(
                {
                    "id": sid,
                    "name": anchor_site.get("name", ""),
                    "category": anchor_site.get("category", ""),
                    "category_bn": anchor_site.get("category_bn", ""),
                    "district_en": anchor_site.get("district_en", ""),
                    "upazila": anchor_site.get("upazila", ""),
                    "date_1971": anchor_site.get("date_1971", ""),
                    "distance_km": round(float(v_nearest_km), 2),
                    "distance_basis": "gazetteer_nearest_site",
                    "match_reasons": ["within_10km_haversine"]
                    + (["text_overlap"] if overlap_toks else []),
                    "overlap_tokens": overlap_toks[:8],
                    "victim_max": anchor_site.get("victim_max"),
                    "source_report_count": anchor_site.get("source_report_count", 0),
                    "source_url": anchor_site.get("source_url", ""),
                }
            )

    # Scan all 1,162 canonical sites for <= 10 km Haversine radius + upazila/text overlap
    for site in idx.sites:
        sid = str(site.get("id") or "")
        if sid in seen_site_ids:
            continue
        s_lat = site.get("_lat")
        s_lon = site.get("_lon")
        s_dist_slug = site.get("_district_slug", "")
        s_upz_key = site.get("_upazila_key", "")
        coord_prec = site.get("_coord_precision", "district_only")

        dist_km: float | None = None
        if (
            v_lat is not None
            and v_lon is not None
            and s_lat is not None
            and s_lon is not None
            and abs(v_lat - s_lat) <= 0.15
            and abs(v_lon - s_lon) <= 0.15
        ):
            dist_km = haversine_km(v_lat, v_lon, s_lat, s_lon)

        in_radius = dist_km is not None and dist_km <= spatial_radius_km
        same_district = bool(effective_district_slug) and s_dist_slug == effective_district_slug
        same_upazila = (
            same_district
            and bool(v_upz_key)
            and bool(s_upz_key)
            and (v_upz_key == s_upz_key or v_upz_key in s_upz_key or s_upz_key in v_upz_key)
        )
        overlap_toks = sorted(report_tokens & site.get("_tokens", set())) if (in_radius or same_district) else []
        strong_text_match = same_district and (len(overlap_toks) >= 2 or (same_upazila and len(overlap_toks) >= 1))

        if in_radius or strong_text_match:
            reasons: list[str] = []
            if in_radius:
                reasons.append("within_10km_haversine")
                if closest_km is None or (dist_km is not None and dist_km < closest_km):
                    closest_km = dist_km
            if same_upazila:
                reasons.append("same_upazila")
            if overlap_toks:
                reasons.append("text_overlap")

            seen_site_ids.add(sid)
            corroborated_nearby_sites.append(
                {
                    "id": sid,
                    "name": site.get("name", ""),
                    "category": site.get("category", ""),
                    "category_bn": site.get("category_bn", ""),
                    "district_en": site.get("district_en", ""),
                    "upazila": site.get("upazila", ""),
                    "date_1971": site.get("date_1971", ""),
                    "distance_km": round(dist_km, 2) if dist_km is not None else None,
                    "distance_basis": coord_prec if dist_km is not None else "upazila_text_match",
                    "match_reasons": reasons,
                    "overlap_tokens": overlap_toks[:8],
                    "victim_max": site.get("victim_max"),
                    "source_report_count": site.get("source_report_count", 0),
                    "source_url": site.get("source_url", ""),
                }
            )

    corroborated_nearby_sites.sort(
        key=lambda item: (
            item["distance_km"] if item["distance_km"] is not None else 999.0,
            -len(item["overlap_tokens"]),
            -(item["source_report_count"] or 0),
        )
    )
    top_corroborated = corroborated_nearby_sites[:12]

    has_text_or_upz_overlap = any(
        ("text_overlap" in s["match_reasons"] or "same_upazila" in s["match_reasons"])
        for s in top_corroborated
    )
    if report_type == "CONFIRMED_NO_KILLINGS_1971":
        if closest_km is not None and closest_km <= 1.0:
            stage_c = 0
        elif closest_km is not None and closest_km <= 3.0:
            stage_c = 10
        else:
            stage_c = 18
    elif top_corroborated:
        if (village_rec and village_rec.get("status") == "D") or (
            closest_km is not None and closest_km <= 2.0
        ):
            stage_c = 25 if has_text_or_upz_overlap else 22
        elif closest_km is not None and closest_km <= 5.0:
            stage_c = 22 if has_text_or_upz_overlap else 18
        elif closest_km is not None and closest_km <= spatial_radius_km:
            stage_c = 18 if has_text_or_upz_overlap else 14
        else:
            stage_c = 15
    else:
        # Unsurveyed village without prior canonical site within 10km — neutral baseline
        stage_c = 9 if village_rec is not None else 0

    # ── Stage D: Plausibility, Entropy & Anti-Gibberish Forensics (0–20 pts)
    stage_d = 20
    entropy = shannon_entropy(summary_text)
    tokens = normalize_for_fingerprint(summary_text).split()
    unique_ratio = (len(set(tokens)) / len(tokens)) if tokens else 0.0

    # 1. Entropy check
    if len(summary_text) >= 15 and entropy < 2.0:
        flags.append("LOW_ENTROPY_TEXT")
        stage_d -= 15
    elif len(summary_text) >= 20 and entropy < 2.4:
        flags.append("BORDERLINE_LOW_ENTROPY")
        stage_d -= 6

    # 2. Repeated-char & repeated-token spam
    if _REPEATED_CHAR_RE.search(summary_text):
        flags.append("REPEATED_CHAR_SPAM")
        stage_d -= 14
    if len(tokens) >= 8 and unique_ratio < 0.35:
        flags.append("REPEATED_TOKEN_SPAM")
        stage_d -= 12

    # 3. Keyboard mashing & gibberish
    lower_summary = summary_text.lower()
    non_letter_count = sum(
        1
        for ch in summary_text
        if not ch.isspace()
        and not ch.isalnum()
        and not ("\u0980" <= ch <= "\u09ff")
        and ch not in ("\u200c", "\u200d")
    )
    non_space_len = max(1, sum(1 for ch in summary_text if not ch.isspace()))
    symbol_ratio = non_letter_count / non_space_len
    if (
        any(pat in lower_summary for pat in _KEYBOARD_MASH_PATTERNS)
        or bool(_CONSONANT_MASH_RE.search(lower_summary))
        or symbol_ratio > 0.35
    ):
        flags.append("KEYBOARD_MASH_GIBBERISH")
        stage_d -= 16

    # 4. Impossible rural single-village toll (> 15,000 without matching Chuknagar/Dhaka)
    is_rural = (village_rec is None) or (village_rec.get("type") == "r")
    matches_chuknagar_or_dhaka = (
        effective_district_slug == "dhaka"
        or bool(_CHUKNAGAR_OR_DHAKA_RE.search(summary_text))
        or (
            village_rec is not None
            and bool(
                _CHUKNAGAR_OR_DHAKA_RE.search(
                    f"{village_rec.get('name_en', '')} {village_rec.get('upazila', '')} {village_rec.get('nearest_site', '')}"
                )
            )
        )
        or any(
            (s.get("victim_max") or 0) >= IMPLAUSIBLE_RURAL_TOLL_THRESHOLD
            for s in top_corroborated
            if s.get("distance_km") is not None and s["distance_km"] <= 5.0
        )
    )
    if deaths_max > IMPLAUSIBLE_RURAL_TOLL_THRESHOLD and is_rural and not matches_chuknagar_or_dhaka:
        flags.append("IMPLAUSIBLE_RURAL_TOLL")
        stage_d -= 12

    # 5. Contradiction check: CONFIRMED_NO_KILLINGS_1971 within 1.0 km of a documented boddhobhumi
    near_boddhobhumi_1km = False
    if report_type == "CONFIRMED_NO_KILLINGS_1971":
        if deaths_max > 0 or deaths_min > 0:
            flags.append("ZERO_REPORT_WITH_NONZERO_DEATHS")
            stage_d -= 10
        if v_nearest_km is not None and v_nearest_km <= 1.0 and v_nearest_name:
            near_boddhobhumi_1km = True
        for s in top_corroborated:
            if s.get("distance_km") is not None and s["distance_km"] <= 1.0:
                near_boddhobhumi_1km = True
                break
        if near_boddhobhumi_1km:
            flags.append("CONTRADICTS_NEARBY_BODDHOBHUMI")
            stage_d -= 10

    stage_d = max(0, min(20, stage_d))

    # ── Stage E: Entity-Resolution & MSE Witness Overlap (0–10 pts) ──────
    independent_matches: list[dict[str, Any]] = []
    overlapping_martyrs: set[str] = set()
    submitted_martyr_norms = {
        pk
        for m in martyr_names
        if m
        and (
            pk := normalize_bangla_martyr_name(
                m.get("name_bn") or m.get("name") or "" if isinstance(m, dict) else str(m)
            )["phonetic_key"]
        )
    }

    if village_id:
        try:
            with guard_db_connection(db_path) as conn:
                existing_rows = conn.execute(
                    "SELECT submission_id, village_id, report_type, event_date_1971, "
                    "martyr_names_json, normalized_summary, subnet_hash, moderation_status "
                    "FROM roster_submissions "
                    "WHERE village_id = ? AND moderation_status != 'rejected' "
                    "ORDER BY created_at DESC LIMIT 100",
                    (village_id,),
                ).fetchall()
        except sqlite3.Error:
            existing_rows = []

        for row in existing_rows:
            other_subnet = str(row["subnet_hash"] or "")
            # Must be an INDEPENDENT submitter (different subnet_hash)
            if subnet_hash and other_subnet == subnet_hash:
                continue
            other_type = str(row["report_type"] or "")
            compatible_type = (
                other_type == report_type
                or (other_type in KILLING_CLAIM_REPORT_TYPES and report_type in KILLING_CLAIM_REPORT_TYPES)
            )
            if not compatible_type:
                continue

            other_date, _ = _parse_event_date(str(row["event_date_1971"] or ""))
            date_match = False
            if parsed_date and other_date:
                date_match = abs((parsed_date - other_date).days) <= 7

            try:
                other_martyrs = json.loads(str(row["martyr_names_json"] or "[]"))
            except json.JSONDecodeError:
                other_martyrs = []
            other_martyr_norms = {
                pk
                for m in other_martyrs
                if m
                and (
                    pk := normalize_bangla_martyr_name(
                        m.get("name_bn") or m.get("name") or "" if isinstance(m, dict) else str(m)
                    )["phonetic_key"]
                )
            }
            shared_martyrs = submitted_martyr_norms & other_martyr_norms

            other_tokens = _extract_meaningful_tokens(str(row["normalized_summary"] or ""))
            tok_overlap = len(report_tokens & other_tokens)

            if shared_martyrs or date_match or tok_overlap >= 2 or other_type == report_type:
                overlapping_martyrs.update(shared_martyrs)
                independent_matches.append(
                    {
                        "submission_id": str(row["submission_id"]),
                        "date_match": date_match,
                        "shared_martyr_count": len(shared_martyrs),
                        "token_overlap": tok_overlap,
                    }
                )

    independent_witness_overlap = len(independent_matches)
    matched_submission_ids = [m["submission_id"] for m in independent_matches]

    if independent_witness_overlap >= 2:
        stage_e = 10
    elif independent_witness_overlap == 1:
        stage_e = 8
    elif source_url or source_citation or martyr_names:
        stage_e = 5
    else:
        stage_e = 3

    if independent_witness_overlap > 0:
        flags.append("INDEPENDENT_WITNESS_CORROBORATED")

    # ── Total Score & 5-Tier Verdict Decision ────────────────────────────
    total_score = max(0, min(100, stage_a + stage_b + stage_c + stage_d + stage_e))
    flags = list(dict.fromkeys(flags))

    hard_reject_flags = {
        "ANACHRONISTIC_POST_LIBERATION_DATE",
        "OUT_OF_1971_WAR_WINDOW",
        "KEYBOARD_MASH_GIBBERISH",
        "LOW_ENTROPY_TEXT",
        "REPEATED_CHAR_SPAM",
        "REPEATED_TOKEN_SPAM",
    }
    human_review_flags = {
        "CONTRADICTS_NEARBY_BODDHOBHUMI",
        "IMPLAUSIBLE_RURAL_TOLL",
        "ZERO_REPORT_WITH_NONZERO_DEATHS",
        "DISTRICT_MISMATCH_WITH_VILLAGE_ID",
        "UNKNOWN_VILLAGE_ID",
        "INVALID_EVENT_DATE_FORMAT",
    }

    if any(f in hard_reject_flags for f in flags) or total_score < 30:
        tier = "TIER_5_FLAGGED_REJECTED"
    elif any(f in human_review_flags for f in flags):
        tier = "TIER_3_NEEDS_HUMAN_REVIEW"
    elif report_type == "CONFIRMED_NO_KILLINGS_1971" and not near_boddhobhumi_1km and deaths_max == 0:
        tier = "TIER_4_CONFIRMED_ZERO"
    elif total_score >= 75 and (
        bool(top_corroborated)
        or independent_witness_overlap >= 1
        or bool(source_url)
    ):
        tier = "TIER_1_CORROBORATED_PRIMARY"
    elif total_score >= 55:
        tier = "TIER_2_PLAUSIBLE_PARTIAL"
    else:
        tier = "TIER_3_NEEDS_HUMAN_REVIEW"

    explanation_bn, explanation_en = _build_verdict_explanations(
        tier=tier,
        total_score=total_score,
        flags=flags,
        village_rec=village_rec,
        district_bn=idx.slug_to_district_bn.get(effective_district_slug, ""),
        lib_date=lib_date,
        corroborated_count=len(top_corroborated),
        closest_km=closest_km,
        independent_witness_overlap=independent_witness_overlap,
    )

    return {
        "score": total_score,
        "tier": tier,
        "stage_scores": {
            "stage_a_gazetteer": stage_a,
            "stage_b_chronology": stage_b,
            "stage_c_spatial": stage_c,
            "stage_d_forensics": stage_d,
            "stage_e_entity_mse": stage_e,
        },
        "flags": flags,
        "gazetteer_match": village_rec,
        "chronology": chronology_detail,
        "corroborated_nearby_sites": top_corroborated,
        "closest_canonical_site_km": round(closest_km, 2) if closest_km is not None else None,
        "forensics": {
            "shannon_entropy": round(entropy, 3),
            "unique_token_ratio": round(unique_ratio, 3),
            "symbol_ratio": round(symbol_ratio, 3),
            "contradicts_nearby_boddhobhumi": near_boddhobhumi_1km,
        },
        "independent_witness_overlap": independent_witness_overlap,
        "matched_submission_ids": matched_submission_ids,
        "overlapping_martyr_names": sorted(overlapping_martyrs),
        "should_increment_overlap_not_double_count": independent_witness_overlap > 0,
        "explanation_bn": explanation_bn,
        "explanation_en": explanation_en,
    }


def _build_verdict_explanations(
    *,
    tier: str,
    total_score: int,
    flags: list[str],
    village_rec: dict[str, Any] | None,
    district_bn: str = "",
    lib_date: date | None,
    corroborated_count: int,
    closest_km: float | None,
    independent_witness_overlap: int,
) -> tuple[str, str]:
    score_bn = to_bengali_digits(total_score)
    if village_rec and village_rec.get("name_bn"):
        place_bn = f"{village_rec['name_bn']} ({district_bn})" if district_bn else str(village_rec["name_bn"])
    elif district_bn:
        place_bn = f"{district_bn} জেলা"
    else:
        place_bn = "উল্লিখিত এলাকা"

    if tier == "TIER_5_FLAGGED_REJECTED":
        if "ANACHRONISTIC_POST_LIBERATION_DATE" in flags and lib_date is not None:
            lib_bn = to_bengali_digits(lib_date.isoformat())
            bn = (
                f"সময়ের অসংগতি শনাক্ত হয়েছে (স্কোর {score_bn}/১০০): {place_bn} এলাকা {lib_bn} তারিখে মুক্ত হয়েছিল; "
                "এর দুই দিনের বেশি পরে পাকিস্তানি সেনা বা রাজাকারের হত্যাকাণ্ডের দাবি ঐতিহাসিক কালপঞ্জির সঙ্গে মেলে না।"
            )
            en = (
                f"Rejected (score {total_score}/100): Post-liberation anachronism — "
                f"district was liberated on {lib_date.isoformat()}."
            )
            return bn, en
        if "OUT_OF_1971_WAR_WINDOW" in flags:
            bn = (
                f"সময়ের অসংগতি (স্কোর {score_bn}/১০০): উল্লিখিত তারিখ ১৯৭১ সালের ১ মার্চ থেকে ১৯৭২ সালের ৩১ জানুয়ারি "
                "মুক্তিযুদ্ধের সময়সীমার বাইরে।"
            )
            en = f"Rejected (score {total_score}/100): Date falls outside the 1971-03-01 to 1972-01-31 window."
            return bn, en
        bn = (
            f"প্রতিবেদনটি স্বয়ংক্রিয় মানদণ্ডে প্রত্যাখ্যাত হয়েছে (স্কোর {score_bn}/১০০): "
            "অস্পষ্ট, পুনরাবৃত্তিমূলক বা অসামঞ্জস্যপূর্ণ লেখা শনাক্ত হয়েছে।"
        )
        en = f"Rejected (score {total_score}/100): Failed forensic quality/plausibility checks ({', '.join(flags)})."
        return bn, en

    if tier == "TIER_3_NEEDS_HUMAN_REVIEW":
        if "CONTRADICTS_NEARBY_BODDHOBHUMI" in flags:
            km_bn = to_bengali_digits(f"{closest_km:.1f}") if closest_km is not None else "১.০"
            bn = (
                f"মানব-পর্যালোচনার জন্য প্রেরিত (স্কোর {score_bn}/১০০): প্রতিবেদনটিতে ১৯৭১ সালে কোনো হত্যাকাণ্ড "
                f"হয়নি বলা হয়েছে, কিন্তু {km_bn} কিলোমিটারের মধ্যেই নথিভুক্ত বধ্যভূমি রয়েছে। সম্পাদকীয় যাচাই প্রয়োজন।"
            )
            en = (
                f"Routed to human review (score {total_score}/100): Zero-killing claim contradicts "
                f"a documented killing site within {closest_km} km."
            )
            return bn, en
        if "IMPLAUSIBLE_RURAL_TOLL" in flags:
            bn = (
                f"মানব-পর্যালোচনার জন্য প্রেরিত (স্কোর {score_bn}/১০০): একটি গ্রামীণ জনপদের জন্য ১৫,০০০-এর বেশি "
                "শহীদের সংখ্যা দাবি করা হয়েছে; প্রাথমিক দলিল ও সম্পাদকীয় যাচাই প্রয়োজন।"
            )
            en = (
                f"Routed to human review (score {total_score}/100): Single-village rural death toll "
                "exceeds 15,000 without Chuknagar/Dhaka match."
            )
            return bn, en
        bn = (
            f"সম্পাদকীয় পর্যালোচনার জন্য সংরক্ষিত (স্কোর {score_bn}/১০০): {place_bn} সংক্রান্ত প্রতিবেদনটি "
            "অতিরিক্ত ঐতিহাসিক ও ভৌগোলিক যাচাইয়ের পর চূড়ান্ত করা হবে।"
        )
        en = (
            f"Routed to human review (score {total_score}/100): "
            f"Requires editorial verification ({', '.join(flags) or 'moderate score'})."
        )
        return bn, en

    if tier == "TIER_4_CONFIRMED_ZERO":
        bn = (
            f"শূন্য-হত্যাকাণ্ড প্রতিবেদন হিসেবে পর্যালোচনা-তালিকায় সংরক্ষিত (স্কোর {score_bn}/১০০): "
            f"{place_bn} এলাকায় নথিভুক্ত কোনো নিকটবর্তী বধ্যভূমির সঙ্গে অসংগতি পাওয়া যায়নি। "
            "সম্পাদকীয় অনুমোদনের পর এটি পরিসংখ্যানে যুক্ত হবে।"
        )
        en = (
            f"Provisional confirmed-zero report (score {total_score}/100): "
            "Grounded settlement with no documented boddhobhumi within 1.0 km; queued for human approval."
        )
        return bn, en

    if tier == "TIER_1_CORROBORATED_PRIMARY":
        parts_bn = [
            f"উচ্চ আস্থা ও প্রাথমিক দলিলসমর্থিত (স্কোর {score_bn}/১০০): {place_bn} গেজেটিয়ারে নিশ্চিত হয়েছে"
        ]
        if corroborated_count > 0:
            parts_bn.append(
                f"এবং ১০ কিলোমিটার ব্যাসার্ধে {to_bengali_digits(corroborated_count)}টি নথিভুক্ত বধ্যভূমি/ঘটনার সঙ্গে সামঞ্জস্য রয়েছে"
            )
        if independent_witness_overlap > 0:
            parts_bn.append(
                f"({to_bengali_digits(independent_witness_overlap)}টি স্বতন্ত্র সাক্ষ্যের সঙ্গে মিল পাওয়া গেছে — দ্বৈত গণনা এড়ানো হয়েছে)"
            )
        parts_bn.append("। সম্পাদকীয় অনুমোদনের পর মূল আর্কাইভে প্রকাশিত হবে।")
        en = (
            f"Tier 1 corroborated primary report (score {total_score}/100): Grounded with "
            f"{corroborated_count} nearby canonical site(s) and {independent_witness_overlap} "
            "independent witness match(es); quarantined pending editorial approval."
        )
        return " ".join(parts_bn), en

    # TIER_2_PLAUSIBLE_PARTIAL
    bn = (
        f"সম্ভাব্য ও সামঞ্জস্যপূর্ণ নাগরিক প্রতিবেদন (স্কোর {score_bn}/১০০): {place_bn} গেজেটিয়ার ও "
        "১৯৭১ সালের কালপঞ্জির সঙ্গে সামঞ্জস্যপূর্ণ। সম্পাদকীয় যাচাইয়ের জন্য কোয়ারেন্টাইন তালিকায় সংরক্ষিত হয়েছে।"
    )
    en = (
        f"Tier 2 plausible partial report (score {total_score}/100): Gazetteer and 1971 chronology "
        "consistent; quarantined pending editorial review."
    )
    return bn, en


# ── Layer 7: Quarantine Workflow & Chapman/Sekar-Deming MSE + Village Frame ──


def evaluate_and_quarantine_submission(
    payload: dict[str, Any],
    *,
    client_ip: str | None = None,
    challenge: dict[str, Any] | None = None,
    honeypot_fields: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    now: float | None = None,
    skip_challenge: bool = False,
    block_on_pii: bool = False,
    rate_limits: dict[str, int] | None = None,
    soft_queue: bool = False,
    device_token: str | None = None,
) -> dict[str, Any]:
    """End-to-end 7-Layer pipeline: PoW -> Dwell/Honeypot -> Rate Limits -> Sanitize ->
    Brigade/Dup -> 5-Stage AI Verification -> Quarantine (`moderation_status='pending_review'`).
    """
    now_ts = float(now if now is not None else time.time())
    now_int = int(now_ts)

    # Extract honeypot fields from payload if not explicitly passed
    hp_fields = dict(honeypot_fields or {})
    for f in HONEYPOT_FIELD_NAMES:
        if f not in hp_fields and isinstance(payload, dict) and f in payload:
            hp_fields[f] = payload.get(f)

    # Pre-check honeypot before any DB/crypto work
    for f in HONEYPOT_FIELD_NAMES:
        val = hp_fields.get(f)
        if val is not None and str(val).strip() != "":
            return {
                "accepted": False,
                "layer_blocked": 2,
                "code": "HONEYPOT_TRIGGERED",
                "message_bn": "স্বয়ংক্রিয় বট জমা শনাক্ত হওয়ায় অনুরোধটি গ্রহণ করা হয়নি।",
                "message_en": f"Honeypot trap field '{f}' was populated.",
            }

    # Layer 3: Rate limits & daily-salted privacy-preserving subnet/device hash
    raw_vid = str(payload.get("village_id") or "").strip() if isinstance(payload, dict) else ""
    rate_res = check_rate_limits(
        client_ip,
        village_id=raw_vid,
        db_path=db_path,
        now=now_ts,
        limits=rate_limits,
        soft_queue=soft_queue,
        device_token=device_token,
    )
    subnet_hash = rate_res["subnet_hash"]
    device_hash = str(rate_res.get("device_hash") or "")
    if not rate_res["ok"]:
        return {
            "accepted": False,
            "layer_blocked": 3,
            "code": rate_res["code"],
            "retry_after_sec": rate_res["retry_after_sec"],
            "counts": rate_res["counts"],
            "message_bn": rate_res["message_bn"],
            "message_en": rate_res["message_en"],
        }

    # Layer 1 & 2: Server-signed single-use PoW challenge + dwell time
    if not skip_challenge:
        ch = challenge or (payload.get("challenge") if isinstance(payload, dict) else None)
        if not isinstance(ch, dict):
            return {
                "accepted": False,
                "layer_blocked": 1,
                "code": "MISSING_POW_CHALLENGE",
                "message_bn": "সুরক্ষা চ্যালেঞ্জ পাওয়া যায়নি। অনুগ্রহ করে পৃষ্ঠাটি রিলোড করে আবার চেষ্টা করুন।",
                "message_en": "Missing signed PoW challenge payload.",
            }
        ch_res = verify_challenge(
            nonce=str(ch.get("nonce") or ""),
            issued_at=ch.get("issued_at", 0),
            difficulty=ch.get("difficulty", 0),
            signature=str(ch.get("signature") or ""),
            pow_solution=ch.get("solution", ch.get("pow_solution", "")),
            honeypot_fields=hp_fields,
            subnet_hash=subnet_hash,
            db_path=db_path,
            now=now_ts,
            consume=True,
        )
        if not ch_res["ok"]:
            layer_num = 2 if ch_res["code"] in ("BOT_TOO_FAST", "HONEYPOT_TRIGGERED") else 1
            return {
                "accepted": False,
                "layer_blocked": layer_num,
                "code": ch_res["code"],
                "message_bn": ch_res["message_bn"],
                "message_en": ch_res["message_en"],
            }

    # Layer 4: Strict sanitization & exploit/PII defense
    san_res = sanitize_submission(payload, block_on_pii=block_on_pii)
    if not san_res["ok"]:
        return {
            "accepted": False,
            "layer_blocked": 4,
            "code": san_res["code"],
            "errors": san_res["errors"],
            "pii_redacted": san_res["pii_redacted"],
            "security_flags": san_res["security_flags"],
            "message_bn": san_res["message_bn"],
            "message_en": san_res["message_en"],
        }
    clean = san_res["sanitized"]

    # Layer 5: Duplicate & coordinated copy-paste brigade detector
    dup_res = check_duplicate_or_brigade(
        village_id=clean["village_id"],
        report_type=clean["report_type"],
        summary_text=clean["summary_text"],
        subnet_hash=subnet_hash,
        device_hash=device_hash,
        db_path=db_path,
        now=now_ts,
    )
    if not dup_res["ok"]:
        return {
            "accepted": False,
            "layer_blocked": 5,
            "code": dup_res["code"],
            "max_similarity": dup_res["max_similarity"],
            "matched_submission_id": dup_res["matched_submission_id"],
            "message_bn": dup_res["message_bn"],
            "message_en": dup_res["message_en"],
        }

    # Layer 6: 5-Stage Zero-Cost AI Archival Verification
    ver_res = verify_1971_report(
        clean,
        subnet_hash=subnet_hash,
        db_path=db_path,
        data_dir=data_dir,
    )

    # Layer 7: Quarantine storage (ALWAYS pending_review for public submissions!)
    moderation_status = "pending_review"
    submission_id = f"R71-SUB-{secrets.token_hex(6).upper()}"
    gaz = ver_res.get("gazetteer_match") or {}
    resolved_district = str(gaz.get("district") or clean["district"])
    resolved_upazila = str(gaz.get("upazila") or clean["upazila"])

    with guard_db_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO roster_submissions (
                submission_id, village_id, district, upazila, report_type,
                event_date_1971, deaths_min, deaths_max, martyr_names_json,
                summary_text, normalized_summary, content_sha256,
                source_url, source_citation, submitter_relation, subnet_hash, device_hash,
                verification_score, verification_tier, verification_flags_json,
                verification_detail_json, corroborated_sites_json,
                independent_witness_overlap, matched_submission_ids_json,
                moderation_status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                submission_id,
                clean["village_id"],
                resolved_district,
                resolved_upazila,
                clean["report_type"],
                clean["event_date_1971"],
                clean["deaths_min"],
                clean["deaths_max"],
                json.dumps(clean["martyr_names"], ensure_ascii=False),
                clean["summary_text"],
                dup_res["normalized_summary"],
                dup_res["content_sha256"],
                clean["source_url"],
                clean["source_citation"],
                clean["submitter_relation"],
                subnet_hash,
                device_hash,
                ver_res["score"],
                ver_res["tier"],
                json.dumps(ver_res["flags"], ensure_ascii=False),
                json.dumps(
                    {
                        "stage_scores": ver_res["stage_scores"],
                        "chronology": ver_res["chronology"],
                        "forensics": ver_res["forensics"],
                        "security_flags": san_res["security_flags"],
                        "pii_redacted": san_res["pii_redacted"],
                        "queued_for_review": bool(rate_res.get("queued_for_review", False)),
                        "queue_reason": rate_res.get("queue_reason"),
                        "is_corroboration": bool(dup_res.get("is_corroboration", False)),
                    },
                    ensure_ascii=False,
                ),
                json.dumps(ver_res["corroborated_nearby_sites"], ensure_ascii=False),
                ver_res["independent_witness_overlap"],
                json.dumps(ver_res["matched_submission_ids"], ensure_ascii=False),
                moderation_status,
                now_int,
                now_int,
            ),
        )

        # Increment independent_witness_overlap on matched earlier submissions instead of double-counting
        for matched_id in ver_res["matched_submission_ids"]:
            conn.execute(
                "UPDATE roster_submissions "
                "SET independent_witness_overlap = independent_witness_overlap + 1, updated_at = ? "
                "WHERE submission_id = ?",
                (now_int, matched_id),
            )

        conn.execute(
            "INSERT INTO roster_rate_log (subnet_hash, village_id, created_at, status, device_hash) "
            "VALUES (?, ?, ?, ?, ?)",
            (subnet_hash, clean["village_id"], now_int, moderation_status, device_hash),
        )

    return {
        "accepted": True,
        "submission_id": submission_id,
        "moderation_status": moderation_status,
        "quarantined": True,
        "queued_for_review": bool(rate_res.get("queued_for_review", False)),
        "queue_reason": rate_res.get("queue_reason"),
        "is_corroboration": bool(dup_res.get("is_corroboration", False)),
        "verification": ver_res,
        "sanitized": clean,
        "pii_redacted": san_res["pii_redacted"],
        "security_flags": san_res["security_flags"],
        "message_bn": ver_res["explanation_bn"],
        "message_en": ver_res["explanation_en"],
    }


def _validate_non_negative_int_count(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise TypeError(f"{name} must be a non-negative integer, not bool.")
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(f"{name} must be a finite integer count, got {value!r}.")
        val = int(value)
    elif isinstance(value, int):
        val = value
    else:
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}.")
    if val < 0:
        raise ValueError("list1_count, list2_count, and overlap_count must be >= 0.")
    return val


def compute_chapman_mse(
    list1_count: int,
    list2_count: int,
    overlap_count: int,
) -> dict[str, Any]:
    """Layer 7: Exact Chapman (1951) / Sekar-Deming (1949) two-list Capture-Recapture MSE.

    Formulas:
      N_hat      = ((n1 + 1) * (n2 + 1)) / (m + 1) - 1
      N_obs      = n1 + n2 - m
      N_00       = N_hat - N_obs = ((n1 - m) * (n2 - m)) / (m + 1)
      Var(N_hat) = ((n1 + 1) * (n2 + 1) * (n1 - m) * (n2 - m)) / ((m + 1)^2 * (m + 2))   [Seber 1970]
      SE(N_hat)  = sqrt(Var(N_hat))
      CI_95      = [max(N_obs, N_hat - z * SE), N_hat + z * SE]  where z = 1.959963984540054
    """
    n1 = _validate_non_negative_int_count(list1_count, "list1_count")
    n2 = _validate_non_negative_int_count(list2_count, "list2_count")
    m = _validate_non_negative_int_count(overlap_count, "overlap_count")

    if m > min(n1, n2):
        raise ValueError(
            f"overlap_count ({m}) cannot exceed min(list1_count={n1}, list2_count={n2})."
        )

    observed_unique = n1 + n2 - m
    # Compute n_00 directly to avoid catastrophic floating-point cancellation when n_hat ≈ observed_unique.
    n_00 = ((n1 - m) * (n2 - m)) / (m + 1.0)
    n_hat = observed_unique + n_00
    variance = ((n1 + 1) * (n2 + 1) * (n1 - m) * (n2 - m)) / (((m + 1) ** 2) * (m + 2))
    se = math.sqrt(max(0.0, variance))

    z_95 = 1.959963984540054
    ci_95_low = max(float(observed_unique), n_hat - z_95 * se)
    ci_95_high = n_hat + z_95 * se

    # Log-transformed Burnham (1987) / Chao (1987) 95% CI (preferred when overlap is small)
    if n_00 > 0.0 and variance > 0.0:
        log_term = math.log1p(variance / (n_00**2))
        c_factor = math.exp(z_95 * math.sqrt(max(0.0, log_term)))
        if math.isfinite(c_factor) and c_factor > 0.0:
            ci_95_log_low = observed_unique + (n_00 / c_factor)
            ci_95_log_high = observed_unique + (n_00 * c_factor)
        else:
            ci_95_log_low = float(observed_unique)
            ci_95_log_high = ci_95_high
    else:
        ci_95_log_low = float(observed_unique)
        ci_95_log_high = float(observed_unique)

    sekar_deming_n_hat = (n1 * n2) / m if m > 0 else None
    if n_hat > 0.0:
        coverage_rate_pct = round(observed_unique / n_hat * 100.0, 2)
        undocumented_share_pct = round(max(0.0, 100.0 - coverage_rate_pct), 2)
    else:
        coverage_rate_pct = 0.0
        undocumented_share_pct = 0.0

    estimable = bool(n1 > 0 and n2 > 0)
    validity_warning: str | None = None
    if not estimable:
        validity_warning = "One or both lists are empty; capture-recapture cannot estimate missed events."
    elif m == 0:
        validity_warning = "Zero list overlap (m=0); Chapman estimate is an upper-bound approximation only."
    elif m < 5:
        validity_warning = "Small overlap (m<5); confidence interval is wide and sensitive to matching error."

    return {
        "n1": n1,
        "n2": n2,
        "overlap": m,
        "observed_unique": observed_unique,
        "n_hat": round(n_hat, 2),
        "n_00": round(n_00, 2),
        "variance": round(variance, 4),
        "se": round(se, 2),
        "ci_95_low": round(ci_95_low, 2),
        "ci_95_high": round(ci_95_high, 2),
        "ci_95_log_low": round(ci_95_log_low, 2),
        "ci_95_log_high": round(ci_95_log_high, 2),
        "sekar_deming_n_hat": round(sekar_deming_n_hat, 2) if sekar_deming_n_hat is not None else None,
        "coverage_rate_pct": coverage_rate_pct,
        "undocumented_share_pct": undocumented_share_pct,
        "estimable": estimable,
        "method": "Chapman (1951) / Sekar-Deming (1949) with Seber (1970) variance",
        "validity_warning": validity_warning,
    }


def compute_village_frame_summary(
    *,
    db_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    include_districts: bool = False,
) -> dict[str, Any]:
    """Layer 7: Combine the 104,820-settlement sampling frame with live SQLite quarantine/approved metrics.

    Pending submissions remain strictly quarantined and NEVER alter verified coverage totals.
    """
    idx = get_reference_index(data_dir)
    totals = dict(idx.frame_meta.get("national_totals") or {})
    total_settlements = int(totals.get("total_settlements") or len(idx.villages_by_id))
    rural_villages = int(totals.get("rural_villages") or 0)
    urban_mahallas = int(totals.get("urban_mahallas") or 0)
    archive_documented = int(totals.get("archive_documented") or 0)
    near_documented_5km = int(totals.get("near_documented_5km") or 0)
    unsurveyed_baseline = int(totals.get("unsurveyed") or 0)

    status_counts = {
        "pending_review": 0,
        "approved": 0,
        "rejected": 0,
        "needs_human_review": 0,
    }
    approved_villages: set[str] = set()
    approved_unsurveyed_villages: set[str] = set()
    approved_zero_villages: set[str] = set()
    approved_killing_villages: set[str] = set()
    pending_villages: set[str] = set()
    approved_overlap_villages: set[str] = set()
    approved_by_district: dict[str, set[str]] = {}
    pending_by_district: dict[str, set[str]] = {}

    with guard_db_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT village_id, district, report_type, moderation_status, independent_witness_overlap "
            "FROM roster_submissions"
        ).fetchall()

    for row in rows:
        mod = str(row["moderation_status"] or "pending_review")
        vid = str(row["village_id"] or "")
        rtype = str(row["report_type"] or "")
        status_counts[mod] = status_counts.get(mod, 0) + 1

        v_rec = idx.villages_by_id.get(vid)
        d_slug = v_rec["district_slug"] if v_rec else idx.resolve_district_slug(str(row["district"] or ""))

        if mod == "approved" and vid:
            approved_villages.add(vid)
            approved_by_district.setdefault(d_slug, set()).add(vid)
            if v_rec is not None:
                if v_rec.get("status") == "U":
                    approved_unsurveyed_villages.add(vid)
                elif v_rec.get("status") == "D":
                    approved_overlap_villages.add(vid)
            if rtype == "CONFIRMED_NO_KILLINGS_1971":
                approved_zero_villages.add(vid)
            elif rtype in KILLING_CLAIM_REPORT_TYPES:
                approved_killing_villages.add(vid)
        elif mod in ("pending_review", "needs_human_review") and vid:
            pending_villages.add(vid)
            pending_by_district.setdefault(d_slug, set()).add(vid)

    remaining_unsurveyed = max(0, unsurveyed_baseline - len(approved_unsurveyed_villages))
    verified_covered = archive_documented + near_documented_5km + len(approved_unsurveyed_villages)
    archive_only_pct = (archive_documented / total_settlements * 100.0) if total_settlements else 0.0
    baseline_covered_pct = (
        (archive_documented + near_documented_5km) / total_settlements * 100.0
        if total_settlements
        else 0.0
    )
    combined_verified_pct = (
        min(total_settlements, verified_covered) / total_settlements * 100.0
        if total_settlements
        else 0.0
    )

    # Village-level Chapman MSE between List 1 (archive-documented settlements) and
    # List 2 (approved citizen killing/site villages) when citizen data exists.
    # Strictly a village-level coverage diagnostic — NEVER a national death toll.
    village_mse_note_bn = (
        "এই গ্রাম-ভিত্তিক চ্যাপম্যান হিসাবটি কেবল কতগুলো গ্রাম ও মহল্লায় ১৯৭১-এর ঘটনার তথ্য "
        "নথিভুক্ত হয়েছে তা যাচাইয়ের একটি পরিসংখ্যানগত আচ্ছাদন সূচক — এটি কোনোভাবেই জাতীয় "
        "শহীদ সংখ্যা বা মোট প্রাণহানির হিসাব নয়। আর্কাইভ তালিকা ও নাগরিক প্রতিবেদনের মধ্যে "
        "ইতিবাচক নির্ভরতা থাকার কারণে এই মান কেবল নিম্নসীমা হিসেবে বিবেচ্য।"
    )
    mse_estimate: dict[str, Any] | None = None
    if approved_killing_villages:
        mse_estimate = compute_chapman_mse(
            list1_count=archive_documented,
            list2_count=len(approved_killing_villages),
            overlap_count=len(approved_killing_villages & approved_overlap_villages),
        )
        mse_estimate["estimation_unit"] = "villages_not_person_deaths"
        mse_estimate["positive_dependence_warning"] = True
        mse_estimate["methodological_note_bn"] = village_mse_note_bn

    result: dict[str, Any] = {
        "generated_on": idx.frame_meta.get("generated_on", ""),
        "estimation_unit": "villages_not_person_deaths",
        "positive_dependence_warning": True,
        "methodological_note_bn": village_mse_note_bn,
        "national_frame": {
            "districts": int(totals.get("districts") or len(idx.districts_by_slug)),
            "total_settlements": total_settlements,
            "rural_villages": rural_villages,
            "urban_mahallas": urban_mahallas,
            "archive_documented": archive_documented,
            "near_documented_5km": near_documented_5km,
            "unsurveyed_baseline": unsurveyed_baseline,
            "remaining_unsurveyed_verified": remaining_unsurveyed,
        },
        "coverage_metrics": {
            "archive_documented_pct": round(archive_only_pct, 2),
            "baseline_documented_or_5km_pct": round(baseline_covered_pct, 2),
            "combined_verified_coverage_pct": round(combined_verified_pct, 2),
            "approved_citizen_villages": len(approved_villages),
            "approved_new_from_unsurveyed": len(approved_unsurveyed_villages),
            "approved_confirmed_zero_villages": len(approved_zero_villages),
            "approved_killing_site_villages": len(approved_killing_villages),
            "quarantined_pending_villages": len(pending_villages),
        },
        "moderation_queue": {
            "pending_review": status_counts.get("pending_review", 0),
            "needs_human_review": status_counts.get("needs_human_review", 0),
            "approved": status_counts.get("approved", 0),
            "rejected": status_counts.get("rejected", 0),
            "quarantine_enforced": True,
        },
        "village_mse_estimate": mse_estimate,
    }

    if include_districts:
        dist_rows: list[dict[str, Any]] = []
        for dist in idx.frame_meta.get("districts", []):
            slug = normalize_district_key(dist.get("slug") or dist.get("district"))
            d_total = int(dist.get("total_settlements") or 0)
            d_arch = int(dist.get("archive_documented") or 0)
            d_near = int(dist.get("near_documented_5km") or 0)
            d_unsurv = int(dist.get("unsurveyed") or 0)
            d_app = len(approved_by_district.get(slug, set()))
            d_pend = len(pending_by_district.get(slug, set()))
            dist_rows.append(
                {
                    "district": dist.get("district", ""),
                    "slug": slug,
                    "division": dist.get("division", ""),
                    "sector_1971": dist.get("sector_1971"),
                    "liberation_date": dist.get("liberation_date", ""),
                    "total_settlements": d_total,
                    "archive_documented": d_arch,
                    "near_documented_5km": d_near,
                    "unsurveyed_baseline": d_unsurv,
                    "approved_citizen_villages": d_app,
                    "quarantined_pending_villages": d_pend,
                    "archive_coverage_pct": round((d_arch / d_total * 100.0), 2) if d_total else 0.0,
                }
            )
        result["districts"] = dist_rows

    return result


def init_roster_db(db_path: str | Path | None = None) -> Path:
    """Alias for init_guard_db expected by the FastAPI roster router."""
    return init_guard_db(db_path)


def load_settlement_by_id(
    settlement_id: str,
    data_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Lookup a single village or city ward by village_id from the 104,820-settlement frame."""
    idx = get_reference_index(data_dir)
    return idx.lookup_village(settlement_id, db_path=db_path)


def search_settlements(
    q: str = "",
    district: str | None = None,
    settlement_type: str | None = None,
    status: str | None = None,
    limit: int = 25,
    data_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Search Bangla and English settlements across all 104,820 villages & city wards."""
    idx = get_reference_index(data_dir)
    idx.ensure_loaded()
    q_low = (q or "").strip().lower()
    d_slug = idx.resolve_district_slug(district) if district else ""
    st_filter = (settlement_type or "").strip().lower()
    status_filter = (status or "").strip().lower()
    out: list[dict[str, Any]] = []
    cap = max(1, min(100, int(limit or 25)))
    for rec in idx.villages_by_id.values():
        if d_slug and rec.get("district_slug") != d_slug:
            continue
        if st_filter:
            rtype = rec.get("type", "")
            if st_filter in ("urban", "urban_mahalla", "u") and rtype != "u":
                continue
            if st_filter in ("rural", "rural_village", "r") and rtype != "r":
                continue
        if status_filter:
            rstat = str(rec.get("status", "")).lower()
            if status_filter not in (
                rstat,
                "documented" if rstat == "d" else "near" if rstat == "n" else "unsurveyed",
            ):
                continue
        if q_low:
            hay = (
                f"{rec.get('name_bn', '')} {rec.get('name_en', '')} "
                f"{rec.get('union_or_ward', '')} {rec.get('upazila', '')} {rec.get('district', '')}"
            ).lower()
            if q_low not in hay:
                continue
        row = dict(rec)
        row.setdefault("id", row.get("village_id", ""))
        out.append(row)
        if len(out) >= cap:
            break
    return out


__all__ = [
    "DEFAULT_BRIGADE_WINDOW_HOURS",
    "DEFAULT_CHALLENGE_TTL_SEC",
    "DEFAULT_JACCARD_THRESHOLD",
    "DEFAULT_MIN_DWELL_SEC",
    "DEFAULT_POW_BITS",
    "DEFAULT_RATE_LIMITS",
    "VALID_REPORT_TYPES",
    "VERDICT_TIERS",
    "ArchiveReferenceIndex",
    "char_ngrams",
    "check_duplicate_or_brigade",
    "check_honeypot_and_dwell",
    "check_rate_limit",
    "check_rate_limits",
    "compute_chapman_mse",
    "compute_submission_hash",
    "compute_village_frame_summary",
    "evaluate_and_quarantine_submission",
    "extract_ip_subnet",
    "get_reference_index",
    "guard_db_connection",
    "hash_ip_subnet",
    "haversine_km",
    "init_guard_db",
    "init_roster_db",
    "issue_challenge",
    "jaccard_similarity",
    "load_settlement_by_id",
    "normalize_bangla_martyr_name",
    "normalize_district_key",
    "normalize_for_fingerprint",
    "normalize_upazila_key",
    "record_rate_event",
    "redact_living_pii",
    "sanitize_submission",
    "score_person_dedup_candidate",
    "search_settlements",
    "shannon_entropy",
    "solve_challenge_pow",
    "strip_unsafe_markup",
    "to_ascii_digits",
    "to_bengali_digits",
    "validate_source_url",
    "verify_1971_report",
    "verify_challenge",
    "verify_pow_solution",
]
