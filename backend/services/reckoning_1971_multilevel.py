"""4-Level Geographic Mass Data Collection Service for the 1971 Archive.

Supports effortless citizen & institutional reporting across all four administrative
precision levels of Bangladesh without blocking contributors who only know their
District, Upazila, or Union:

    1. district -> ADMIN:DIST:<district_slug>
    2. upazila  -> ADMIN:UPZ:<district_slug>:<upazila_slug>
    3. union    -> ADMIN:UNI:<district_slug>:<upazila_slug>:<union_slug>
    4. village  -> ADMIN:VIL:<district_slug>:<settlement_id>

Core guarantees:
  - Strict validation against the real 64-district hierarchy JSON (zero mock data).
  - 4-Custodian institutional role validation (mosque/imam, temple/puja committee,
    head teacher, UP secretary/village police) plus family/eyewitness contributors
    and Proxy Elder attribution.
  - Whole-Para Zero-Survivor NSUM (Network Scale-Up Method) erased-families fields
    with bounds validation (`0 <= erased <= total_households`).
  - Sealed `perpetrator_note` storage: stored with HMAC integrity seal in a dedicated
    sealed column and NEVER returned in public queries, feeds, or rollups.
  - Anti-double-counting hierarchical rollup separation: district, upazila, union,
    and village counts are NEVER naively summed across levels; provides strict
    per-level buckets, deduplicated same-key statistics, disjoint leaf lower bounds,
    and reconciled hierarchical envelopes with explicit overlap warnings.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import statistics
from collections import defaultdict
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from services.reckoning_1971_guard import (
        _BD_PHONE_RE,
        _EMAIL_RE,
        VALID_REPORT_TYPES,
        add_column,
        normalize_bangla_martyr_name,
        redact_living_pii,
        required_setting,
        strip_unsafe_markup,
        to_ascii_digits,
    )
except ImportError:  # pragma: no cover - fallback when imported as backend.services.*
    from backend.services.reckoning_1971_guard import (
        _BD_PHONE_RE,
        _EMAIL_RE,
        VALID_REPORT_TYPES,
        add_column,
        normalize_bangla_martyr_name,
        redact_living_pii,
        required_setting,
        strip_unsafe_markup,
        to_ascii_digits,
    )

# ── Constants & Schema Vocabularies ──────────────────────────────────────────

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_HIERARCHY_PATH = (
    _REPO_ROOT / "public" / "data" / "reckoning-1971" / "admin_hierarchy_4level.bn.json"
)
_DEFAULT_MULTILEVEL_DB = _REPO_ROOT / "backend" / "data" / "reckoning_1971_multilevel.db"

GEO_LEVELS: tuple[str, ...] = ("district", "upazila", "union", "village")
VALID_GEO_LEVELS: frozenset[str] = frozenset(GEO_LEVELS)

GEO_LEVEL_PREFIX: dict[str, str] = {
    "district": "DIST",
    "upazila": "UPZ",
    "union": "UNI",
    "village": "VIL",
}

GEO_LEVEL_LABELS_BN: dict[str, str] = {
    "district": "জেলা পর্যায়ে",
    "upazila": "উপজেলা / থানা পর্যায়ে",
    "union": "ইউনিয়ন / পৌরসভা পর্যায়ে",
    "village": "গ্রাম / মহল্লা / ওয়ার্ড পর্যায়ে",
}

FOUR_CUSTODIAN_ROLES: frozenset[str] = frozenset(
    {
        "mosque_imam",
        "temple_puja_committee",
        "head_teacher",
        "up_secretary_village_police",
    }
)

VALID_CUSTODIAN_ROLES: frozenset[str] = FOUR_CUSTODIAN_ROLES | frozenset(
    {"family_or_witness"}
)

CUSTODIAN_ROLE_LABELS_BN: dict[str, str] = {
    "mosque_imam": "মসজিদ কমিটি/ইমাম",
    "temple_puja_committee": "মন্দির/পূজা কমিটি",
    "head_teacher": "প্রধান শিক্ষক",
    "up_secretary_village_police": "ইউপি সচিব/গ্রাম পুলিশ",
    "family_or_witness": "পরিবার বা প্রত্যক্ষদর্শী",
}

VALID_MODERATION_STATUSES: frozenset[str] = frozenset(
    {
        "pending_review",
        "queued_cgnat_review",
        "needs_human_review",
        "appeal_pending",
        "approved",
        "verified",
        "rejected",
        "suppressed",
        "archived",
    }
)

PENDING_MODERATION_STATUSES: tuple[str, ...] = (
    "pending_review",
    "queued_cgnat_review",
    "needs_human_review",
    "appeal_pending",
)

MAX_ESTIMATED_KILLED = 100_000
MAX_NSUM_HOUSEHOLDS = 50_000
MAX_PERPETRATOR_NOTE_CHARS = 2000
MAX_NARRATIVE_CHARS = 5000
MAX_CITATION_CHARS = 1000

SEALED_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "perpetrator_note",
        "perpetrator_note_sealed",
        "perpetrator_note_hmac",
        "subnet_hash",
        "contact_hash",
        "phone_hash",
        "takedown_token_hash",
    }
)

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")
_SETTLEMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")

_MULTILEVEL_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS multilevel_reports (
    report_id TEXT PRIMARY KEY,
    geo_level TEXT NOT NULL CHECK(geo_level IN ('district', 'upazila', 'union', 'village')),
    canonical_geo_key TEXT NOT NULL,
    district_slug TEXT NOT NULL,
    district_en TEXT NOT NULL DEFAULT '',
    district_bn TEXT NOT NULL DEFAULT '',
    upazila_en TEXT NOT NULL DEFAULT '',
    union_en TEXT NOT NULL DEFAULT '',
    settlement_id TEXT NOT NULL DEFAULT '',
    settlement_name_bn TEXT NOT NULL DEFAULT '',
    report_type TEXT NOT NULL,
    incident_date TEXT NOT NULL DEFAULT '',
    estimated_killed INTEGER,
    named_martyrs_count INTEGER NOT NULL DEFAULT 0,
    named_martyrs_json TEXT NOT NULL DEFAULT '[]',
    nsum_para_total_households_1971 INTEGER,
    nsum_erased_families_count INTEGER,
    nsum_erased_family_surnames_bn TEXT NOT NULL DEFAULT '',
    custodian_role TEXT NOT NULL,
    is_four_custodian INTEGER NOT NULL DEFAULT 0 CHECK(is_four_custodian IN (0, 1)),
    custodian_institution_bn TEXT NOT NULL DEFAULT '',
    is_proxy_elder INTEGER NOT NULL DEFAULT 0 CHECK(is_proxy_elder IN (0, 1)),
    proxy_elder_cohort_bn TEXT NOT NULL DEFAULT '',
    narrative_bn TEXT NOT NULL DEFAULT '',
    plaque_or_document_citation_bn TEXT NOT NULL DEFAULT '',
    source_urls_json TEXT NOT NULL DEFAULT '[]',
    perpetrator_note_sealed TEXT NOT NULL DEFAULT '',
    perpetrator_note_hmac TEXT NOT NULL DEFAULT '',
    has_sealed_perpetrator_note INTEGER NOT NULL DEFAULT 0 CHECK(has_sealed_perpetrator_note IN (0, 1)),
    subnet_hash TEXT NOT NULL DEFAULT '',
    verdict_tier TEXT NOT NULL DEFAULT '',
    takedown_token_hash TEXT NOT NULL DEFAULT '',
    moderation_status TEXT NOT NULL DEFAULT 'pending_review',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_mlr_geo_level ON multilevel_reports(geo_level);
CREATE INDEX IF NOT EXISTS idx_mlr_canonical_key ON multilevel_reports(canonical_geo_key);
CREATE INDEX IF NOT EXISTS idx_mlr_district_slug ON multilevel_reports(district_slug);
CREATE INDEX IF NOT EXISTS idx_mlr_district_upz ON multilevel_reports(district_slug, upazila_en);
CREATE INDEX IF NOT EXISTS idx_mlr_custodian_role ON multilevel_reports(custodian_role);
CREATE INDEX IF NOT EXISTS idx_mlr_moderation ON multilevel_reports(moderation_status);
CREATE INDEX IF NOT EXISTS idx_mlr_created ON multilevel_reports(created_at);
"""

_PUBLIC_SELECT_COLUMNS = (
    "report_id",
    "geo_level",
    "canonical_geo_key",
    "district_slug",
    "district_en",
    "district_bn",
    "upazila_en",
    "union_en",
    "settlement_id",
    "settlement_name_bn",
    "report_type",
    "incident_date",
    "estimated_killed",
    "named_martyrs_count",
    "named_martyrs_json",
    "nsum_para_total_households_1971",
    "nsum_erased_families_count",
    "nsum_erased_family_surnames_bn",
    "custodian_role",
    "is_four_custodian",
    "custodian_institution_bn",
    "is_proxy_elder",
    "proxy_elder_cohort_bn",
    "narrative_bn",
    "plaque_or_document_citation_bn",
    "source_urls_json",
    "has_sealed_perpetrator_note",
    "verdict_tier",
    "moderation_status",
    "created_at",
)


# ── Helpers: Paths, Sealing, Slugification ───────────────────────────────────


def get_hierarchy_path(hierarchy_path: str | Path | None = None) -> Path:
    if hierarchy_path is not None:
        return Path(hierarchy_path)
    env_path = os.getenv("BDFACTS_1971_HIERARCHY_PATH")
    if env_path:
        return Path(env_path)
    return _DEFAULT_HIERARCHY_PATH


def get_multilevel_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH")
    if env_path:
        return Path(env_path)
    prod_dir = Path("/var/lib/names-1971")
    if prod_dir.exists() and os.access(prod_dir, os.W_OK):
        return prod_dir / "reckoning_1971_multilevel.db"
    return _DEFAULT_MULTILEVEL_DB


def _seal_secret_bytes() -> bytes:
    secret = required_setting("BDFACTS_1971_SEAL_SECRET")
    return secret.encode("utf-8")


def compute_perpetrator_note_seal(report_id: str, note_text: str) -> str:
    """Compute a deterministic HMAC-SHA256 integrity seal for a sealed perpetrator note."""
    if not note_text:
        return ""
    msg = f"{report_id}\n{note_text}".encode()
    return hmac.new(_seal_secret_bytes(), msg, hashlib.sha256).hexdigest()


def slugify_admin_token(value: str) -> str:
    """Normalize an administrative unit name into a canonical ASCII slug segment."""
    cleaned = _SLUG_CLEAN_RE.sub("-", str(value or "").strip().lower()).strip("-")
    return cleaned


# ── Canonical ADMIN: Key Builder & Parser ────────────────────────────────────


def build_canonical_geo_key(
    geo_level: str,
    district_slug: str,
    upazila_en: str = "",
    union_en: str = "",
    settlement_id: str = "",
) -> str:
    """Build a canonical ADMIN: geographic key for any of the 4 supported levels.

    Formats:
      - district: ADMIN:DIST:<district_slug>
      - upazila:  ADMIN:UPZ:<district_slug>:<upazila_slug>
      - union:    ADMIN:UNI:<district_slug>:<upazila_slug>:<union_slug>
      - village:  ADMIN:VIL:<district_slug>:<settlement_id>
    """
    level = str(geo_level or "").strip().lower()
    if level not in VALID_GEO_LEVELS:
        raise ValueError(f"Unsupported geo_level: {geo_level!r}")

    dist_tok = slugify_admin_token(district_slug)
    if not dist_tok:
        raise ValueError("district_slug is required for all geo_levels")

    prefix = GEO_LEVEL_PREFIX[level]

    if level == "district":
        return f"ADMIN:{prefix}:{dist_tok}"

    if level == "upazila":
        upz_tok = slugify_admin_token(upazila_en)
        if not upz_tok:
            raise ValueError("upazila_en is required when geo_level='upazila'")
        return f"ADMIN:{prefix}:{dist_tok}:{upz_tok}"

    if level == "union":
        upz_tok = slugify_admin_token(upazila_en)
        uni_tok = slugify_admin_token(union_en)
        if not upz_tok or not uni_tok:
            raise ValueError(
                "Both upazila_en and union_en are required when geo_level='union'"
            )
        return f"ADMIN:{prefix}:{dist_tok}:{upz_tok}:{uni_tok}"

    # level == "village"
    sid = str(settlement_id or "").strip()
    if not sid or not _SETTLEMENT_ID_RE.match(sid):
        raise ValueError(
            "Valid settlement_id is required when geo_level='village'"
        )
    return f"ADMIN:{prefix}:{dist_tok}:{sid}"


def parse_canonical_geo_key(canonical_key: str) -> dict[str, str]:
    """Parse a canonical ADMIN: key back into its level and components."""
    parts = str(canonical_key or "").strip().split(":")
    if len(parts) < 3 or parts[0] != "ADMIN":
        raise ValueError(f"Invalid canonical ADMIN: key: {canonical_key!r}")

    code = parts[1]
    if code == "DIST" and len(parts) == 3:
        return {"geo_level": "district", "district_slug": parts[2]}
    if code == "UPZ" and len(parts) == 4:
        return {
            "geo_level": "upazila",
            "district_slug": parts[2],
            "upazila_slug": parts[3],
        }
    if code == "UNI" and len(parts) == 5:
        return {
            "geo_level": "union",
            "district_slug": parts[2],
            "upazila_slug": parts[3],
            "union_slug": parts[4],
        }
    if code == "VIL" and len(parts) == 4:
        return {
            "geo_level": "village",
            "district_slug": parts[2],
            "settlement_id": parts[3],
        }
    raise ValueError(f"Malformed canonical ADMIN: key: {canonical_key!r}")


# ── Real 64-District Hierarchy Loader & Validator ────────────────────────────


def _file_cache_sig(path: Path) -> tuple[str, int, int]:
    st = path.stat()
    return str(path), st.st_mtime_ns, st.st_size


@lru_cache(maxsize=8)
def _load_hierarchy_cached(resolved_path: str, mtime_ns: int = 0, size: int = 0) -> dict[str, Any]:
    path = Path(resolved_path)
    if not path.exists():
        raise FileNotFoundError(
            f"Admin hierarchy JSON not found at {path}. "
            "Run tools/build_places.py first."
        )
    raw = json.loads(path.read_text(encoding="utf-8"))
    by_slug: dict[str, dict[str, Any]] = {}
    upz_index: dict[str, dict[str, dict[str, Any]]] = {}
    union_index: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}

    for dist in raw.get("districts", []):
        slug = dist["slug"]
        by_slug[slug] = dist
        upz_map: dict[str, dict[str, Any]] = {}
        for upz in dist.get("upazilas", []):
            upz_en = upz["upazila_en"]
            upz_map[upz_en.lower()] = upz
            u_map: dict[str, dict[str, Any]] = {}
            for uni in upz.get("unions", []):
                u_map[uni["union_en"].lower()] = uni
            union_index[(slug, upz_en.lower())] = u_map
        upz_index[slug] = upz_map

    return {
        "raw": raw,
        "by_slug": by_slug,
        "upz_index": upz_index,
        "union_index": union_index,
    }


@lru_cache(maxsize=128)
def _load_villages(shard_path: str, mtime_ns: int = 0, size: int = 0) -> dict[str, tuple[str, str]]:
    """Village code -> (upazila, union), read from the list and never from the sender."""
    shard = json.loads(Path(shard_path).read_text(encoding="utf-8"))
    code, upazila, union = (shard["columns"].index(c) for c in ("id", "upazila", "union_or_ward"))
    return {row[code]: (row[upazila], row[union]) for row in shard["rows"]}


def load_admin_hierarchy(hierarchy_path: str | Path | None = None) -> dict[str, Any]:
    """Load the compact 4-level admin hierarchy JSON built from real village shards."""
    path = get_hierarchy_path(hierarchy_path).resolve()
    if not path.exists():
        raise FileNotFoundError(
            f"Admin hierarchy JSON not found at {path}. "
            "Run tools/build_places.py first."
        )
    return _load_hierarchy_cached(*_file_cache_sig(path))["raw"]


def validate_admin_location(
    geo_level: str,
    district_slug: str,
    upazila_en: str = "",
    union_en: str = "",
    settlement_id: str = "",
    *,
    hierarchy_path: str | Path | None = None,
) -> dict[str, str]:
    """Validate geographic selection against the real 64-district hierarchy JSON."""
    level = str(geo_level or "").strip().lower()
    if level not in VALID_GEO_LEVELS:
        raise ValueError(f"Invalid geo_level {geo_level!r}; expected one of {GEO_LEVELS}")

    path = get_hierarchy_path(hierarchy_path).resolve()
    if not path.exists():
        raise FileNotFoundError(
            f"Admin hierarchy JSON not found at {path}. "
            "Run tools/build_places.py first."
        )
    idx = _load_hierarchy_cached(*_file_cache_sig(path))

    slug = str(district_slug or "").strip().lower()
    dist = idx["by_slug"].get(slug)
    if dist is None:
        raise ValueError(f"Unknown district_slug: {district_slug!r}")

    resolved_upz = ""
    resolved_union = ""
    resolved_sid = ""

    if level in ("upazila", "union"):
        upz_key = str(upazila_en or "").strip().lower()
        upz_obj = idx["upz_index"][slug].get(upz_key)
        if upz_obj is None:
            raise ValueError(
                f"Upazila {upazila_en!r} not found in district {dist['district_en']!r}"
            )
        resolved_upz = upz_obj["upazila_en"]

    if level == "union":
        uni_key = str(union_en or "").strip().lower()
        uni_obj = idx["union_index"].get((slug, resolved_upz.lower()), {}).get(uni_key)
        if uni_obj is None:
            raise ValueError(
                f"Union/ward {union_en!r} not found in {resolved_upz}, {dist['district_en']}"
            )
        resolved_union = uni_obj["union_en"]

    if level == "village":
        resolved_sid = str(settlement_id or "").strip()
        if not resolved_sid or not _SETTLEMENT_ID_RE.match(resolved_sid):
            raise ValueError(
                "Valid settlement_id is required for village-level submission"
            )
        shard_file = path.parent / "villages-bn" / f"{slug}.json"
        place = _load_villages(*_file_cache_sig(shard_file)).get(resolved_sid)
        if place is None:
            raise ValueError(f"Village {resolved_sid!r} is not in the place list for {dist['district_en']}")
        resolved_upz, resolved_union = place

    canonical_key = build_canonical_geo_key(
        geo_level=level,
        district_slug=slug,
        upazila_en=resolved_upz,
        union_en=resolved_union,
        settlement_id=resolved_sid,
    )

    return {
        "geo_level": level,
        "canonical_geo_key": canonical_key,
        "district_slug": slug,
        "district_en": dist["district_en"],
        "district_bn": dist["district_bn"],
        "upazila_en": resolved_upz,
        "union_en": resolved_union,
        "settlement_id": resolved_sid,
    }


# ── Role, NSUM & Field Validation ────────────────────────────────────────────


def validate_custodian_role(role: str) -> tuple[str, bool]:
    """Validate contributor role and return (normalized_role, is_four_custodian)."""
    norm = str(role or "").strip().lower()
    if norm not in VALID_CUSTODIAN_ROLES:
        raise ValueError(
            f"Invalid custodian_role {role!r}; allowed: {sorted(VALID_CUSTODIAN_ROLES)}"
        )
    return norm, norm in FOUR_CUSTODIAN_ROLES


def validate_nsum_fields(
    total_households_1971: int | None,
    erased_families_count: int | None,
) -> tuple[int | None, int | None]:
    """Validate Whole-Para Zero-Survivor NSUM fields.

    Rules:
      - Both may be None (optional fields).
      - If either is provided, both must be non-negative integers.
      - If erased_families_count is provided without total_households_1971 -> ValueError
        (NSUM ratio requires denominator).
      - erased_families_count must not exceed total_households_1971.
      - total_households_1971 must be within [1, MAX_NSUM_HOUSEHOLDS] when set.
    """
    if total_households_1971 is None and erased_families_count is None:
        return None, None

    if erased_families_count is not None and total_households_1971 is None:
        raise ValueError(
            "nsum_para_total_households_1971 is required when nsum_erased_families_count is set"
        )

    if isinstance(total_households_1971, bool) or not isinstance(
        total_households_1971, int
    ):
        raise TypeError("nsum_para_total_households_1971 must be an integer")
    if total_households_1971 < 1 or total_households_1971 > MAX_NSUM_HOUSEHOLDS:
        raise ValueError(
            f"nsum_para_total_households_1971 must be between 1 and {MAX_NSUM_HOUSEHOLDS}"
        )

    if erased_families_count is None:
        return total_households_1971, None

    if isinstance(erased_families_count, bool) or not isinstance(
        erased_families_count, int
    ):
        raise TypeError("nsum_erased_families_count must be an integer")
    if erased_families_count < 0:
        raise ValueError("nsum_erased_families_count cannot be negative")
    if erased_families_count > total_households_1971:
        raise ValueError(
            "nsum_erased_families_count cannot exceed nsum_para_total_households_1971"
        )

    return total_households_1971, erased_families_count


def compute_nsum_erased_rate(
    total_households_1971: float | None,
    erased_families_count: float | None,
) -> float | None:
    """Return zero-survivor erased-family proportion for a para, or None if unavailable."""
    if total_households_1971 is None or erased_families_count is None:
        return None
    if isinstance(total_households_1971, bool) or isinstance(erased_families_count, bool):
        return None
    try:
        total = float(total_households_1971)
        erased = float(erased_families_count)
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(total) and math.isfinite(erased)) or total <= 0.0:
        return None
    rate = erased / total
    return round(max(0.0, min(1.0, rate)), 6)


def compute_wilson_ci(
    successes: float,
    trials: float,
    z: float = 1.959963984540054,
) -> tuple[float | None, float | None]:
    """Exact Wilson (1927) score confidence interval for a binomial proportion."""
    if trials is None or successes is None or z is None:
        return None, None
    if isinstance(trials, bool) or isinstance(successes, bool) or isinstance(z, bool):
        return None, None
    try:
        n = float(trials)
        k = float(successes)
        z_val = float(z)
    except (TypeError, ValueError):
        return None, None
    if not (math.isfinite(n) and math.isfinite(k) and math.isfinite(z_val)) or n <= 0.0 or z_val <= 0.0:
        return None, None
    k = max(0.0, min(n, k))
    p = k / n
    z2 = z_val * z_val
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half_width = (z_val * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    low = max(0.0, center - half_width)
    high = min(1.0, center + half_width)
    return round(low, 6), round(high, 6)


# ── SQLite Connection & Schema Init ──────────────────────────────────────────


@contextmanager
def multilevel_db_connection(db_path: str | Path | None = None):
    path = get_multilevel_db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
    finally:
        conn.close()


def init_multilevel_db(db_path: str | Path | None = None) -> Path:
    """Create the multilevel_reports table and indexes if they do not exist."""
    path = get_multilevel_db_path(db_path)
    with multilevel_db_connection(path) as conn:
        conn.executescript(_MULTILEVEL_SCHEMA_DDL)
        existing_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(multilevel_reports)").fetchall()
        }
        if "verdict_tier" not in existing_cols:
            add_column(conn,
                "ALTER TABLE multilevel_reports ADD COLUMN verdict_tier TEXT NOT NULL DEFAULT ''"
            )
        if "takedown_token_hash" not in existing_cols:
            add_column(conn,
                "ALTER TABLE multilevel_reports ADD COLUMN takedown_token_hash TEXT NOT NULL DEFAULT ''"
            )
        if "named_martyrs_json" not in existing_cols:
            add_column(conn,
                "ALTER TABLE multilevel_reports ADD COLUMN named_martyrs_json TEXT NOT NULL DEFAULT '[]'"
            )
        conn.commit()
    return path


# ── Submission Write & Sanitized Public Read ─────────────────────────────────


def _clean_text(text: Any, max_len: int) -> str:
    # Cut first: the clean-up patterns are slow on very long input.
    raw = str(text or "")[: max_len * 4].strip()
    if not raw:
        return ""
    stripped, _ = strip_unsafe_markup(raw)
    redacted, _ = redact_living_pii(stripped)
    if max_len < MAX_CITATION_CHARS:  # names and other one-line fields
        redacted = " ".join(redacted.split())
    return redacted[:max_len].strip()


_URL_UNSAFE_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069<>\"]")


def _is_safe_source_url(url: str) -> bool:
    if (
        not url.startswith(("http://", "https://"))
        or len(url) > 500
        or _URL_UNSAFE_RE.search(url)
        or _BD_PHONE_RE.search(url)
        or _EMAIL_RE.search(url)
    ):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    if host in ("localhost", "localhost.localdomain") or host.endswith(
        (".local", ".internal", ".localhost", ".home.arpa", ".lan")
    ):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def submit_multilevel_report(
    payload: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    hierarchy_path: str | Path | None = None,
    subnet_hash: str = "",
) -> dict[str, Any]:
    """Validate, sanitize, seal perpetrator_note, and persist a 4-level report.

    Always returns a strictly public-safe dictionary (never containing
    perpetrator_note_sealed, perpetrator_note_hmac, or subnet_hash).
    """
    init_multilevel_db(db_path)

    loc = validate_admin_location(
        geo_level=payload.get("geo_level", ""),
        district_slug=payload.get("district_slug", ""),
        upazila_en=payload.get("upazila_en", ""),
        union_en=payload.get("union_en", ""),
        settlement_id=payload.get("settlement_id", ""),
        hierarchy_path=hierarchy_path,
    )

    custodian_role, is_four_custodian = validate_custodian_role(
        payload.get("custodian_role", "")
    )

    report_type = str(payload.get("report_type", "KILLING_OR_MASSACRE")).strip().upper()
    if report_type not in VALID_REPORT_TYPES:
        raise ValueError(f"Invalid report_type: {report_type!r}")

    estimated_killed = payload.get("estimated_killed")
    if estimated_killed is not None:
        if isinstance(estimated_killed, bool) or not isinstance(estimated_killed, int):
            raise TypeError("estimated_killed must be an integer or None")
        if estimated_killed < 0 or estimated_killed > MAX_ESTIMATED_KILLED:
            raise ValueError(
                f"estimated_killed must be between 0 and {MAX_ESTIMATED_KILLED}"
            )
        if report_type == "CONFIRMED_NO_KILLINGS_1971" and estimated_killed != 0:
            raise ValueError(
                "CONFIRMED_NO_KILLINGS_1971 reports must have estimated_killed == 0"
            )

    named_martyrs_count = payload.get("named_martyrs_count", 0)
    if isinstance(named_martyrs_count, bool) or not isinstance(
        named_martyrs_count, int
    ):
        raise TypeError("named_martyrs_count must be a non-negative integer")
    if named_martyrs_count < 0 or named_martyrs_count > MAX_ESTIMATED_KILLED:
        raise ValueError("named_martyrs_count out of valid range")
    if report_type == "CONFIRMED_NO_KILLINGS_1971" and named_martyrs_count != 0:
        raise ValueError(
            "CONFIRMED_NO_KILLINGS_1971 reports must have named_martyrs_count == 0"
        )

    raw_martyrs = payload.get("named_martyrs")
    if raw_martyrs is None:
        raw_martyrs = payload.get("named_victims")
    clean_martyrs: list[dict[str, Any]] = []
    if isinstance(raw_martyrs, list) and report_type != "CONFIRMED_NO_KILLINGS_1971":
        for item in raw_martyrs[:50]:
            if isinstance(item, str):
                nm = _clean_text(item, 140)
                if nm:
                    clean_martyrs.append({"name": nm})
            elif isinstance(item, dict):
                nm = _clean_text(
                    item.get("name") or item.get("victim_name") or item.get("full_name") or "",
                    140,
                )
                if not nm:
                    continue
                entry: dict[str, Any] = {"name": nm}
                guardian = _clean_text(
                    item.get("father_or_husband_name") or item.get("guardian_name") or "",
                    140,
                )
                if guardian:
                    entry["father_or_husband_name"] = guardian
                raw_age = item.get("age_1971") if item.get("age_1971") is not None else item.get("age")
                if raw_age not in (None, ""):
                    try:
                        age_int = int(str(raw_age).strip())
                        if 0 <= age_int <= 120:
                            entry["age_1971"] = age_int
                    except (TypeError, ValueError):
                        pass
                occ = _clean_text(item.get("occupation") or item.get("profession") or "", 80)
                if occ:
                    entry["occupation"] = occ
                gender = _clean_text(item.get("gender") or "", 24)
                if gender:
                    entry["gender"] = gender
                clean_martyrs.append(entry)
    if clean_martyrs:
        named_martyrs_count = max(named_martyrs_count, len(clean_martyrs))
    if estimated_killed is not None and estimated_killed < named_martyrs_count:
        raise ValueError(
            "estimated_killed cannot be less than named_martyrs_count"
        )

    nsum_total, nsum_erased = validate_nsum_fields(
        payload.get("nsum_para_total_households_1971"),
        payload.get("nsum_erased_families_count"),
    )

    moderation_status = str(
        payload.get("moderation_status", "pending_review")
    ).strip().lower()
    if moderation_status not in VALID_MODERATION_STATUSES:
        raise ValueError(f"Invalid moderation_status: {moderation_status!r}")

    narrative_bn = _clean_text(payload.get("narrative_bn", ""), MAX_NARRATIVE_CHARS)
    citation_bn = _clean_text(
        payload.get("plaque_or_document_citation_bn", ""), MAX_CITATION_CHARS
    )
    if (
        not narrative_bn
        and not citation_bn
        and not clean_martyrs
        and report_type != "CONFIRMED_NO_KILLINGS_1971"
    ):
        raise ValueError(
            "Either narrative_bn, named_martyrs, or plaque_or_document_citation_bn is required"
        )

    institution_bn = _clean_text(payload.get("custodian_institution_bn", ""), 240)
    settlement_name_bn = _clean_text(payload.get("settlement_name_bn", ""), 200)
    nsum_surnames_bn = _clean_text(
        payload.get("nsum_erased_family_surnames_bn", ""), 400
    )
    is_proxy_elder = 1 if bool(payload.get("is_proxy_elder", False)) else 0
    proxy_elder_cohort_bn = (
        _clean_text(payload.get("proxy_elder_cohort_bn", ""), 160)
        if is_proxy_elder
        else ""
    )
    incident_date = _clean_text(
        payload.get("incident_date") or payload.get("event_date_1971") or "", 32
    )
    raw_verdict_tier = str(payload.get("verdict_tier", "") or "").strip()[:64]
    verdict_tier = (
        raw_verdict_tier
        if raw_verdict_tier
        else (
            "TIER_4_CONFIRMED_ZERO"
            if report_type == "CONFIRMED_NO_KILLINGS_1971"
            else ""
        )
    )

    raw_urls = payload.get("source_urls") or []
    if not isinstance(raw_urls, list):
        raise TypeError("source_urls must be a list of strings")
    clean_urls = [
        u.strip()
        for u in raw_urls
        if isinstance(u, str) and _is_safe_source_url(u.strip())
    ][:10]

    report_id = f"MLR-{datetime.now(UTC).strftime('%Y%m%d')}-{secrets.token_hex(6).upper()}"

    # Sealed perpetrator note: strip unsafe markup, seal with HMAC, never return publicly.
    raw_perp = str(payload.get("perpetrator_note", "") or "")[:MAX_PERPETRATOR_NOTE_CHARS].strip()
    stripped_perp, _ = strip_unsafe_markup(raw_perp) if raw_perp else ("", [])
    sealed_perp = stripped_perp[:MAX_PERPETRATOR_NOTE_CHARS].strip()
    perp_hmac = compute_perpetrator_note_seal(report_id, sealed_perp)
    has_sealed_perp = 1 if sealed_perp else 0

    created_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    with multilevel_db_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO multilevel_reports (
                report_id, geo_level, canonical_geo_key,
                district_slug, district_en, district_bn,
                upazila_en, union_en, settlement_id, settlement_name_bn,
                report_type, incident_date, estimated_killed, named_martyrs_count,
                named_martyrs_json,
                nsum_para_total_households_1971, nsum_erased_families_count,
                nsum_erased_family_surnames_bn,
                custodian_role, is_four_custodian, custodian_institution_bn,
                is_proxy_elder, proxy_elder_cohort_bn,
                narrative_bn, plaque_or_document_citation_bn, source_urls_json,
                perpetrator_note_sealed, perpetrator_note_hmac, has_sealed_perpetrator_note,
                subnet_hash, verdict_tier, moderation_status, created_at
            ) VALUES (
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?,
                ?,
                ?, ?, ?,
                ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?
            )
            """,
            (
                report_id,
                loc["geo_level"],
                loc["canonical_geo_key"],
                loc["district_slug"],
                loc["district_en"],
                loc["district_bn"],
                loc["upazila_en"],
                loc["union_en"],
                loc["settlement_id"],
                settlement_name_bn,
                report_type,
                incident_date,
                estimated_killed,
                named_martyrs_count,
                json.dumps(clean_martyrs, ensure_ascii=False),
                nsum_total,
                nsum_erased,
                nsum_surnames_bn,
                custodian_role,
                1 if is_four_custodian else 0,
                institution_bn,
                is_proxy_elder,
                proxy_elder_cohort_bn,
                narrative_bn,
                citation_bn,
                json.dumps(clean_urls, ensure_ascii=False),
                sealed_perp,
                perp_hmac,
                has_sealed_perp,
                str(subnet_hash or "")[:128],
                verdict_tier,
                moderation_status,
                created_at,
            ),
        )
        conn.commit()
        row = conn.execute(
            f"SELECT {', '.join(_PUBLIC_SELECT_COLUMNS)} FROM multilevel_reports WHERE report_id = ?",
            (report_id,),
        ).fetchone()

    return serialize_public_report(dict(row))


def serialize_public_report(row: dict[str, Any]) -> dict[str, Any]:
    """Produce a public-safe report dict, stripping any sealed or private columns."""
    out = {k: v for k, v in row.items() if k not in SEALED_FIELD_NAMES}
    out["is_four_custodian"] = bool(out.get("is_four_custodian", 0))
    out["is_proxy_elder"] = bool(out.get("is_proxy_elder", 0))
    out["has_sealed_perpetrator_note"] = bool(out.get("has_sealed_perpetrator_note", 0))
    out["custodian_role_bn"] = CUSTODIAN_ROLE_LABELS_BN.get(
        out.get("custodian_role", ""), ""
    )
    out["geo_level_bn"] = GEO_LEVEL_LABELS_BN.get(out.get("geo_level", ""), "")
    out["nsum_erased_rate"] = compute_nsum_erased_rate(
        out.get("nsum_para_total_households_1971"),
        out.get("nsum_erased_families_count"),
    )
    raw_urls = out.pop("source_urls_json", "[]")
    try:
        parsed_urls = json.loads(raw_urls) if isinstance(raw_urls, str) else list(raw_urls)
        out["source_urls"] = parsed_urls if isinstance(parsed_urls, list) else []
    except (TypeError, ValueError):
        out["source_urls"] = []
    raw_martyrs_json = out.pop("named_martyrs_json", "[]")
    try:
        parsed_martyrs = (
            json.loads(raw_martyrs_json)
            if isinstance(raw_martyrs_json, str)
            else list(raw_martyrs_json)
        )
        out["named_martyrs"] = parsed_martyrs if isinstance(parsed_martyrs, list) else []
    except (TypeError, ValueError):
        out["named_martyrs"] = []
    return out


def list_public_multilevel_reports(
    *,
    db_path: str | Path | None = None,
    geo_level: str | None = None,
    district_slug: str | None = None,
    moderation_statuses: tuple[str, ...] = ("approved",),
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return public-safe multilevel reports (private-by-default: approved only, zero sealed notes)."""
    init_multilevel_db(db_path)
    clauses: list[str] = ["COALESCE(verdict_tier, '') != 'TIER_5_FLAGGED_REJECTED'"]
    params: list[Any] = []

    if geo_level:
        if geo_level not in VALID_GEO_LEVELS:
            raise ValueError(f"Invalid geo_level filter: {geo_level!r}")
        clauses.append("geo_level = ?")
        params.append(geo_level)

    if district_slug:
        clauses.append("district_slug = ?")
        params.append(district_slug.strip().lower())

    if moderation_statuses:
        placeholders = ", ".join("?" for _ in moderation_statuses)
        clauses.append(f"moderation_status IN ({placeholders})")
        params.extend(moderation_statuses)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 1000))
    params.append(safe_limit)

    with multilevel_db_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT {', '.join(_PUBLIC_SELECT_COLUMNS)}
            FROM multilevel_reports
            {where_sql}
            ORDER BY created_at DESC, report_id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    return [serialize_public_report(dict(r)) for r in rows]


def read_sealed_perpetrator_note_for_review(
    report_id: str,
    *,
    db_path: str | Path | None = None,
    authorized_reviewer: str,
) -> dict[str, Any]:
    """Archival-only accessor to inspect a sealed perpetrator_note and verify its HMAC."""
    reviewer = str(authorized_reviewer or "").strip()
    if not reviewer:
        raise PermissionError("authorized_reviewer identifier is required to unseal notes")

    init_multilevel_db(db_path)
    with multilevel_db_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT report_id, perpetrator_note_sealed, perpetrator_note_hmac,
                   has_sealed_perpetrator_note
            FROM multilevel_reports
            WHERE report_id = ?
            """,
            (report_id,),
        ).fetchone()

    if row is None:
        raise KeyError(f"Report not found: {report_id}")

    note = row["perpetrator_note_sealed"] or ""
    stored_hmac = row["perpetrator_note_hmac"] or ""
    flagged = bool(row["has_sealed_perpetrator_note"])
    expected_hmac = compute_perpetrator_note_seal(report_id, note)
    if not note and not stored_hmac and not flagged:
        seal_valid = True
    elif note and stored_hmac and flagged:
        seal_valid = hmac.compare_digest(stored_hmac, expected_hmac)
    else:
        seal_valid = False

    return {
        "report_id": report_id,
        "reviewer": reviewer,
        "has_sealed_note": flagged,
        "perpetrator_note_sealed": note,
        "seal_intact": seal_valid,
    }


# ── Anti-Double-Counting Hierarchical Rollup Engine ──────────────────────────


def _dedup_key_estimate(values: list[int] | list[float]) -> float:
    """Representative non-additive estimate across duplicate reports for ONE geo key."""
    if not values:
        return 0.0
    return float(statistics.median(values))


def _extract_unique_martyr_identities(rows: list[dict[str, Any]]) -> int:
    """Count distinct normalized named martyrs within a single canonical geo key.

    Collapses honorific/orthographic variants (e.g. 'মোঃ আবদুল করিম' vs 'শহীদ আবদুল করীম')
    while preserving two distinct victims who share a name when differing father/husband
    names are recorded.
    """
    by_name: dict[str, set[str]] = defaultdict(set)
    for item in rows:
        raw_json = item.get("named_martyrs_json") or "[]"
        try:
            entries = json.loads(raw_json) if isinstance(raw_json, str) else list(raw_json)
        except (TypeError, ValueError):
            entries = []
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, str):
                name_str, guardian_str = entry, ""
            elif isinstance(entry, dict):
                name_str = str(entry.get("name") or entry.get("name_bn") or "").strip()
                guardian_str = str(
                    entry.get("father_or_husband_name") or entry.get("guardian_name") or ""
                ).strip()
            else:
                continue
            name_pk = normalize_bangla_martyr_name(name_str)["phonetic_key"]
            if not name_pk:
                continue
            guardian_pk = normalize_bangla_martyr_name(guardian_str)["phonetic_key"]
            by_name[name_pk].add(guardian_pk)

    total = 0
    for guardians in by_name.values():
        non_empty = {g for g in guardians if g}
        total += max(1, len(non_empty))
    return total


def compute_hierarchical_rollup(
    *,
    db_path: str | Path | None = None,
    district_slug: str | None = None,
    moderation_statuses: tuple[str, ...] = ("approved",),
) -> dict[str, Any]:
    """Compute strictly level-separated & anti-double-counting hierarchical rollups.

    Private-by-default & anti-inflation guarantees:
      - Public rollups count ONLY `moderation_status = 'approved'` reports by default,
        reporting `pending_moderation_count` separately without inflating public death tallies.
      - Corroborating approved reports within the same `(canonical_geo_key, event_date_1971)`
        are deduplicated via median (and mean reported alongside), so 10 villagers reporting
        1 massacre do not multiply deaths by 10x.
      - `TIER_5_FLAGGED_REJECTED` reports are strictly excluded from all public tallies and
        from `confirmed_zero` counts.
      - District, upazila, union, and village counts are NEVER naively summed across levels.
    """
    init_multilevel_db(db_path)

    dist_clauses: list[str] = []
    dist_params: list[Any] = []
    if district_slug:
        dist_clauses.append("district_slug = ?")
        dist_params.append(district_slug.strip().lower())

    dist_where_sql = f"WHERE {' AND '.join(dist_clauses)}" if dist_clauses else ""

    clauses: list[str] = list(dist_clauses)
    params: list[Any] = list(dist_params)
    clauses.append("COALESCE(verdict_tier, '') != 'TIER_5_FLAGGED_REJECTED'")
    if moderation_statuses:
        placeholders = ", ".join("?" for _ in moderation_statuses)
        clauses.append(f"moderation_status IN ({placeholders})")
        params.extend(moderation_statuses)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with multilevel_db_connection(db_path) as conn:
        moderation_counts: dict[str, int] = {
            "pending_review": 0,
            "queued_cgnat_review": 0,
            "needs_human_review": 0,
            "appeal_pending": 0,
            "approved": 0,
            "rejected": 0,
            "suppressed": 0,
        }
        pending_by_level: dict[str, int] = {level: 0 for level in GEO_LEVELS}
        for s_row in conn.execute(
            f"""
            SELECT geo_level, moderation_status, COUNT(*) AS cnt
            FROM multilevel_reports
            {dist_where_sql}
            GROUP BY geo_level, moderation_status
            """,
            dist_params,
        ).fetchall():
            st = str(s_row["moderation_status"] or "pending_review")
            cnt = int(s_row["cnt"] or 0)
            moderation_counts[st] = moderation_counts.get(st, 0) + cnt
            if st in PENDING_MODERATION_STATUSES:
                lvl = str(s_row["geo_level"] or "")
                if lvl in pending_by_level:
                    pending_by_level[lvl] += cnt

        pending_moderation_count = sum(
            moderation_counts.get(st, 0) for st in PENDING_MODERATION_STATUSES
        )

        rows = conn.execute(
            f"""
            SELECT report_id, geo_level, canonical_geo_key,
                   district_slug, district_en, district_bn,
                   upazila_en, union_en, settlement_id,
                   report_type, incident_date, estimated_killed, named_martyrs_count,
                   named_martyrs_json,
                   nsum_para_total_households_1971, nsum_erased_families_count,
                   is_four_custodian, is_proxy_elder, verdict_tier
            FROM multilevel_reports
            {where_sql}
            """,
            params,
        ).fetchall()

    # Group approved reports by canonical_geo_key, and within each key by event_date_1971
    # so 10 villagers reporting 1 massacre on the same date deduplicate to 1 incident.
    key_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        d = dict(r)
        if str(d.get("verdict_tier") or "") == "TIER_5_FLAGGED_REJECTED":
            continue
        key_groups[d["canonical_geo_key"]].append(d)

    by_canonical_key: dict[str, dict[str, Any]] = {}
    by_geo_event: dict[str, dict[str, Any]] = {}
    for key, grp in sorted(key_groups.items()):
        sample = grp[0]
        has_zero_report = any(
            i["report_type"] == "CONFIRMED_NO_KILLINGS_1971"
            and str(i.get("verdict_tier") or "") != "TIER_5_FLAGGED_REJECTED"
            for i in grp
        )
        non_zero_rows = [
            i for i in grp if i["report_type"] != "CONFIRMED_NO_KILLINGS_1971"
        ]
        # Exclude synthetic 0 from CONFIRMED_NO_KILLINGS_1971 when positive killing reports exist
        # in the same geo key so a conflicting zero-report never dilutes the killing median.
        effective_killed_rows = non_zero_rows if non_zero_rows else grp
        killed_vals = [
            int(item["estimated_killed"])
            for item in effective_killed_rows
            if item["estimated_killed"] is not None
        ]

        date_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        dated_rows: list[dict[str, Any]] = []
        undated_rows: list[dict[str, Any]] = []
        for item in effective_killed_rows:
            ev_date = to_ascii_digits(str(item.get("incident_date") or "").strip())
            date_buckets[ev_date].append(item)
            if ev_date:
                dated_rows.append(item)
            else:
                undated_rows.append(item)

        dated_estimates: list[float] = []
        undated_estimate: float | None = None
        dated_unnamed_extra_sum = 0
        undated_unnamed_extra = 0
        distinct_event_dates: list[str] = []

        for ev_date, bucket in sorted(date_buckets.items()):
            b_killed = [
                int(item["estimated_killed"])
                for item in bucket
                if item["estimated_killed"] is not None
            ]
            b_named = [int(item.get("named_martyrs_count") or 0) for item in bucket]
            b_unique_named = _extract_unique_martyr_identities(bucket)
            b_max_claimed = max(b_named) if b_named else 0
            b_max_named = max(b_max_claimed, b_unique_named)
            b_unnamed_extra = max(0, b_max_claimed - b_unique_named)
            b_median = _dedup_key_estimate(b_killed) if b_killed else None
            if b_median is not None and b_unique_named > 0:
                b_median = max(b_median, float(b_unique_named))
            b_mean = round(sum(b_killed) / len(b_killed), 2) if b_killed else None

            event_bucket_key = f"{key}|{ev_date or 'undated'}"
            by_geo_event[event_bucket_key] = {
                "canonical_geo_key": key,
                "event_date_1971": ev_date,
                "geo_level": sample["geo_level"],
                "district_slug": sample["district_slug"],
                "report_count": len(bucket),
                "killed_report_count": len(b_killed),
                "min_killed": min(b_killed) if b_killed else None,
                "median_killed": b_median,
                "mean_killed": b_mean,
                "max_killed": max(b_killed) if b_killed else None,
                "deduplicated_named_martyrs": b_max_named,
            }

            if ev_date:
                distinct_event_dates.append(ev_date)
                dated_unnamed_extra_sum += b_unnamed_extra
                if b_median is not None:
                    dated_estimates.append(b_median)
            else:
                undated_unnamed_extra = max(undated_unnamed_extra, b_unnamed_extra)
                if b_median is not None:
                    undated_estimate = b_median

        key_unique_named = _extract_unique_martyr_identities(effective_killed_rows)
        dated_named_total = (
            _extract_unique_martyr_identities(dated_rows) + dated_unnamed_extra_sum
            if dated_rows
            else 0
        )
        undated_named_total = (
            _extract_unique_martyr_identities(undated_rows) + undated_unnamed_extra
            if undated_rows
            else 0
        )
        dedup_named_martyrs = max(key_unique_named, dated_named_total, undated_named_total)

        if dated_estimates:
            dated_sum = round(sum(dated_estimates), 2)
            deduplicated_killed: float | None = (
                round(max(dated_sum, undated_estimate), 2)
                if undated_estimate is not None
                else dated_sum
            )
            incident_count = len(distinct_event_dates)
        elif undated_estimate is not None:
            deduplicated_killed = round(undated_estimate, 2)
            incident_count = 1
        else:
            deduplicated_killed = None
            incident_count = max(1, len(distinct_event_dates))

        if deduplicated_killed is not None and key_unique_named > 0:
            deduplicated_killed = round(
                max(deduplicated_killed, float(key_unique_named)), 2
            )

        has_positive_evidence = bool(
            non_zero_rows
            and (
                (deduplicated_killed is not None and deduplicated_killed > 0)
                or dedup_named_martyrs > 0
                or len(non_zero_rows) > 0
            )
        )
        has_zero_killing_conflict = bool(has_zero_report and has_positive_evidence)
        is_confirmed_zero = bool(has_zero_report and not has_positive_evidence)

        by_canonical_key[key] = {
            "geo_level": sample["geo_level"],
            "district_slug": sample["district_slug"],
            "upazila_en": sample["upazila_en"],
            "union_en": sample["union_en"],
            "settlement_id": sample["settlement_id"],
            "report_count": len(grp),
            "incident_count": incident_count,
            "distinct_event_dates": distinct_event_dates,
            "four_custodian_reports": sum(int(i["is_four_custodian"]) for i in grp),
            "proxy_elder_reports": sum(int(i["is_proxy_elder"]) for i in grp),
            "killed_report_count": len(killed_vals),
            "min_killed": min(killed_vals) if killed_vals else None,
            "median_killed": _dedup_key_estimate(killed_vals) if killed_vals else None,
            "deduplicated_killed": deduplicated_killed,
            "max_killed": max(killed_vals) if killed_vals else None,
            "deduplicated_named_martyrs": dedup_named_martyrs,
            "is_confirmed_zero": is_confirmed_zero,
            "has_zero_killing_conflict": has_zero_killing_conflict,
        }

    # 1) Strictly level-separated summaries (never summed across levels).
    by_level: dict[str, dict[str, Any]] = {}
    nsum_by_level: dict[str, dict[str, Any]] = {}
    total_confirmed_zero_keys = 0
    for level in GEO_LEVELS:
        level_rows = [
            dict(r)
            for r in rows
            if r["geo_level"] == level
            and str(r["verdict_tier"] or "") != "TIER_5_FLAGGED_REJECTED"
        ]
        level_keys = [
            meta for meta in by_canonical_key.values() if meta["geo_level"] == level
        ]
        dedup_killed_sum = round(
            sum(
                meta["deduplicated_killed"]
                for meta in level_keys
                if meta["deduplicated_killed"] is not None
            ),
            2,
        )
        dedup_named_sum = sum(
            int(meta["deduplicated_named_martyrs"]) for meta in level_keys
        )
        level_confirmed_zero_keys = sum(
            1 for meta in level_keys if meta["is_confirmed_zero"]
        )
        total_confirmed_zero_keys += level_confirmed_zero_keys
        nsum_rows = [
            r
            for r in level_rows
            if r["nsum_para_total_households_1971"] is not None
            and r["nsum_erased_families_count"] is not None
        ]
        # Deduplicate NSUM estimates per canonical_geo_key via median so duplicate
        # reports from the same para/village do not multiply households or bias the rate.
        nsum_by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for nr in nsum_rows:
            nsum_by_key[str(nr["canonical_geo_key"])].append(nr)
        nsum_hh_dedup = 0.0
        nsum_erased_dedup = 0.0
        for key_nsum_rows in nsum_by_key.values():
            key_hh = _dedup_key_estimate(
                [int(r["nsum_para_total_households_1971"]) for r in key_nsum_rows]
            )
            key_er = min(
                key_hh,
                _dedup_key_estimate(
                    [int(r["nsum_erased_families_count"]) for r in key_nsum_rows]
                ),
            )
            nsum_hh_dedup += key_hh
            nsum_erased_dedup += key_er
        nsum_hh_out: int | float = (
            int(nsum_hh_dedup) if nsum_hh_dedup.is_integer() else round(nsum_hh_dedup, 2)
        )
        nsum_erased_out: int | float = (
            int(nsum_erased_dedup)
            if nsum_erased_dedup.is_integer()
            else round(nsum_erased_dedup, 2)
        )
        wilson_lo, wilson_hi = compute_wilson_ci(nsum_erased_dedup, nsum_hh_dedup)

        by_level[level] = {
            "level_label_bn": GEO_LEVEL_LABELS_BN[level],
            "report_count": len(level_rows),
            "pending_moderation_count": pending_by_level[level],
            "unique_geo_keys": len(level_keys),
            "incident_count": sum(int(meta["incident_count"]) for meta in level_keys),
            "deduplicated_estimated_killed": dedup_killed_sum,
            "deduplicated_named_martyrs": dedup_named_sum,
            "four_custodian_reports": sum(
                int(r["is_four_custodian"]) for r in level_rows
            ),
            "proxy_elder_reports": sum(int(r["is_proxy_elder"]) for r in level_rows),
            "zero_reports": sum(
                1
                for r in level_rows
                if r["report_type"] == "CONFIRMED_NO_KILLINGS_1971"
                and str(r.get("verdict_tier") or "") != "TIER_5_FLAGGED_REJECTED"
            ),
            "confirmed_zero": level_confirmed_zero_keys,
        }
        nsum_by_level[level] = {
            "nsum_report_count": len(nsum_rows),
            "unique_geo_keys": len(nsum_by_key),
            "total_households_1971": nsum_hh_out,
            "erased_families_count": nsum_erased_out,
            "pooled_erased_rate": compute_nsum_erased_rate(nsum_hh_dedup, nsum_erased_dedup),
            "wilson_ci_95_low": wilson_lo,
            "wilson_ci_95_high": wilson_hi,
        }

    # 2) Build geographic containment sets for vertical anti-double-counting.
    districts_present: set[str] = {m["district_slug"] for m in by_canonical_key.values()}
    unions_with_villages: set[tuple[str, str, str]] = set()
    upazilas_with_children: set[tuple[str, str]] = set()
    districts_with_children: set[str] = set()

    # Track per-tree estimates for recursive envelope reconciliation.
    dist_est: dict[str, float] = defaultdict(float)
    upz_est: dict[tuple[str, str], float] = defaultdict(float)
    uni_est: dict[tuple[str, str, str], float] = defaultdict(float)
    vil_by_uni: dict[tuple[str, str, str], float] = defaultdict(float)
    vil_by_upz_no_uni: dict[tuple[str, str], float] = defaultdict(float)
    vil_by_dist_only: dict[str, float] = defaultdict(float)

    upazilas_by_dist: dict[str, set[str]] = defaultdict(set)
    unions_by_upz: dict[tuple[str, str], set[str]] = defaultdict(set)

    for meta in by_canonical_key.values():
        lvl = meta["geo_level"]
        d_slug = meta["district_slug"]
        upz_n = meta["upazila_en"].strip().lower()
        uni_n = meta["union_en"].strip().lower()
        val = float(meta["deduplicated_killed"] or 0.0)

        if lvl == "district":
            dist_est[d_slug] += val
        elif lvl == "upazila":
            districts_with_children.add(d_slug)
            upazilas_by_dist[d_slug].add(upz_n)
            upz_est[(d_slug, upz_n)] += val
        elif lvl == "union":
            districts_with_children.add(d_slug)
            upazilas_with_children.add((d_slug, upz_n))
            upazilas_by_dist[d_slug].add(upz_n)
            unions_by_upz[(d_slug, upz_n)].add(uni_n)
            uni_est[(d_slug, upz_n, uni_n)] += val
        elif lvl == "village":
            districts_with_children.add(d_slug)
            if upz_n:
                upazilas_with_children.add((d_slug, upz_n))
                upazilas_by_dist[d_slug].add(upz_n)
                if uni_n:
                    unions_with_villages.add((d_slug, upz_n, uni_n))
                    unions_by_upz[(d_slug, upz_n)].add(uni_n)
                    vil_by_uni[(d_slug, upz_n, uni_n)] += val
                else:
                    vil_by_upz_no_uni[(d_slug, upz_n)] += val
            else:
                vil_by_dist_only[d_slug] += val

    # 3) Strictly disjoint additive lower bound + explicit overlap warnings.
    disjoint_by_level = {"village": 0.0, "union": 0.0, "upazila": 0.0, "district": 0.0}
    overlap_warnings: list[dict[str, Any]] = []

    for key, meta in sorted(by_canonical_key.items()):
        lvl = meta["geo_level"]
        d_slug = meta["district_slug"]
        upz_n = meta["upazila_en"].strip().lower()
        uni_n = meta["union_en"].strip().lower()
        val = float(meta["deduplicated_killed"] or 0.0)

        if lvl == "village":
            disjoint_by_level["village"] += val
        elif lvl == "union":
            if (d_slug, upz_n, uni_n) in unions_with_villages:
                overlap_warnings.append(
                    {
                        "canonical_geo_key": key,
                        "geo_level": "union",
                        "district_slug": d_slug,
                        "excluded_estimate": val,
                        "reason": "overlapped_by_village_children",
                    }
                )
            else:
                disjoint_by_level["union"] += val
        elif lvl == "upazila":
            if (d_slug, upz_n) in upazilas_with_children:
                overlap_warnings.append(
                    {
                        "canonical_geo_key": key,
                        "geo_level": "upazila",
                        "district_slug": d_slug,
                        "excluded_estimate": val,
                        "reason": "overlapped_by_union_or_village_children",
                    }
                )
            else:
                disjoint_by_level["upazila"] += val
        elif lvl == "district":
            if d_slug in districts_with_children:
                overlap_warnings.append(
                    {
                        "canonical_geo_key": key,
                        "geo_level": "district",
                        "district_slug": d_slug,
                        "excluded_estimate": val,
                        "reason": "overlapped_by_subdistrict_children",
                    }
                )
            else:
                disjoint_by_level["district"] += val

    disjoint_by_level = {k: round(v, 2) for k, v in disjoint_by_level.items()}
    non_overlapping_lower_bound = round(sum(disjoint_by_level.values()), 2)

    # 4) Bottom-up hierarchical reconciled envelope per district.
    reconciled_by_district: dict[str, float] = {}
    for d_slug in sorted(districts_present):
        upz_children_total = 0.0
        for upz_n in sorted(upazilas_by_dist.get(d_slug, set())):
            uni_children_total = 0.0
            for uni_n in sorted(unions_by_upz.get((d_slug, upz_n), set())):
                uni_reconciled = max(
                    uni_est.get((d_slug, upz_n, uni_n), 0.0),
                    vil_by_uni.get((d_slug, upz_n, uni_n), 0.0),
                )
                uni_children_total += uni_reconciled
            upz_sub_total = uni_children_total + vil_by_upz_no_uni.get(
                (d_slug, upz_n), 0.0
            )
            upz_reconciled = max(upz_est.get((d_slug, upz_n), 0.0), upz_sub_total)
            upz_children_total += upz_reconciled

        dist_sub_total = upz_children_total + vil_by_dist_only.get(d_slug, 0.0)
        reconciled_by_district[d_slug] = round(
            max(dist_est.get(d_slug, 0.0), dist_sub_total), 2
        )

    hierarchical_reconciled_envelope = round(
        sum(reconciled_by_district.values()), 2
    )

    approved_count = sum(meta["report_count"] for meta in by_canonical_key.values())

    return {
        "naive_cross_level_sum_forbidden": True,
        "public_tally_policy": "approved_only",
        "total_reports": approved_count,
        "approved_reports_count": approved_count,
        "pending_moderation_count": pending_moderation_count,
        "moderation_counts": moderation_counts,
        "confirmed_zero": total_confirmed_zero_keys,
        "unique_canonical_keys": len(by_canonical_key),
        "by_level": by_level,
        "by_canonical_key": by_canonical_key,
        "by_geo_event": by_geo_event,
        "anti_double_count_bounds": {
            "disjoint_by_level": disjoint_by_level,
            "non_overlapping_lower_bound": non_overlapping_lower_bound,
            "hierarchical_reconciled_envelope": hierarchical_reconciled_envelope,
            "reconciled_by_district": reconciled_by_district,
            "overlap_warnings": overlap_warnings,
        },
        "nsum_erased_families": nsum_by_level,
    }


__all__ = [
    "CUSTODIAN_ROLE_LABELS_BN",
    "FOUR_CUSTODIAN_ROLES",
    "GEO_LEVELS",
    "GEO_LEVEL_LABELS_BN",
    "GEO_LEVEL_PREFIX",
    "MAX_ESTIMATED_KILLED",
    "MAX_NSUM_HOUSEHOLDS",
    "PENDING_MODERATION_STATUSES",
    "SEALED_FIELD_NAMES",
    "VALID_CUSTODIAN_ROLES",
    "VALID_GEO_LEVELS",
    "VALID_MODERATION_STATUSES",
    "build_canonical_geo_key",
    "compute_hierarchical_rollup",
    "compute_nsum_erased_rate",
    "compute_perpetrator_note_seal",
    "compute_wilson_ci",
    "get_hierarchy_path",
    "get_multilevel_db_path",
    "init_multilevel_db",
    "list_public_multilevel_reports",
    "load_admin_hierarchy",
    "multilevel_db_connection",
    "parse_canonical_geo_key",
    "read_sealed_perpetrator_note_for_review",
    "serialize_public_report",
    "slugify_admin_token",
    "submit_multilevel_report",
    "validate_admin_location",
    "validate_custodian_role",
    "validate_nsum_fields",
]
