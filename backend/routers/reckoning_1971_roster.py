"""Hardened FastAPI router for the 1971 Bangla Citizen Archive Roster.

Exposes PoW-protected, rate-limited, AI-verified citizen reporting across all
104,820 villages and urban wards of Bangladesh, plus public coverage summary,
bilingual settlement search, sanitized submissions feed, and live Chapman /
Sekar-Deming Multiple Systems Estimation (MSE) metrics.
"""

import hashlib
import hmac
import inspect
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from services.reckoning_1971_guard import (
    add_column,
    check_duplicate_or_brigade,
    check_rate_limits,
    compute_chapman_mse,
    compute_submission_hash,
    hash_ip_subnet,
    init_roster_db,
    issue_challenge,
    load_settlement_by_id,
    normalize_for_fingerprint,
    record_rate_event,
    redact_living_pii,
    required_setting,
    sanitize_submission,
    search_settlements,
    strip_unsafe_markup,
    verify_1971_report,
    verify_challenge,
)
from services.reckoning_1971_identity import (
    DailySubmissionQuotaError,
    check_daily_submission_quota,
    get_public_auth_config,
    lookup_private_contact_flags,
    normalize_bd_mobile,
    record_daily_submission_quota,
    release_daily_submission_quota,
    request_email_otp,
    store_private_contact,
    verify_email_otp,
    verify_google_id_token,
    verify_identity_token,
    verify_partner_code,
    verify_turnstile_token,
)
from services.reckoning_1971_multilevel import (
    PENDING_MODERATION_STATUSES,
    compute_hierarchical_rollup,
    get_hierarchy_path,
    get_multilevel_db_path,
    init_multilevel_db,
    multilevel_db_connection,
    submit_multilevel_report,
    validate_admin_location,
)
from services.reckoning_1971_solicit import (
    DEFAULT_RECRUITMENT_CHANNEL,
    get_smart_solicitation_plan,
    normalize_recruitment_channel,
)
from shared import limiter, logger
from starlette.requests import Request

router = APIRouter(prefix="/api/1971-roster", tags=["1971-roster"])

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATA_DIR = ROOT_DIR / "public" / "data" / "reckoning-1971"
DEPLOYED_DATA_DIR = ROOT_DIR / "dist" / "data" / "reckoning-1971"
DEFAULT_ROSTER_DB = BACKEND_DIR / "data" / "reckoning_1971_roster.db"

TIER_ORDER: tuple[str, ...] = (
    "TIER_1_CORROBORATED_ARCHIVE",
    "TIER_2_PLAUSIBLE_CORROBORATED",
    "TIER_3_UNCORROBORATED_PENDING",
    "TIER_4_CONFIRMED_ZERO",
    "TIER_5_FLAGGED_REJECTED",
)

TIER_LABELS_BN: dict[str, str] = {
    "TIER_1_CORROBORATED_ARCHIVE": "আর্কাইভ-সমর্থিত ও উচ্চ আস্থাভাজন",
    "TIER_1_CORROBORATED_PRIMARY": "আর্কাইভ-সমর্থিত ও উচ্চ আস্থাভাজন",
    "TIER_2_PLAUSIBLE_CORROBORATED": "ঐতিহাসিকভাবে সংগতিপূর্ণ ও পর্যালোচনাধীন",
    "TIER_2_PLAUSIBLE_PARTIAL": "ঐতিহাসিকভাবে সংগতিপূর্ণ ও পর্যালোচনাধীন",
    "TIER_3_UNCORROBORATED_PENDING": "প্রাথমিক তথ্য — আর্কাইভ পর্যালোচনার জন্য সংরক্ষিত",
    "TIER_3_NEEDS_HUMAN_REVIEW": "প্রাথমিক তথ্য — আর্কাইভ ও সম্পাদকীয় পর্যালোচনার জন্য সংরক্ষিত",
    "TIER_4_CONFIRMED_ZERO": "১৯৭১-এ হত্যাকাণ্ড না ঘটার প্রত্যয়ন (শূন্য-প্রতিবেদন)",
    "TIER_5_FLAGGED_REJECTED": "অসঙ্গতিপূর্ণ — স্বয়ংক্রিয়ভাবে স্থগিত",
}

TIER_LABELS_EN: dict[str, str] = {
    "TIER_1_CORROBORATED_ARCHIVE": "Archive-corroborated high confidence",
    "TIER_1_CORROBORATED_PRIMARY": "Archive-corroborated high confidence",
    "TIER_2_PLAUSIBLE_CORROBORATED": "Historically consistent, pending editorial review",
    "TIER_2_PLAUSIBLE_PARTIAL": "Historically consistent, pending editorial review",
    "TIER_3_UNCORROBORATED_PENDING": "Initial citizen report, queued for archival review",
    "TIER_3_NEEDS_HUMAN_REVIEW": "Queued for editorial and archival review",
    "TIER_4_CONFIRMED_ZERO": "Confirmed zero killings in 1971 (zero-report)",
    "TIER_5_FLAGGED_REJECTED": "Flagged inconsistency, quarantined from public feed",
}

QUARANTINE_NOTE_BN = (
    "সকল নাগরিক প্রতিবেদন প্রথমে পর্যালোচনা সারিতে (pending_review) সংরক্ষিত হয় এবং "
    "চূড়ান্ত ঐতিহাসিক সংখ্যায় যুক্ত হওয়ার আগে ভৌগোলিক ও দলিলভিত্তিক যাচাই প্রক্রিয়া অতিক্রম করে।"
)
QUARANTINE_NOTE_EN = (
    "All citizen submissions enter a pending moderation quarantine (pending_review) and "
    "undergo archival and geospatial verification before inclusion in verified totals."
)

PRIVATE_FIELDS: frozenset[str] = frozenset(
    {
        "ip_hash",
        "subnet_hash",
        "contact_hash",
        "phone_hash",
        "client_ip",
        "raw_ip",
        "submitter_contact",
        "submitter_email",
        "submitter_phone",
        "submitter_phone_bd",
        "email_raw",
        "phone_e164",
        "identity_token",
        "google_id_token",
        "turnstile_token",
        "partner_code",
        "user_agent",
        "pow_signature",
        "signature",
        "nonce",
        "perpetrator_note",
        "perpetrator_note_sealed",
        "perpetrator_note_hmac",
        "perpetrator_names",
        "perpetrator_names_json",
        "takedown_token_hash",
    }
)

HONEYPOT_FIELDS: tuple[str, ...] = ("website", "hp_field", "company_url", "honeypot")

_FALLBACK_SUBMISSIONS_DDL = """
CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    settlement_id TEXT NOT NULL,
    settlement_name_bn TEXT NOT NULL DEFAULT '',
    settlement_name_en TEXT NOT NULL DEFAULT '',
    district TEXT NOT NULL DEFAULT '',
    upazila TEXT NOT NULL DEFAULT '',
    report_type TEXT NOT NULL,
    incident_date TEXT NOT NULL DEFAULT '',
    narrative_bn TEXT NOT NULL DEFAULT '',
    narrative_en TEXT NOT NULL DEFAULT '',
    narrative_hash TEXT NOT NULL DEFAULT '',
    estimated_killed INTEGER,
    source_urls_json TEXT NOT NULL DEFAULT '[]',
    source_citation_bn TEXT NOT NULL DEFAULT '',
    submitter_relation TEXT NOT NULL DEFAULT '',
    submitted_on_behalf_of TEXT NOT NULL DEFAULT '',
    elder_relationship TEXT NOT NULL DEFAULT '',
    blinded_sentinel_mode INTEGER NOT NULL DEFAULT 0,
    perpetrator_note TEXT NOT NULL DEFAULT '',
    perpetrator_names_json TEXT NOT NULL DEFAULT '[]',
    takedown_token_hash TEXT NOT NULL DEFAULT '',
    ip_hash TEXT NOT NULL DEFAULT '',
    subnet_hash TEXT NOT NULL DEFAULT '',
    contact_hash TEXT NOT NULL DEFAULT '',
    phone_hash TEXT NOT NULL DEFAULT '',
    verification_method TEXT NOT NULL DEFAULT 'unverified',
    custodian_org TEXT NOT NULL DEFAULT '',
    recruitment_channel TEXT NOT NULL DEFAULT 'organic_browse',
    ai_score REAL NOT NULL DEFAULT 0.0,
    verdict_tier TEXT NOT NULL DEFAULT 'TIER_3_UNCORROBORATED_PENDING',
    verdict_label_bn TEXT NOT NULL DEFAULT '',
    checks_json TEXT NOT NULL DEFAULT '[]',
    flags_json TEXT NOT NULL DEFAULT '[]',
    corroborated_sites_json TEXT NOT NULL DEFAULT '[]',
    moderation_status TEXT NOT NULL DEFAULT 'pending_review',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_r1971_sub_settlement ON submissions(settlement_id);
CREATE INDEX IF NOT EXISTS idx_r1971_sub_district ON submissions(district);
CREATE INDEX IF NOT EXISTS idx_r1971_sub_tier ON submissions(verdict_tier);
CREATE INDEX IF NOT EXISTS idx_r1971_sub_created ON submissions(created_at);

CREATE TABLE IF NOT EXISTS named_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id TEXT NOT NULL,
    settlement_id TEXT NOT NULL DEFAULT '',
    district TEXT NOT NULL DEFAULT '',
    name_bn TEXT NOT NULL,
    name_en TEXT NOT NULL DEFAULT '',
    age_1971 INTEGER,
    occupation_bn TEXT NOT NULL DEFAULT '',
    relation_bn TEXT NOT NULL DEFAULT '',
    fate_bn TEXT NOT NULL DEFAULT 'শহীদ',
    date_1971 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_r1971_victims_sub ON named_victims(submission_id);
CREATE INDEX IF NOT EXISTS idx_r1971_victims_district ON named_victims(district);
"""


# ── Request schemas ──────────────────────────────────────────────


class NamedVictimInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name_bn: str = Field(..., min_length=1, max_length=160)
    name_en: str = Field(default="", max_length=160)
    age_1971: int | None = Field(default=None, ge=0, le=120)
    occupation_bn: str = Field(default="", max_length=120)
    relation_bn: str = Field(default="", max_length=120)
    fate_bn: str = Field(default="শহীদ", max_length=80)
    date_1971: str | None = Field(default=None, max_length=32)


class PoWSubmissionInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    nonce: str | None = None
    issued_at: float | int | None = None
    difficulty: int | None = None
    signature: str | None = None
    solution: str | int | None = None


class RosterSubmissionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    # Layer 1: honeypot fields (must remain empty)
    website: str = ""
    hp_field: str = ""
    company_url: str = ""
    honeypot: str = ""

    # Layer 2: PoW fields (nested or flat)
    pow: PoWSubmissionInput | None = None
    challenge: PoWSubmissionInput | None = None
    nonce: str | None = None
    pow_nonce: str | None = None
    issued_at: float | int | None = None
    pow_issued_at: float | int | None = None
    difficulty: int | None = None
    pow_difficulty: int | None = None
    signature: str | None = None
    pow_signature: str | None = None
    solution: str | int | None = None
    pow_solution: str | int | None = None

    # Settlement and historical report fields
    settlement_id: str = Field(..., min_length=2, max_length=120)
    district: str | None = Field(default=None, max_length=80)
    upazila: str | None = Field(default=None, max_length=120)
    report_type: str = Field(default="MASSACRE_OR_KILLING", max_length=64)
    incident_date: str | None = Field(default=None, max_length=32)
    narrative_bn: str = Field(default="", max_length=5000)
    narrative_en: str = Field(default="", max_length=5000)
    estimated_killed: int | None = Field(default=None, ge=0, le=500000)
    named_victims: list[NamedVictimInput] = Field(default_factory=list, max_length=200)
    source_urls: list[str] = Field(default_factory=list, max_length=20)
    source_citation_bn: str = Field(default="", max_length=1000)
    submitter_relation: str = Field(default="", max_length=160)
    submitter_contact: str | None = Field(default=None, max_length=240)
    submitted_on_behalf_of: str = Field(default="", max_length=160)
    elder_relationship: str = Field(default="", max_length=120)
    blinded_sentinel_mode: bool = Field(default=False)
    perpetrator_note: str = Field(default="", max_length=2000)
    perpetrator_names: list[str] = Field(default_factory=list, max_length=50)

    # Human & active-identity verification fields (optional for backward compatibility)
    turnstile_token: str | None = Field(default=None, max_length=4096)
    identity_token: str | None = Field(default=None, max_length=4096)
    google_id_token: str | None = Field(default=None, max_length=4096)
    partner_code: str | None = Field(default=None, max_length=200)
    submitter_phone_bd: str | None = Field(default=None, max_length=40)
    recruitment_channel: str | None = Field(default=None, max_length=64)


class MultilevelSubmissionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    # Anti-bot honeypot fields (must remain empty)
    website: str = ""
    hp_field: str = ""
    company_url: str = ""
    honeypot: str = ""

    # 4-Level geographic hierarchy fields
    geo_level: str = Field(..., min_length=4, max_length=16)
    canonical_geo_key: str | None = Field(default="", max_length=200)
    district_slug: str = Field(..., min_length=2, max_length=80)
    upazila_en: str | None = Field(default="", max_length=120)
    union_en: str | None = Field(default="", max_length=160)
    settlement_id: str | None = Field(default="", max_length=80)
    settlement_name_bn: str | None = Field(default="", max_length=200)

    # Historical report & toll fields
    report_type: str = Field(default="KILLING_OR_MASSACRE", max_length=64)
    incident_date: str | None = Field(default="", max_length=32)
    event_date_1971: str | None = Field(default="", max_length=32)
    estimated_killed: int | None = Field(default=None, ge=0, le=100000)
    named_martyrs_count: int = Field(default=0, ge=0, le=100000)
    named_martyrs: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    named_victims: list[dict[str, Any]] = Field(default_factory=list, max_length=50)

    # Whole-Para Zero-Survivor NSUM fields
    nsum_para_total_households_1971: int | None = Field(default=None, ge=1, le=50000)
    nsum_erased_families_count: int | None = Field(default=None, ge=0, le=50000)
    nsum_erased_family_surnames_bn: str | None = Field(default="", max_length=400)

    # 4-Custodian institutional & Proxy Elder attribution
    custodian_role: str = Field(default="family_or_witness", max_length=64)
    custodian_institution_bn: str | None = Field(default="", max_length=240)
    is_proxy_elder: bool = Field(default=False)
    proxy_elder_cohort_bn: str | None = Field(default="", max_length=160)

    # Documentary citation, narrative & sealed perpetrator note
    plaque_or_document_citation_bn: str | None = Field(default="", max_length=1000)
    source_urls: list[str] = Field(default_factory=list, max_length=10)
    narrative_bn: str | None = Field(default="", max_length=5000)
    perpetrator_note: str | None = Field(default="", max_length=2000)

    # Human & active-identity verification fields
    turnstile_token: str | None = Field(default=None, max_length=4096)
    identity_token: str | None = Field(default=None, max_length=4096)
    google_id_token: str | None = Field(default=None, max_length=4096)
    partner_code: str | None = Field(default=None, max_length=200)
    submitter_phone_bd: str | None = Field(default=None, max_length=40)
    recruitment_channel: str | None = Field(default=None, max_length=64)


class AuthOtpRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    email: str = Field(..., min_length=3, max_length=254)
    turnstile_token: str | None = Field(default=None, max_length=4096)


class AuthVerifyOtpRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    email: str = Field(..., min_length=3, max_length=254)
    code: str = Field(..., min_length=4, max_length=16)


class AuthVerifyGoogleRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id_token: str = Field(..., min_length=10, max_length=8192)


class AuthVerifyPartnerRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    partner_code: str = Field(..., min_length=2, max_length=200)


class TakedownRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    takedown_reference_code: str | None = Field(default=None, max_length=200)
    record_id: str | None = Field(default=None, max_length=120)
    family_appeal_reason: str | None = Field(default=None, max_length=2000)
    reason: str | None = Field(default=None, max_length=2000)


class AdminAdjudicationRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    record_id: str = Field(..., min_length=2, max_length=120)
    action: str = Field(..., min_length=3, max_length=32)
    reviewer: str = Field(default="editorial_desk", max_length=120)
    note: str = Field(default="", max_length=1000)
    override_withdrawal: bool = False


# ── Internal helpers ─────────────────────────────────────────────


def _get_data_dir() -> Path:
    env_dir = os.getenv("RECKONING_1971_DATA_DIR") or os.getenv("BDFACTS_1971_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    if (DEFAULT_DATA_DIR / "village_ward_sampling_frame.bn.json").is_file():
        return DEFAULT_DATA_DIR
    if (DEPLOYED_DATA_DIR / "village_ward_sampling_frame.bn.json").is_file():
        return DEPLOYED_DATA_DIR
    return DEFAULT_DATA_DIR


def _get_db_path() -> Path:
    env_path = os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_ROSTER_DB


def _get_multilevel_db_path() -> Path:
    env_path = os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or os.getenv("RECKONING_1971_MULTILEVEL_DB_PATH")
    if env_path:
        return Path(env_path)
    return get_multilevel_db_path()


def _get_multilevel_hierarchy_path() -> Path:
    if os.getenv("BDFACTS_1971_HIERARCHY_PATH"):
        return get_hierarchy_path()
    candidate = _get_data_dir() / "admin_hierarchy_4level.bn.json"
    if candidate.is_file():
        return candidate
    return get_hierarchy_path()


def _store_multilevel_takedown_hash(db_path: Path, report_id: str, takedown_token_hash: str) -> None:
    """Persist only the SHA-256 hash of the one-time takedown reference code."""
    with multilevel_db_connection(db_path) as conn:
        cols = _table_columns(conn, "multilevel_reports")
        if "takedown_token_hash" not in cols:
            add_column(conn,
                "ALTER TABLE multilevel_reports ADD COLUMN takedown_token_hash TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(
            "UPDATE multilevel_reports SET takedown_token_hash = ? WHERE report_id = ?",
            (takedown_token_hash, report_id),
        )
        conn.commit()


def _get_identity_db_path() -> Path:
    """Resolve SQLite DB for identity OTPs, partner codes & private submitter contacts."""
    explicit_roster = os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH")
    if explicit_roster:
        return Path(explicit_roster)
    explicit_ml = os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or os.getenv("RECKONING_1971_MULTILEVEL_DB_PATH")
    if explicit_ml:
        return Path(explicit_ml)
    return _get_db_path()


def _store_multilevel_identity_metadata(
    db_path: Path,
    report_id: str,
    *,
    contact_hash: str,
    phone_hash: str,
    verification_method: str,
    custodian_org: str,
    recruitment_channel: str = DEFAULT_RECRUITMENT_CHANNEL,
) -> None:
    """Persist non-PII identity hashes, verification & recruitment metadata on multilevel_reports."""
    with multilevel_db_connection(db_path) as conn:
        cols = _table_columns(conn, "multilevel_reports")
        for col_name, col_ddl in (
            ("contact_hash", "TEXT NOT NULL DEFAULT ''"),
            ("phone_hash", "TEXT NOT NULL DEFAULT ''"),
            ("verification_method", "TEXT NOT NULL DEFAULT 'unverified'"),
            ("custodian_org", "TEXT NOT NULL DEFAULT ''"),
            ("recruitment_channel", "TEXT NOT NULL DEFAULT 'organic_browse'"),
        ):
            if col_name not in cols:
                add_column(conn, f"ALTER TABLE multilevel_reports ADD COLUMN {col_name} {col_ddl}")
        conn.execute(
            """
            UPDATE multilevel_reports
            SET contact_hash = ?, phone_hash = ?, verification_method = ?,
                custodian_org = ?, recruitment_channel = ?
            WHERE report_id = ?
            """,
            (contact_hash, phone_hash, verification_method, custodian_org, recruitment_channel, report_id),
        )
        conn.commit()


def _resolve_submission_identity(
    *,
    client_ip: str,
    identity_db_path: Path,
    turnstile_token: str | None,
    identity_token: str | None,
    google_id_token: str | None,
    partner_code: str | None,
    submitter_phone_bd: str | None,
    fallback_contact_hash: str = "",
) -> dict[str, Any]:
    """Enforce Turnstile (when configured), BD mobile validation, and optional identity proof."""
    ts_res = verify_turnstile_token(turnstile_token, client_ip)
    if not ts_res.get("verified"):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "TURNSTILE_VERIFICATION_FAILED",
                "error_codes": ts_res.get("error_codes", []),
                "message_bn": "মানব যাচাই সম্পূর্ণ হয়নি, অনুগ্রহ করে পুনরায় চেষ্টা করুন।",
                "message_en": "Human verification failed. Please retry.",
            },
        )

    phone_e164 = ""
    phone_hash = ""
    if submitter_phone_bd is not None and submitter_phone_bd.strip():
        mob = normalize_bd_mobile(submitter_phone_bd)
        if not mob.get("valid"):
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "INVALID_BD_MOBILE",
                    "message_bn": "সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।",
                    "message_en": "Invalid Bangladesh mobile number format.",
                },
            )
        phone_e164 = str(mob["e164"])
        phone_hash = str(mob["phone_hash"])

    verification_method = "unverified"
    contact_hash = fallback_contact_hash
    custodian_org = ""
    email_raw = ""

    if identity_token and identity_token.strip():
        claims = verify_identity_token(identity_token.strip())
        if claims is None:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "IDENTITY_TOKEN_INVALID",
                    "message_bn": "পরিচয় যাচাই টোকেনের মেয়াদ শেষ বা সঠিক নয়। অনুগ্রহ করে পুনরায় যাচাই করুন।",
                    "message_en": "Identity token is invalid or expired.",
                },
            )
        verification_method = str(claims.get("verification_method") or "unverified")
        contact_hash = str(claims.get("contact_hash") or contact_hash)
        custodian_org = str(claims.get("custodian_org") or "")
        email_raw = str(claims.get("email") or "")
    elif google_id_token and google_id_token.strip():
        g_res = verify_google_id_token(google_id_token.strip())
        if not g_res.get("verified"):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": str(g_res.get("error") or "GOOGLE_TOKEN_INVALID"),
                    "message_bn": str(
                        g_res.get("message_bn")
                        or "গুগল পরিচয় যাচাই ব্যর্থ হয়েছে। অনুগ্রহ করে পুনরায় চেষ্টা করুন।"
                    ),
                    "message_en": "Google ID token verification failed.",
                },
            )
        verification_method = "google_oauth"
        contact_hash = str(g_res.get("contact_hash") or "")
        email_raw = str(g_res.get("email") or "")
    elif partner_code and partner_code.strip():
        p_res = verify_partner_code(identity_db_path, partner_code.strip())
        if p_res is None:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "PARTNER_CODE_INVALID",
                    "message_bn": "প্রদত্ত সংস্থা কোডটি সঠিক নয় বা সক্রিয় নেই।",
                    "message_en": "Invalid or inactive partner custodian code.",
                },
            )
        verification_method = "partner_custodian"
        contact_hash = str(p_res.get("contact_hash") or "")
        custodian_org = str(p_res.get("custodian_org") or "")

    return {
        "turnstile_mode": str(ts_res.get("mode") or "unconfigured_bypass"),
        "verification_method": verification_method,
        "contact_hash": contact_hash,
        "custodian_org": custodian_org,
        "email_raw": email_raw,
        "phone_e164": phone_e164,
        "phone_hash": phone_hash,
        "has_verified_contact": bool(
            verification_method != "unverified" or email_raw or phone_e164
        ),
    }


def _raise_daily_quota_429(exc: DailySubmissionQuotaError) -> None:
    raise HTTPException(
        status_code=429,
        headers={"Retry-After": str(exc.retry_after_seconds)},
        detail={
            "error": exc.code,
            "scope": exc.scope,
            "limit": exc.limit,
            "used": exc.used,
            "retry_after_seconds": exc.retry_after_seconds,
            "message_bn": exc.message_bn,
            "message_en": exc.message_en,
        },
    ) from exc


def _call_guard(
    fn: Callable[..., Any],
    /,
    positional: tuple[Any, ...] = (),
    **candidate_kwargs: Any,
) -> Any:
    """Invoke a guard function cleanly, matching declared parameters by name or position."""
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params):
        return fn(**candidate_kwargs)
    bound_kwargs: dict[str, Any] = {}
    pos_args: list[Any] = []
    pos_idx = 0
    for p in params:
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if p.name in candidate_kwargs:
            if p.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(candidate_kwargs[p.name])
            else:
                bound_kwargs[p.name] = candidate_kwargs[p.name]
        elif p.default is inspect.Parameter.empty and pos_idx < len(positional):
            if p.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(positional[pos_idx])
            else:
                bound_kwargs[p.name] = positional[pos_idx]
            pos_idx += 1
    return fn(*pos_args, **bound_kwargs)


_SUBMISSIONS_EXTRA_COLUMNS: tuple[tuple[str, str], ...] = (
    ("submitted_on_behalf_of", "TEXT NOT NULL DEFAULT ''"),
    ("elder_relationship", "TEXT NOT NULL DEFAULT ''"),
    ("blinded_sentinel_mode", "INTEGER NOT NULL DEFAULT 0"),
    ("perpetrator_note", "TEXT NOT NULL DEFAULT ''"),
    ("perpetrator_names_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("takedown_token_hash", "TEXT NOT NULL DEFAULT ''"),
    ("phone_hash", "TEXT NOT NULL DEFAULT ''"),
    ("verification_method", "TEXT NOT NULL DEFAULT 'unverified'"),
    ("custodian_org", "TEXT NOT NULL DEFAULT ''"),
    ("recruitment_channel", "TEXT NOT NULL DEFAULT 'organic_browse'"),
)


def _ensure_submission_columns(conn: sqlite3.Connection) -> None:
    existing = _table_columns(conn, "submissions")
    for col_name, col_ddl in _SUBMISSIONS_EXTRA_COLUMNS:
        if col_name not in existing:
            add_column(conn, f"ALTER TABLE submissions ADD COLUMN {col_name} {col_ddl}")


def _clean_plain_text(value: str | None, max_len: int) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"<[^>]+>", " ", str(value))
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


@contextmanager
def _roster_db():
    """Open an initialized SQLite connection for the 1971 citizen roster."""
    db_path = _get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    init_result = _call_guard(
        init_roster_db,
        positional=(str(db_path),),
        db_path=str(db_path),
        path=str(db_path),
    )
    if isinstance(init_result, sqlite3.Connection):
        conn = init_result
    else:
        conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(_FALLBACK_SUBMISSIONS_DDL)
        _ensure_submission_columns(conn)
        yield conn, str(db_path)
    finally:
        conn.close()


@lru_cache(maxsize=2)
def _load_sampling_frame(data_dir_str: str) -> dict[str, Any]:
    frame_path = Path(data_dir_str) / "village_ward_sampling_frame.bn.json"
    if not frame_path.is_file():
        raise FileNotFoundError(f"Sampling frame missing: {frame_path}")
    return json.loads(frame_path.read_text(encoding="utf-8"))


def _normalize_ip_candidate(raw: str | None) -> str:
    candidate = (raw or "").strip()
    if not candidate:
        return ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def _extract_client_ip(request: Request) -> str:
    """Address set by our own proxy in X-Real-IP. CF-Connecting-IP is ignored: a direct visitor can fake it."""
    x_real = _normalize_ip_candidate(request.headers.get("x-real-ip"))
    if x_real:
        return x_real
    if request.client and request.client.host:
        valid_host = _normalize_ip_candidate(request.client.host)
        return valid_host or request.client.host
    return "127.0.0.1"


def _is_cgnat_soft_queue_enabled(request: Request | None = None) -> bool:
    """Enable CGNAT soft-queueing in production while preserving strict 429 legacy test mode.

    Precedence:
      1. Explicit `BDFACTS_CGNAT_SOFT_QUEUE` env var ("1"/"true"/"yes" vs "0"/"false"/"no").
      2. Explicit `X-CGNAT-Soft-Queue` / `X-Names-CGNAT-Soft-Queue` header when env is unset.
      3. `BDFACTS_ENV=production` -> True.
      4. Strict legacy test mode (`PYTEST_CURRENT_TEST` in env) -> False.
      5. Production default -> True.
    """
    env_val = os.getenv("BDFACTS_CGNAT_SOFT_QUEUE")
    if env_val is not None and env_val.strip() != "":
        return env_val.strip().lower() in ("1", "true", "yes", "on")
    if request is not None:
        hdr = (
            request.headers.get("x-cgnat-soft-queue")
            or request.headers.get("x-names-cgnat-soft-queue")
            or ""
        ).strip().lower()
        if hdr in ("1", "true", "yes", "on"):
            return True
        if hdr in ("0", "false", "no", "off"):
            return False
    if os.getenv("BDFACTS_ENV", "").strip().lower() == "production":
        return True
    return "PYTEST_CURRENT_TEST" not in os.environ


AUDIT_CHAIN_GENESIS_HASH = "0" * 64

_AUDIT_CHAIN_DDL = """
CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    record_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS takedown_appeals (
    ticket_id TEXT PRIMARY KEY,
    record_id TEXT NOT NULL,
    record_source TEXT NOT NULL,
    mode TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'high',
    reason_text TEXT NOT NULL DEFAULT '',
    previous_status TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open_priority',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_takedown_appeals_record ON takedown_appeals(record_id);
CREATE INDEX IF NOT EXISTS idx_takedown_appeals_status ON takedown_appeals(status);
"""

_ADJUDICATION_ACTION_TO_STATUS: dict[str, str] = {
    "approve": "approved",
    "reject": "rejected",
    "suppress": "suppressed",
}

def _clean_appeal_text(value: str | None, max_len: int = 2000) -> str:
    raw = str(value or "")[: max_len * 4].strip()
    if not raw:
        return ""
    stripped, _ = strip_unsafe_markup(raw)
    redacted, _ = redact_living_pii(stripped)
    cleaned = " ".join(redacted.split())
    return cleaned[:max_len].strip()


def _get_audit_db_path() -> Path:
    """Resolve the SQLite DB holding the append-only audit_chain & takedown_appeals tables."""
    explicit_audit = os.getenv("BDFACTS_1971_AUDIT_DB_PATH")
    if explicit_audit:
        return Path(explicit_audit)
    explicit_roster = os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH")
    if explicit_roster:
        return Path(explicit_roster)
    explicit_ml = os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or os.getenv("RECKONING_1971_MULTILEVEL_DB_PATH")
    if explicit_ml:
        return Path(explicit_ml)
    return _get_db_path()


@contextmanager
def _audit_db():
    db_path = _get_audit_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(_AUDIT_CHAIN_DDL)
        yield conn, db_path
    finally:
        conn.close()


def _compute_audit_entry_hash(
    seq: int,
    ts: str,
    event_type: str,
    record_id: str,
    payload_sha256: str,
    prev_hash: str,
) -> str:
    canonical = f"{seq}|{ts}|{event_type}|{record_id}|{payload_sha256}|{prev_hash}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _append_audit_chain_entry(
    event_type: str,
    record_id: str,
    payload_obj: dict[str, Any] | None,
    *,
    payload_sha256: str | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident hash-chained record into `audit_chain` atomically."""
    if payload_sha256 is None:
        safe_payload = _strip_private_fields(payload_obj)
        payload_bytes = json.dumps(
            safe_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    with _audit_db() as (conn, _db_path):
        conn.execute("BEGIN IMMEDIATE")
        try:
            last = conn.execute(
                "SELECT seq, entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = int(last["seq"]) + 1 if last is not None else 1
            prev_hash = str(last["entry_hash"]) if last is not None else AUDIT_CHAIN_GENESIS_HASH
            entry_hash = _compute_audit_entry_hash(
                next_seq, ts, event_type, record_id, payload_sha256, prev_hash
            )
            conn.execute(
                """
                INSERT INTO audit_chain (
                    seq, ts, event_type, record_id, payload_sha256, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts, event_type, record_id, payload_sha256, prev_hash, entry_hash),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    return {
        "seq": next_seq,
        "ts": ts,
        "event_type": event_type,
        "record_id": record_id,
        "payload_sha256": payload_sha256,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


CONTENT_COLUMNS = (
    "report_id",
    "report_type",
    "canonical_geo_key",
    "district_slug",
    "upazila_en",
    "union_en",
    "settlement_id",
    "settlement_name_bn",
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
    "perpetrator_note_hmac",
)


def content_sha256(row: Any) -> str:
    """Fingerprint of what was submitted, so tools/verify.py can detect a later change."""
    content = {c: row[c] for c in CONTENT_COLUMNS}
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def _record_content_hash(db_path: Path, report_id: str) -> None:
    with multilevel_db_connection(db_path) as conn:
        row = conn.execute(
            f"SELECT {', '.join(CONTENT_COLUMNS)} FROM multilevel_reports WHERE report_id = ?",
            (report_id,),
        ).fetchone()
    _append_audit_chain_entry("CONTENT_RECORDED", report_id, None, payload_sha256=content_sha256(row))


def _verify_audit_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Walk the entire audit_chain table and verify sequence continuity and SHA-256 links."""
    rows = conn.execute(
        """
        SELECT seq, ts, event_type, record_id, payload_sha256, prev_hash, entry_hash
        FROM audit_chain
        ORDER BY seq ASC
        """
    ).fetchall()

    if not rows:
        return {
            "latest_seq": 0,
            "head_hash": AUDIT_CHAIN_GENESIS_HASH,
            "chain_verified": True,
            "entry_count": 0,
            "genesis_hash": AUDIT_CHAIN_GENESIS_HASH,
            "broken_at_seq": None,
        }

    expected_seq = 1
    expected_prev = AUDIT_CHAIN_GENESIS_HASH
    chain_verified = True
    broken_at_seq: int | None = None

    for row in rows:
        seq = int(row["seq"])
        ts = str(row["ts"])
        event_type = str(row["event_type"])
        record_id = str(row["record_id"])
        payload_sha256 = str(row["payload_sha256"])
        prev_hash = str(row["prev_hash"])
        entry_hash = str(row["entry_hash"])

        expected_entry = _compute_audit_entry_hash(
            seq, ts, event_type, record_id, payload_sha256, prev_hash
        )
        if (
            seq != expected_seq
            or not hmac.compare_digest(prev_hash, expected_prev)
            or not hmac.compare_digest(entry_hash, expected_entry)
        ):
            chain_verified = False
            if broken_at_seq is None:
                broken_at_seq = seq
        expected_prev = entry_hash
        expected_seq = seq + 1

    last_row = rows[-1]
    return {
        "latest_seq": int(last_row["seq"]),
        "head_hash": str(last_row["entry_hash"]),
        "chain_verified": chain_verified,
        "entry_count": len(rows),
        "genesis_hash": AUDIT_CHAIN_GENESIS_HASH,
        "broken_at_seq": broken_at_seq,
    }


def _require_admin_token(request: Request) -> None:
    """Fail-closed constant-time verification of X-Admin-Token against BDFACTS_1971_ADMIN_TOKEN."""
    expected = (os.getenv("BDFACTS_1971_ADMIN_TOKEN") or "").strip()
    provided = (request.headers.get("x-admin-token") or "").strip()
    if not expected or not provided or not hmac.compare_digest(
        provided.encode("utf-8", "replace"), expected.encode("utf-8", "replace")
    ):
        raise HTTPException(
            status_code=401,
            detail={
                "error": "ADMIN_UNAUTHORIZED",
                "message_bn": "সম্পাদকীয় অনুমোদন টোকেন সঠিক নয় বা অনুপস্থিত।",
                "message_en": "Missing or invalid X-Admin-Token header.",
            },
        )


def _should_query_roster_db() -> bool:
    if os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH"):
        return True
    if os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or os.getenv("RECKONING_1971_MULTILEVEL_DB_PATH"):
        return False
    return _get_db_path().is_file()


def _should_query_multilevel_db() -> bool:
    if os.getenv("BDFACTS_1971_MULTILEVEL_DB_PATH") or os.getenv("RECKONING_1971_MULTILEVEL_DB_PATH"):
        return True
    if os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH"):
        return False
    return _get_multilevel_db_path().is_file()


def _subnet_prefix(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if isinstance(addr, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
        return str(ipaddress.ip_network(f"{addr}/48", strict=False))
    except ValueError:
        return ip


def _hash_value(value: str, purpose: str) -> str:
    if not value:
        return ""
    salt = required_setting("ROSTER_1971_HASH_SALT")
    return hashlib.sha256(f"{salt}:{purpose}:{value}".encode()).hexdigest()


def _strip_private_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_private_fields(v)
            for k, v in obj.items()
            if k.lower() not in PRIVATE_FIELDS
        }
    if isinstance(obj, list):
        return [_strip_private_fields(item) for item in obj]
    return obj


def _extract_pow_fields(payload: RosterSubmissionRequest) -> dict[str, Any]:
    nested = payload.pow or payload.challenge
    nonce = (nested.nonce if nested else None) or payload.pow_nonce or payload.nonce
    issued_at = (
        nested.issued_at
        if (nested and nested.issued_at is not None)
        else (payload.pow_issued_at if payload.pow_issued_at is not None else payload.issued_at)
    )
    difficulty = (
        nested.difficulty
        if (nested and nested.difficulty is not None)
        else (payload.pow_difficulty if payload.pow_difficulty is not None else payload.difficulty)
    )
    signature = (nested.signature if nested else None) or payload.pow_signature or payload.signature
    solution = (
        nested.solution
        if (nested and nested.solution is not None)
        else (payload.pow_solution if payload.pow_solution is not None else payload.solution)
    )
    return {
        "nonce": nonce,
        "issued_at": issued_at,
        "difficulty": difficulty,
        "signature": signature,
        "solution": None if solution is None else str(solution),
    }


def _normalize_bool_result(
    res: Any,
    *,
    ok_keys: tuple[str, ...] = ("ok", "valid", "allowed"),
    fail_keys: tuple[str, ...] = (),
) -> tuple[bool, dict[str, Any]]:
    if isinstance(res, bool):
        return res, {}
    if isinstance(res, tuple):
        ok = bool(res[0])
        meta: dict[str, Any] = {}
        if len(res) > 1:
            if isinstance(res[1], dict):
                meta.update(res[1])
            elif isinstance(res[1], (int, float)) and not isinstance(res[1], bool):
                meta["retry_after"] = int(res[1])
            elif res[1] is not None:
                meta["reason"] = str(res[1])
        if len(res) > 2 and res[2] is not None:
            meta["reason"] = str(res[2])
        return ok, meta
    if isinstance(res, dict):
        for key in ok_keys:
            if key in res:
                return bool(res[key]), res
        for key in fail_keys:
            if key in res:
                return not bool(res[key]), res
        return True, res
    return bool(res), {}


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r["name"]) for r in rows}


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if isinstance(raw, (list, dict)):
        return raw
    if not raw or not isinstance(raw, str):
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _persist_submission(
    conn: sqlite3.Connection,
    *,
    submission_id: str,
    cleaned: dict[str, Any],
    settlement: dict[str, Any],
    verification: dict[str, Any],
    ip_hash: str,
    subnet_hash: str,
    contact_hash: str,
    phone_hash: str = "",
    verification_method: str = "unverified",
    custodian_org: str = "",
    recruitment_channel: str = DEFAULT_RECRUITMENT_CHANNEL,
    submitted_on_behalf_of: str = "",
    elder_relationship: str = "",
    blinded_sentinel_mode: bool = False,
    perpetrator_note: str = "",
    perpetrator_names: list[str] | None = None,
    takedown_token_hash: str = "",
    moderation_status: str = "pending_review",
) -> int:
    """Persist verified submission and named martyrs atomically in SQLite."""
    sub_cols = _table_columns(conn, "submissions")
    pk_col = "submission_id" if "submission_id" in sub_cols else "id"

    existing = conn.execute(
        f"SELECT 1 FROM submissions WHERE {pk_col} = ?",
        (submission_id,),
    ).fetchone()

    district = str(settlement.get("district") or cleaned.get("district") or "")
    upazila = str(settlement.get("upazila") or cleaned.get("upazila") or "")
    narrative_bn = str(cleaned.get("narrative_bn") or "")
    narrative_en = str(cleaned.get("narrative_en") or "")
    narrative_hash = hashlib.sha256(
        f"{narrative_bn.strip()}|{narrative_en.strip()}".encode()
    ).hexdigest()

    verdict_tier = str(verification["verdict_tier"])
    verdict_label_bn = str(verification["verdict_label_bn"])
    checks_json = json.dumps(verification["checks"], ensure_ascii=False)
    flags_json = json.dumps(verification["flags"], ensure_ascii=False)
    sites_json = json.dumps(verification["corroborated_nearby_sites"], ensure_ascii=False)
    urls_json = json.dumps(cleaned.get("source_urls") or [], ensure_ascii=False)
    perp_names_json = json.dumps(perpetrator_names or [], ensure_ascii=False)

    candidate_row: dict[str, Any] = {
        "submission_id": submission_id,
        "id": submission_id,
        "settlement_id": str(cleaned["settlement_id"]),
        "settlement_name_bn": str(settlement.get("name_bn") or ""),
        "settlement_name_en": str(settlement.get("name_en") or ""),
        "district": district,
        "district_en": district,
        "upazila": upazila,
        "report_type": str(cleaned["report_type"]),
        "incident_date": str(cleaned.get("incident_date") or ""),
        "date_1971": str(cleaned.get("incident_date") or ""),
        "narrative_bn": narrative_bn,
        "narrative": narrative_bn,
        "narrative_en": narrative_en,
        "narrative_hash": narrative_hash,
        "estimated_killed": cleaned.get("estimated_killed"),
        "source_urls_json": urls_json,
        "source_urls": urls_json,
        "source_citation_bn": str(cleaned.get("source_citation_bn") or ""),
        "submitter_relation": str(cleaned.get("submitter_relation") or ""),
        "submitted_on_behalf_of": submitted_on_behalf_of,
        "elder_relationship": elder_relationship,
        "blinded_sentinel_mode": 1 if blinded_sentinel_mode else 0,
        "perpetrator_note": perpetrator_note,
        "perpetrator_names_json": perp_names_json,
        "takedown_token_hash": takedown_token_hash,
        "ip_hash": ip_hash,
        "subnet_hash": subnet_hash,
        "contact_hash": contact_hash,
        "phone_hash": phone_hash,
        "verification_method": verification_method,
        "custodian_org": custodian_org,
        "recruitment_channel": recruitment_channel,
        "ai_score": float(verification["ai_score"]),
        "score": float(verification["ai_score"]),
        "verdict_tier": verdict_tier,
        "tier": verdict_tier,
        "verdict_label_bn": verdict_label_bn,
        "checks_json": checks_json,
        "checks": checks_json,
        "flags_json": flags_json,
        "flags": flags_json,
        "corroborated_sites_json": sites_json,
        "corroborated_nearby_sites": sites_json,
        "moderation_status": moderation_status,
    }

    if not existing:
        insert_cols = [c for c in candidate_row if c in sub_cols]
        # Avoid writing both `id` and `submission_id` if `id` is an integer autoincrement PK
        if "submission_id" in insert_cols and "id" in insert_cols:
            insert_cols.remove("id")
        placeholders = ", ".join("?" for _ in insert_cols)
        col_list = ", ".join(insert_cols)
        conn.execute(
            f"INSERT INTO submissions ({col_list}) VALUES ({placeholders})",
            [candidate_row[c] for c in insert_cols],
        )

    victims = cleaned.get("named_victims") or []
    recorded_victims = 0
    victim_cols = _table_columns(conn, "named_victims")
    if victims and victim_cols:
        existing_v = conn.execute(
            "SELECT COUNT(*) FROM named_victims WHERE submission_id = ?",
            (submission_id,),
        ).fetchone()[0]
        if existing_v == 0:
            for v in victims:
                v_dict = v if isinstance(v, dict) else v.model_dump()
                name_bn = str(v_dict.get("name_bn") or "").strip()
                if not name_bn:
                    continue
                v_row: dict[str, Any] = {
                    "submission_id": submission_id,
                    "settlement_id": str(cleaned["settlement_id"]),
                    "district": district,
                    "name_bn": name_bn,
                    "victim_name_bn": name_bn,
                    "name_en": str(v_dict.get("name_en") or "").strip(),
                    "victim_name_en": str(v_dict.get("name_en") or "").strip(),
                    "age_1971": v_dict.get("age_1971"),
                    "occupation_bn": str(v_dict.get("occupation_bn") or "").strip(),
                    "relation_bn": str(v_dict.get("relation_bn") or "").strip(),
                    "fate_bn": str(v_dict.get("fate_bn") or "শহীদ").strip(),
                    "date_1971": str(v_dict.get("date_1971") or cleaned.get("incident_date") or ""),
                }
                v_insert_cols = [c for c in v_row if c in victim_cols and c != "id"]
                placeholders = ", ".join("?" for _ in v_insert_cols)
                col_list = ", ".join(v_insert_cols)
                conn.execute(
                    f"INSERT INTO named_victims ({col_list}) VALUES ({placeholders})",
                    [v_row[c] for c in v_insert_cols],
                )
                recorded_victims += 1
        else:
            recorded_victims = int(existing_v)

    conn.commit()
    return recorded_victims


def _row_value(row: sqlite3.Row, *keys: str, default: Any = None) -> Any:
    available = set(row.keys())
    for k in keys:
        if k in available and row[k] is not None:
            return row[k]
    return default


def _query_live_counts(conn: sqlite3.Connection) -> dict[str, Any]:
    sub_cols = _table_columns(conn, "submissions")
    tier_col = "verdict_tier" if "verdict_tier" in sub_cols else "tier"
    dist_col = "district" if "district" in sub_cols else "district_en"

    by_tier = {tier: 0 for tier in TIER_ORDER}
    for row in conn.execute(
        f"SELECT {tier_col} AS tier, COUNT(*) AS cnt FROM submissions GROUP BY {tier_col}"
    ).fetchall():
        tier = str(row["tier"] or "TIER_3_UNCORROBORATED_PENDING")
        by_tier[tier] = int(row["cnt"])

    by_status: dict[str, int] = {
        "pending_review": 0,
        "queued_cgnat_review": 0,
        "approved": 0,
        "rejected": 0,
        "suppressed": 0,
    }
    has_mod_status = "moderation_status" in sub_cols
    if has_mod_status:
        for row in conn.execute(
            "SELECT moderation_status, COUNT(*) AS cnt FROM submissions GROUP BY moderation_status"
        ).fetchall():
            st = str(row["moderation_status"] or "pending_review")
            by_status[st] = int(row["cnt"])

    active_mod_clause = (
        "COALESCE(moderation_status, 'pending_review') NOT IN ('suppressed', 'rejected')"
        if has_mod_status
        else "1=1"
    )
    active_mod_join_clause = (
        "COALESCE(s.moderation_status, 'pending_review') NOT IN ('suppressed', 'rejected')"
        if has_mod_status
        else "1=1"
    )

    district_counts: dict[str, dict[str, int]] = {}
    for row in conn.execute(
        f"""
        SELECT {dist_col} AS dist,
               COUNT(*) AS total_cnt,
               SUM(CASE WHEN {tier_col} != 'TIER_5_FLAGGED_REJECTED' AND {active_mod_clause} THEN 1 ELSE 0 END) AS active_cnt,
               SUM(CASE WHEN {tier_col} != 'TIER_5_FLAGGED_REJECTED'
                        AND {active_mod_clause}
                        AND ({tier_col} = 'TIER_4_CONFIRMED_ZERO'
                             OR report_type = 'CONFIRMED_NO_KILLINGS_1971') THEN 1 ELSE 0 END) AS zero_cnt
        FROM submissions
        GROUP BY {dist_col}
        """
    ).fetchall():
        d_key = str(row["dist"] or "").strip().lower()
        if d_key:
            district_counts[d_key] = {
                "submissions_total": int(row["total_cnt"] or 0),
                "submissions_active": int(row["active_cnt"] or 0),
                "confirmed_zero": int(row["zero_cnt"] or 0),
            }

    villages_active = int(
        conn.execute(
            f"""
            SELECT COUNT(DISTINCT settlement_id) FROM submissions
            WHERE {tier_col} != 'TIER_5_FLAGGED_REJECTED'
              AND {active_mod_clause}
            """
        ).fetchone()[0]
    )
    villages_zero = int(
        conn.execute(
            f"""
            SELECT COUNT(DISTINCT settlement_id) FROM submissions
            WHERE {tier_col} != 'TIER_5_FLAGGED_REJECTED'
              AND {active_mod_clause}
              AND ({tier_col} = 'TIER_4_CONFIRMED_ZERO'
                   OR report_type = 'CONFIRMED_NO_KILLINGS_1971')
            """
        ).fetchone()[0]
    )

    pk_col = "submission_id" if "submission_id" in sub_cols else "id"
    named_martyrs_active = int(
        conn.execute(
            f"""
            SELECT COUNT(*) FROM named_victims v
            LEFT JOIN submissions s ON s.{pk_col} = v.submission_id
            WHERE COALESCE(s.{tier_col}, '') != 'TIER_5_FLAGGED_REJECTED'
              AND {active_mod_join_clause}
            """
        ).fetchone()[0]
    )
    named_martyrs_by_district: dict[str, int] = {}
    v_cols = _table_columns(conn, "named_victims")
    if "district" in v_cols:
        for row in conn.execute(
            f"""
            SELECT v.district AS dist, COUNT(*) AS cnt
            FROM named_victims v
            LEFT JOIN submissions s ON s.{pk_col} = v.submission_id
            WHERE COALESCE(s.{tier_col}, '') != 'TIER_5_FLAGGED_REJECTED'
              AND {active_mod_join_clause}
            GROUP BY v.district
            """
        ).fetchall():
            d_key = str(row["dist"] or "").strip().lower()
            if d_key:
                named_martyrs_by_district[d_key] = int(row["cnt"])

    total_all = sum(by_tier.values())
    total_active = int(
        conn.execute(
            f"""
            SELECT COUNT(*) FROM submissions
            WHERE {tier_col} != 'TIER_5_FLAGGED_REJECTED'
              AND {active_mod_clause}
            """
        ).fetchone()[0]
    )
    return {
        "total_submissions": total_all,
        "active_submissions": total_active,
        "submissions_by_tier": by_tier,
        "submissions_by_status": by_status,
        "villages_with_submissions": villages_active,
        "confirmed_zero_villages": villages_zero,
        "named_martyrs_count": named_martyrs_active,
        "district_counts": district_counts,
        "named_martyrs_by_district": named_martyrs_by_district,
    }


# ── Human & Active-Identity Verification Endpoints ──────────────


@router.get("/auth/config")
@limiter.limit("60/minute")
def get_auth_config(request: Request) -> JSONResponse:
    """Return safe public metadata for human & active-identity verification."""
    return JSONResponse(
        content=get_public_auth_config(),
        headers={"Cache-Control": "no-store"},
    )


@router.post("/auth/request-otp")
@limiter.limit("20/minute")
def post_auth_request_otp(request: Request, payload: AuthOtpRequest) -> JSONResponse:
    """Request a 6-digit single-use Email OTP (Turnstile-verified when configured)."""
    client_ip = _extract_client_ip(request)
    ts_res = verify_turnstile_token(payload.turnstile_token, client_ip)
    if not ts_res.get("verified"):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "TURNSTILE_VERIFICATION_FAILED",
                "error_codes": ts_res.get("error_codes", []),
                "message_bn": "মানব যাচাই সম্পূর্ণ হয়নি, অনুগ্রহ করে পুনরায় চেষ্টা করুন।",
                "message_en": "Human verification failed. Please retry.",
            },
        )

    res = request_email_otp(_get_identity_db_path(), payload.email, client_ip)
    if not res.get("ok"):
        err = str(res.get("error") or "OTP_REQUEST_FAILED")
        if err.startswith("RATE_LIMITED"):
            retry_after = int(res.get("retry_after") or 900)
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
                content={"detail": res},
            )
        if err in ("INVALID_EMAIL", "DISPOSABLE_EMAIL"):
            raise HTTPException(status_code=422, detail=res)
        raise HTTPException(status_code=502, detail=res)

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content=res,
    )


@router.post("/auth/verify-otp")
@limiter.limit("30/minute")
def post_auth_verify_otp(request: Request, payload: AuthVerifyOtpRequest) -> JSONResponse:
    """Verify a 6-digit Email OTP and return a signed 60-minute identity token."""
    res = verify_email_otp(_get_identity_db_path(), payload.email, payload.code)
    if not res.get("verified"):
        err = str(res.get("error") or "OTP_INVALID")
        status_code = 429 if err == "OTP_LOCKED" else 400
        raise HTTPException(status_code=status_code, detail=res)

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content={
            "verified": True,
            "identity_token": res["identity_token"],
            "contact_hash": res["contact_hash"],
            "verification_method": res["verification_method"],
            "masked_email": res.get("masked_email", ""),
            "expires_in_sec": res.get("expires_in_sec", 3600),
        },
    )


@router.post("/auth/verify-google")
@limiter.limit("30/minute")
def post_auth_verify_google(request: Request, payload: AuthVerifyGoogleRequest) -> JSONResponse:
    """Verify a Google Identity ID token and return a signed identity token."""
    res = verify_google_id_token(payload.id_token)
    if not res.get("verified"):
        raise HTTPException(status_code=400, detail=res)

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content={
            "verified": True,
            "identity_token": res["identity_token"],
            "contact_hash": res["contact_hash"],
            "verification_method": res["verification_method"],
            "masked_email": res.get("masked_email", ""),
            "display_name": res.get("display_name", ""),
        },
    )


@router.post("/auth/verify-partner")
@limiter.limit("30/minute")
def post_auth_verify_partner(request: Request, payload: AuthVerifyPartnerRequest) -> JSONResponse:
    """Verify a partner/custodian organization code and return a signed identity token."""
    res = verify_partner_code(_get_identity_db_path(), payload.partner_code)
    if res is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "PARTNER_CODE_INVALID",
                "message_bn": "প্রদত্ত সংস্থা কোডটি সঠিক নয় বা সক্রিয় নেই।",
                "message_en": "Invalid or inactive partner custodian code.",
            },
        )

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content={
            "verified": True,
            "identity_token": res["identity_token"],
            "custodian_org": res["custodian_org"],
            "org_type": res.get("org_type", "partner"),
            "contact_hash": res["contact_hash"],
            "verification_method": res["verification_method"],
        },
    )


# ── Endpoints ────────────────────────────────────────────────────


@router.get("/challenge")
@limiter.limit("30/minute")
def get_challenge(request: Request) -> JSONResponse:
    """Issue a signed, single-use Proof-of-Work challenge for submission anti-spam."""
    client_ip = _extract_client_ip(request)
    with _roster_db() as (conn, db_path):
        challenge = _call_guard(
            issue_challenge,
            client_ip=client_ip,
            ip_hash=_hash_value(client_ip, "ip"),
            conn=conn,
            db_path=db_path,
        )
    if not isinstance(challenge, dict):
        raise HTTPException(status_code=500, detail="Challenge service returned invalid payload.")

    body = {
        "nonce": challenge["nonce"],
        "issued_at": challenge["issued_at"],
        "difficulty": int(challenge["difficulty"]),
        "signature": challenge["signature"],
        "min_dwell_sec": int(challenge.get("min_dwell_sec", 6)),
        "algorithm": str(challenge.get("algorithm", "sha256")),
    }
    return JSONResponse(content=body, headers={"Cache-Control": "no-store"})


@router.get("/summary")
@limiter.limit("60/minute")
def get_summary(request: Request) -> dict[str, Any]:
    """Return national + 64-district coverage across all 104,820 settlements and live roster totals."""
    try:
        frame = _load_sampling_frame(str(_get_data_dir()))
    except FileNotFoundError as exc:
        logger.error("1971 sampling frame unavailable: %s", exc)
        raise HTTPException(status_code=503, detail="1971 village sampling frame unavailable.") from exc

    with _roster_db() as (conn, _db_path):
        live = _query_live_counts(conn)

    district_rows: list[dict[str, Any]] = []
    for d in frame.get("districts", []):
        name_key = str(d.get("district") or "").strip().lower()
        slug_key = str(d.get("slug") or "").strip().lower()
        d_live = live["district_counts"].get(name_key) or live["district_counts"].get(slug_key) or {}
        martyrs_live = (
            live["named_martyrs_by_district"].get(name_key)
            or live["named_martyrs_by_district"].get(slug_key)
            or 0
        )
        district_rows.append(
            {
                **d,
                "submissions_active": int(d_live.get("submissions_active", 0)),
                "submissions_total": int(d_live.get("submissions_total", 0)),
                "confirmed_zero_reports": int(d_live.get("confirmed_zero", 0)),
                "named_martyrs_count": int(martyrs_live),
            }
        )

    return {
        "generated_on": frame.get("generated_on"),
        "national_totals": frame.get("national_totals", {}),
        "live_submissions": {
            "total": live["total_submissions"],
            "active_non_rejected": live["active_submissions"],
            "by_tier": live["submissions_by_tier"],
            "by_moderation_status": live["submissions_by_status"],
            "villages_with_submissions": live["villages_with_submissions"],
            "confirmed_zero_villages": live["confirmed_zero_villages"],
            "named_martyrs_count": live["named_martyrs_count"],
        },
        "districts": district_rows,
        "tier_labels_bn": TIER_LABELS_BN,
        "quarantine_note_bn": QUARANTINE_NOTE_BN,
        "quarantine_note_en": QUARANTINE_NOTE_EN,
    }


@router.get("/search")
@limiter.limit("60/minute")
def search_roster_settlements(
    request: Request,
    q: str = Query(default="", max_length=120),
    district: str | None = Query(default=None, max_length=80),
    settlement_type: str | None = Query(default=None, max_length=20),
    status: str | None = Query(default=None, max_length=20),
    limit: int = Query(default=25, ge=1, le=100),
) -> dict[str, Any]:
    """Search Bangla (name_bn) and English (name_en) settlements across all 64 district shards."""
    raw = _call_guard(
        search_settlements,
        q=q.strip(),
        query=q.strip(),
        district=district.strip() if district else None,
        settlement_type=settlement_type.strip() if settlement_type else None,
        status=status.strip() if status else None,
        limit=limit,
        data_dir=str(_get_data_dir()),
    )

    if isinstance(raw, dict):
        items = raw.get("results") or raw.get("items") or []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []

    capped = list(items)[:limit]
    return {
        "query": q.strip(),
        "filters": {
            "district": district,
            "settlement_type": settlement_type,
            "status": status,
        },
        "count": len(capped),
        "limit": limit,
        "results": capped,
    }


@router.post("/submit", status_code=201)
@limiter.limit("30/minute")
def submit_roster_report(request: Request, payload: RosterSubmissionRequest) -> JSONResponse:
    """Accept a 1971 village/ward citizen report after enforcing all 7 security & AI layers."""
    # ── Layer 1: Honeypot check -> HTTP 422 ───────────────────────
    for hp_name in HONEYPOT_FIELDS:
        hp_val = getattr(payload, hp_name, "")
        if isinstance(hp_val, str) and hp_val.strip():
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "HONEYPOT_TRIGGERED",
                    "message_bn": "অবৈধ ফর্ম অনুরোধ গ্রহণ করা হয়নি।",
                    "message_en": "Submission rejected by anti-bot validation.",
                },
            )

    client_ip = _extract_client_ip(request)
    ip_hash = _hash_value(client_ip, "ip")
    subnet_hash = _hash_value(_subnet_prefix(client_ip), "subnet")
    legacy_contact_hash = _hash_value((payload.submitter_contact or "").strip().lower(), "contact")

    identity = _resolve_submission_identity(
        client_ip=client_ip,
        identity_db_path=_get_identity_db_path(),
        turnstile_token=payload.turnstile_token,
        identity_token=payload.identity_token,
        google_id_token=payload.google_id_token,
        partner_code=payload.partner_code,
        submitter_phone_bd=payload.submitter_phone_bd,
        fallback_contact_hash=legacy_contact_hash,
    )
    contact_hash = identity["contact_hash"]
    phone_hash = identity["phone_hash"]
    verification_method = identity["verification_method"]
    custodian_org = identity["custodian_org"]
    daily_target_key = f"village:{payload.settlement_id.strip().lower()}"
    try:
        check_daily_submission_quota(
            _get_identity_db_path(),
            client_ip=client_ip,
            verification_method=verification_method,
            contact_hash=contact_hash,
            target_key=daily_target_key,
        )
    except DailySubmissionQuotaError as exc:
        _raise_daily_quota_429(exc)

    with _roster_db() as (conn, db_path):
        # ── Layer 2: Signed PoW challenge + replay + dwell-time check -> HTTP 400 / 429 ──
        pow_fields = _extract_pow_fields(payload)
        missing_pow = [
            k for k in ("nonce", "issued_at", "difficulty", "signature", "solution")
            if pow_fields[k] in (None, "")
        ]
        if missing_pow:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "POW_MISSING",
                    "missing_fields": missing_pow,
                    "message_bn": "নিরাপত্তা যাচাই (PoW) তথ্য অসম্পূর্ণ। অনুগ্রহ করে ফর্মটি পুনরায় জমা দিন।",
                    "message_en": "Missing Proof-of-Work challenge fields.",
                },
            )

        pow_raw = _call_guard(
            verify_challenge,
            nonce=pow_fields["nonce"],
            issued_at=pow_fields["issued_at"],
            difficulty=int(pow_fields["difficulty"]),
            signature=pow_fields["signature"],
            solution=pow_fields["solution"],
            pow_solution=pow_fields["solution"],
            challenge=pow_fields,
            payload=pow_fields,
            client_ip=client_ip,
            ip_hash=ip_hash,
            conn=conn,
            db_path=db_path,
        )
        pow_ok, pow_meta = _normalize_bool_result(pow_raw)
        if not pow_ok:
            reason = str(pow_meta.get("reason") or pow_meta.get("error") or "Invalid PoW challenge.")
            code = str(pow_meta.get("code") or pow_meta.get("error") or "").lower()
            reason_lower = f"{code} {reason}".lower()

            if any(tok in reason_lower for tok in ("dwell", "too_fast", "too fast", "min_dwell")):
                retry_after = max(1, int(pow_meta.get("retry_after") or pow_meta.get("min_dwell_sec") or 6))
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "detail": {
                            "error": "POW_DWELL_TOO_FAST",
                            "reason": reason,
                            "retry_after": retry_after,
                            "message_bn": "ফর্মটি অত্যন্ত দ্রুত জমা দেওয়া হয়েছে। অনুগ্রহ করে কয়েক সেকেন্ড পর আবার চেষ্টা করুন।",
                            "message_en": "Submission arrived faster than the minimum human dwell time.",
                        }
                    },
                )
            if any(tok in reason_lower for tok in ("replay", "already_used", "already used", "used")):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "POW_REPLAYED",
                        "reason": reason,
                        "message_bn": "এই নিরাপত্তা টোকেনটি ইতিমধ্যে ব্যবহৃত হয়েছে। নতুন চ্যালেঞ্জ নিন।",
                        "message_en": "Proof-of-Work challenge nonce has already been used.",
                    },
                )
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "POW_INVALID",
                    "reason": reason,
                    "message_bn": "নিরাপত্তা চ্যালেঞ্জ (PoW) যাচাই ব্যর্থ হয়েছে।",
                    "message_en": "Invalid or expired Proof-of-Work challenge solution.",
                },
            )

        # Commit consumed PoW nonce immediately so failed downstream checks cannot allow replay.
        conn.commit()

        # ── Layer 3: Persistent IP subnet + per-village flood + global daily circuit-breaker -> HTTP 429 or CGNAT 202 ──
        soft_queue_active = _is_cgnat_soft_queue_enabled(request)
        device_token = (request.headers.get("x-device-token") or "").strip() or None
        rl_raw = _call_guard(
            check_rate_limits,
            positional=(client_ip, payload.settlement_id),
            client_ip=client_ip,
            ip=client_ip,
            ip_hash=ip_hash,
            subnet_hash=subnet_hash,
            settlement_id=payload.settlement_id,
            village_id=payload.settlement_id,
            soft_queue=soft_queue_active,
            device_token=device_token,
            conn=conn,
            db_path=db_path,
        )
        rl_allowed, rl_meta = _normalize_bool_result(rl_raw)
        cgnat_soft_queued = bool(rl_allowed and rl_meta.get("queued_for_review"))
        if not rl_allowed:
            retry_after = max(1, int(rl_meta.get("retry_after") or rl_meta.get("retry_after_sec") or 3600))
            limit_type = str(rl_meta.get("limit_type") or rl_meta.get("code") or "RATE_LIMIT")
            reason = str(rl_meta.get("reason") or "Rate limit exceeded.")
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={
                    "detail": {
                        "error": "RATE_LIMIT_EXCEEDED",
                        "limit_type": limit_type,
                        "reason": reason,
                        "retry_after": retry_after,
                        "message_bn": "সীমার অতিরিক্ত অনুরোধ পাঠানো হয়েছে। অনুগ্রহ করে কিছু সময় পর আবার চেষ্টা করুন।",
                        "message_en": "Rate limit exceeded. Please wait before submitting again.",
                    }
                },
            )

        # ── Layer 4: Sanitization + URL allowlist + PII scrubbing -> HTTP 422 ──
        settlement = _call_guard(
            load_settlement_by_id,
            positional=(payload.settlement_id,),
            settlement_id=payload.settlement_id,
            data_dir=str(_get_data_dir()),
        )
        if not settlement:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "SETTLEMENT_NOT_FOUND",
                    "settlement_id": payload.settlement_id,
                    "message_bn": "নির্বাচিত গ্রাম বা মহল্লাটি তালিকায় পাওয়া যায়নি।",
                    "message_en": "Settlement ID was not found in the 104,820-settlement register.",
                },
            )

        raw_rt = str(payload.report_type or "").strip().upper()
        rt_norm_map = {
            "MASSACRE_OR_KILLING": "KILLING_OR_MASSACRE",
            "KILLING_INCIDENT": "KILLING_OR_MASSACRE",
            "KILLING_OR_MASSACRE": "KILLING_OR_MASSACRE",
            "BODDHOBHUMI_SITE": "BODDHOBHUMI_SITE",
            "MASS_GRAVE": "MASS_GRAVE",
            "NAMED_MARTYR": "MARTYR_NAME_RECORD",
            "NAMED_MARTYRS": "MARTYR_NAME_RECORD",
            "NAMED_VICTIM_ROSTER": "MARTYR_NAME_RECORD",
            "MARTYR_NAME_RECORD": "MARTYR_NAME_RECORD",
            "TORTURE_CAMP": "TORTURE_CAMP",
            "MEMORIAL_OR_PLAQUE": "MEMORIAL_OR_PLAQUE",
            "CONFIRMED_NO_KILLINGS_1971": "CONFIRMED_NO_KILLINGS_1971",
            "ARCHIVAL_CORRECTION": "MEMORIAL_OR_PLAQUE",
            "CORRECTION_OR_ADDENDUM": "CORRECTION_OR_ADDENDUM",
            "CORRECTION_REQUEST": "CORRECTION_OR_ADDENDUM",
            "UNSURE_NEEDS_ARCHIVE_CHECK": "CORRECTION_OR_ADDENDUM",
        }
        guard_rt = rt_norm_map.get(raw_rt, "KILLING_OR_MASSACRE")
        submitted_on_behalf_of = _clean_plain_text(payload.submitted_on_behalf_of, 160)
        elder_relationship = _clean_plain_text(payload.elder_relationship, 120)
        blinded_sentinel_mode = bool(payload.blinded_sentinel_mode)
        sealed_perpetrator_note = _clean_plain_text(payload.perpetrator_note, 2000)
        sealed_perpetrator_names = [
            n for n in (_clean_plain_text(item, 160) for item in payload.perpetrator_names) if n
        ]
        summary_text = (payload.narrative_bn or payload.narrative_en or "").strip()
        est_k = int(payload.estimated_killed or 0)
        raw_submission = {
            "settlement_id": payload.settlement_id,
            "village_id": payload.settlement_id,
            "district": payload.district or settlement.get("district") or "",
            "upazila": payload.upazila or settlement.get("upazila") or "",
            "report_type": guard_rt,
            "incident_date": payload.incident_date,
            "incident_date_1971": payload.incident_date,
            "event_date": payload.incident_date,
            "event_date_1971": payload.incident_date or "",
            "narrative_bn": payload.narrative_bn,
            "narrative_en": payload.narrative_en,
            "summary": summary_text,
            "event_summary": summary_text,
            "estimated_killed": est_k,
            "deaths_min": est_k,
            "deaths_max": est_k,
            "named_victims": [v.model_dump() for v in payload.named_victims],
            "source_urls": list(payload.source_urls),
            "source_url": payload.source_urls[0] if payload.source_urls else "",
            "source_citation_bn": payload.source_citation_bn,
            "source_citation": payload.source_citation_bn,
            "submitter_relation": payload.submitter_relation,
            "submitter_contact": payload.submitter_contact,
        }

        try:
            san_raw = _call_guard(
                sanitize_submission,
                positional=(raw_submission,),
                payload=raw_submission,
                submission=raw_submission,
                data=raw_submission,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "SANITIZATION_FAILED",
                    "errors": [str(exc)],
                    "message_bn": "তথ্যের বিন্যাস বা উৎস-লিঙ্ক গ্রহণযোগ্য নয়।",
                    "message_en": str(exc),
                },
            ) from exc

        if isinstance(san_raw, tuple):
            san_ok = bool(san_raw[0])
            cleaned = san_raw[1] if len(san_raw) > 1 and isinstance(san_raw[1], dict) else raw_submission
            san_errors = san_raw[2] if len(san_raw) > 2 else []
        elif isinstance(san_raw, dict):
            if "ok" in san_raw or "valid" in san_raw:
                san_ok = bool(san_raw.get("ok", san_raw.get("valid", True)))
                cleaned = san_raw.get("cleaned") or san_raw.get("sanitized") or san_raw.get("data") or raw_submission
                san_errors = san_raw.get("errors") or []
            else:
                san_ok = True
                cleaned = san_raw
                san_errors = []
        else:
            san_ok = False
            cleaned = raw_submission
            san_errors = ["Invalid sanitizer output."]

        if not san_ok or san_errors:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "SANITIZATION_FAILED",
                    "errors": san_errors if isinstance(san_errors, list) else [str(san_errors)],
                    "message_bn": "প্রতিবেদনের তথ্য বা উৎস-লিঙ্ক নিরাপত্তা নীতিমালা পূরণ করেনি।",
                    "message_en": "Submission failed sanitization, URL allowlist, or schema checks.",
                },
            )

        cleaned = dict(cleaned)
        cleaned.setdefault("settlement_id", payload.settlement_id)
        cleaned.setdefault("district", settlement.get("district") or payload.district or "")
        cleaned.setdefault("upazila", settlement.get("upazila") or payload.upazila or "")
        cleaned.setdefault("report_type", payload.report_type)
        cleaned.setdefault("named_victims", [v.model_dump() for v in payload.named_victims])
        cleaned.setdefault("source_urls", list(payload.source_urls))
        cleaned.pop("submitter_contact", None)
        cleaned.pop("submitter_email", None)
        cleaned.pop("submitter_phone", None)
        cleaned.pop("perpetrator_note", None)
        cleaned.pop("perpetrator_names", None)

        # Compute guard's canonical daily-salted subnet hash once BEFORE Layer 5 so
        # brigade detection, Stage-E witness independence, and rate logging stay identical.
        guard_subnet_hash = hash_ip_subnet(client_ip, db_path=db_path)

        # ── Layer 5: Exact duplicate & 3-gram Jaccard brigading detector -> HTTP 409 ──
        dup_summary = (
            cleaned.get("summary_text")
            or cleaned.get("summary")
            or cleaned.get("narrative_bn")
            or cleaned.get("narrative_en")
            or ""
        )
        dup_raw = _call_guard(
            check_duplicate_or_brigade,
            village_id=cleaned.get("village_id") or cleaned["settlement_id"],
            report_type=cleaned.get("report_type", ""),
            summary_text=dup_summary,
            subnet_hash=guard_subnet_hash,
            conn=conn,
            db_path=db_path,
        )
        if isinstance(dup_raw, dict):
            is_blocked = bool(
                dup_raw.get("is_duplicate")
                or dup_raw.get("is_brigade")
                or dup_raw.get("blocked")
                or dup_raw.get("duplicate")
                or (dup_raw.get("ok") is False)
            )
            dup_meta = dup_raw
        elif isinstance(dup_raw, tuple):
            is_blocked = bool(dup_raw[0])
            dup_meta = dup_raw[1] if len(dup_raw) > 1 and isinstance(dup_raw[1], dict) else {
                "reason": str(dup_raw[1]) if len(dup_raw) > 1 else "Duplicate or brigading detected."
            }
        else:
            is_blocked = bool(dup_raw)
            dup_meta = {}

        if is_blocked:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "DUPLICATE_OR_BRIGADE",
                    "reason": str(dup_meta.get("reason") or "Duplicate or copy-paste brigading submission detected."),
                    "similarity": dup_meta.get("similarity"),
                    "message_bn": "এই প্রতিবেদনটির হুবহু বা প্রায় অভিন্ন অনুলিপি ইতিমধ্যে জমা দেওয়া হয়েছে।",
                    "message_en": "Duplicate or coordinated copy-paste submission rejected.",
                },
            )

        # ── Layer 6: 5-Stage $0 AI archival verification & SQLite persistence ──
        ai_raw = _call_guard(
            verify_1971_report,
            report=cleaned,
            submission=cleaned,
            payload=cleaned,
            settlement=settlement,
            subnet_hash=guard_subnet_hash,
            conn=conn,
            db_path=db_path,
            data_dir=str(_get_data_dir()),
        )
        if not isinstance(ai_raw, dict):
            raise HTTPException(status_code=500, detail="AI verification engine returned invalid result.")

        verdict_tier = str(
            ai_raw.get("verdict_tier")
            or ai_raw.get("tier")
            or (
                "TIER_4_CONFIRMED_ZERO"
                if cleaned.get("report_type") == "CONFIRMED_NO_KILLINGS_1971"
                else "TIER_3_UNCORROBORATED_PENDING"
            )
        )
        ai_score = float(ai_raw.get("ai_score", ai_raw.get("score", 0.0)))
        checks = ai_raw.get("checks") or []
        flags = list(ai_raw.get("flags") or [])
        nearby_sites = list(ai_raw.get("corroborated_nearby_sites") or ai_raw.get("nearby_sites") or [])

        # Route unsure / correction requests safely to editorial/archive pending review
        # unless hard-rejected by forensic or chronological checks.
        if raw_rt in ("CORRECTION_REQUEST", "UNSURE_NEEDS_ARCHIVE_CHECK"):
            if verdict_tier != "TIER_5_FLAGGED_REJECTED":
                verdict_tier = "TIER_3_NEEDS_HUMAN_REVIEW"
            if raw_rt not in flags:
                flags.append(raw_rt)

        is_review_type = raw_rt in ("CORRECTION_REQUEST", "UNSURE_NEEDS_ARCHIVE_CHECK")
        raw_label_bn = None if is_review_type else ai_raw.get("verdict_label_bn")
        raw_label_en = None if is_review_type else ai_raw.get("verdict_label_en")
        verdict_label_bn = str(
            raw_label_bn
            or TIER_LABELS_BN.get(verdict_tier, TIER_LABELS_BN["TIER_3_UNCORROBORATED_PENDING"])
        )
        verdict_label_en = str(
            raw_label_en
            or TIER_LABELS_EN.get(verdict_tier, TIER_LABELS_EN["TIER_3_UNCORROBORATED_PENDING"])
        )

        submission_id = str(ai_raw.get("submission_id") or f"SUB-1971-{secrets.token_hex(6).upper()}")
        takedown_reference_code = f"TD-1971-{secrets.token_urlsafe(18)}"
        takedown_token_hash = hashlib.sha256(takedown_reference_code.encode()).hexdigest()

        if cgnat_soft_queued and "QUEUED_CGNAT_REVIEW" not in flags:
            flags.append("QUEUED_CGNAT_REVIEW")

        persisted_moderation_status = (
            "queued_cgnat_review" if cgnat_soft_queued else "pending_review"
        )

        verification_record = {
            "ai_score": ai_score,
            "verdict_tier": verdict_tier,
            "verdict_label_bn": verdict_label_bn,
            "verdict_label_en": verdict_label_en,
            "checks": checks,
            "flags": flags,
            "corroborated_nearby_sites": nearby_sites,
        }

        recruitment_channel = normalize_recruitment_channel(payload.recruitment_channel)
        victims_recorded = _persist_submission(
            conn,
            submission_id=submission_id,
            cleaned=cleaned,
            settlement=settlement,
            verification=verification_record,
            ip_hash=ip_hash,
            subnet_hash=guard_subnet_hash,
            contact_hash=contact_hash,
            phone_hash=phone_hash,
            verification_method=verification_method,
            custodian_org=custodian_org,
            recruitment_channel=recruitment_channel,
            submitted_on_behalf_of=submitted_on_behalf_of,
            elder_relationship=elder_relationship,
            blinded_sentinel_mode=blinded_sentinel_mode,
            perpetrator_note=sealed_perpetrator_note,
            perpetrator_names=sealed_perpetrator_names,
            takedown_token_hash=takedown_token_hash,
            moderation_status=persisted_moderation_status,
        )

        try:
            record_daily_submission_quota(
                _get_identity_db_path(),
                client_ip=client_ip,
                verification_method=verification_method,
                contact_hash=contact_hash,
                target_key=f"village:{cleaned['settlement_id'].strip().lower()}",
                endpoint="submit",
                enforce=True,
            )
        except DailySubmissionQuotaError as exc:
            _raise_daily_quota_429(exc)

        if identity["has_verified_contact"] or payload.submitter_contact:
            legacy_email = (
                (payload.submitter_contact or "").strip()
                if not identity["email_raw"] and "@" in (payload.submitter_contact or "")
                else identity["email_raw"]
            )
            store_private_contact(
                db_path,
                submission_id,
                "submissions",
                email=legacy_email or None,
                phone_e164=identity["phone_e164"] or None,
                contact_hash=contact_hash,
                verification_method=verification_method,
                custodian_org=custodian_org,
            )

        # Record persistent rate-limit event + mirror fingerprint into guard's roster_submissions table
        # so multi-window IP/village rate limits and 3-gram Jaccard brigading enforcement survive restarts!
        try:
            now_epoch = round(float(os.environ.get("BDFACTS_TEST_NOW") or time.time()))
            record_rate_event(
                subnet_hash=guard_subnet_hash,
                village_id=cleaned["settlement_id"],
                status="pending_review",
                db_path=db_path,
            )
            norm_sum = normalize_for_fingerprint(dup_summary)
            c_sha = compute_submission_hash(
                cleaned["settlement_id"],
                cleaned["report_type"],
                norm_sum,
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO roster_submissions (
                    submission_id, village_id, district, upazila, report_type,
                    event_date_1971, deaths_min, deaths_max, martyr_names_json,
                    summary_text, normalized_summary, content_sha256,
                    source_url, source_citation, submitter_relation, subnet_hash,
                    verification_score, verification_tier, verification_flags_json,
                    corroborated_sites_json, moderation_status, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    submission_id,
                    cleaned["settlement_id"],
                    str(settlement.get("district") or cleaned.get("district") or ""),
                    str(settlement.get("upazila") or cleaned.get("upazila") or ""),
                    cleaned["report_type"],
                    str(cleaned.get("event_date_1971") or ""),
                    int(cleaned.get("deaths_min") or 0),
                    int(cleaned.get("deaths_max") or 0),
                    json.dumps(cleaned.get("named_victims") or [], ensure_ascii=False),
                    dup_summary,
                    norm_sum,
                    c_sha,
                    str(cleaned.get("source_url") or ""),
                    str(cleaned.get("source_citation") or ""),
                    str(cleaned.get("submitter_relation") or ""),
                    guard_subnet_hash,
                    round(ai_score),
                    verdict_tier,
                    json.dumps(flags, ensure_ascii=False),
                    json.dumps(nearby_sites, ensure_ascii=False),
                    "pending_review",
                    now_epoch,
                    now_epoch,
                ),
            )
            conn.commit()
        except sqlite3.Error as exc:
            logger.warning("Failed to mirror guard rate/brigade state: %s", exc)

        # Append-only forensic JSONL audit trail alongside SQLite DB (zero PII/IP)
        try:
            audit_path = Path(db_path).parent / "reckoning_1971_submissions_audit.jsonl"
            with audit_path.open("a", encoding="utf-8") as af:
                af.write(
                    json.dumps(
                        {
                            "submission_id": submission_id,
                            "village_id": cleaned["settlement_id"],
                            "district": str(settlement.get("district") or ""),
                            "report_type": cleaned["report_type"],
                            "verdict_tier": verdict_tier,
                            "ai_score": round(ai_score, 2),
                            "flags": flags,
                            "named_victims_recorded": victims_recorded,
                            "blinded_sentinel_mode": blinded_sentinel_mode,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except OSError:
            pass

    audit_entry = _append_audit_chain_entry(
        event_type="ROSTER_SUBMISSION_CGNAT_QUEUED" if cgnat_soft_queued else "ROSTER_SUBMISSION",
        record_id=submission_id,
        payload_obj={
            "record_source": "roster",
            "settlement_id": cleaned["settlement_id"],
            "district": str(settlement.get("district") or cleaned.get("district") or ""),
            "report_type": cleaned["report_type"],
            "verdict_tier": verdict_tier,
            "ai_score": round(ai_score, 2),
            "moderation_status": persisted_moderation_status,
            "queued_for_review": cgnat_soft_queued,
            "named_victims_recorded": victims_recorded,
            "verification_method": verification_method,
            "custodian_org": custodian_org,
            "recruitment_channel": recruitment_channel,
            "has_verified_contact": identity["has_verified_contact"],
            "turnstile_mode": identity["turnstile_mode"],
        },
    )

    # ── Layer 7: Return HTTP 201 (or 202 CGNAT soft-queue) with full BN + EN scorecard ──
    scorecard = _strip_private_fields(
        {
            "submission_id": submission_id,
            "settlement_id": cleaned["settlement_id"],
            "settlement_name_bn": str(settlement.get("name_bn") or ""),
            "settlement_name_en": str(settlement.get("name_en") or ""),
            "district": str(settlement.get("district") or cleaned.get("district") or ""),
            "upazila": str(settlement.get("upazila") or cleaned.get("upazila") or ""),
            "report_type": cleaned["report_type"],
            "ai_score": round(ai_score, 2),
            "verdict_tier": verdict_tier,
            "verdict_label_bn": verdict_label_bn,
            "verdict_label_en": verdict_label_en,
            "checks": checks,
            "flags": flags,
            "corroborated_nearby_sites": nearby_sites,
            "named_victims_recorded": victims_recorded,
            "submitted_on_behalf_of": submitted_on_behalf_of,
            "elder_relationship": elder_relationship,
            "blinded_sentinel_mode": blinded_sentinel_mode,
            "verification_method": verification_method,
            "custodian_org": custodian_org,
            "recruitment_channel": recruitment_channel,
            "takedown_reference_code": takedown_reference_code,
            "status": "QUEUED_CGNAT_REVIEW" if cgnat_soft_queued else persisted_moderation_status,
            "queued_for_review": cgnat_soft_queued,
            "queue_reason": "QUEUED_CGNAT_REVIEW" if cgnat_soft_queued else None,
            "moderation_status": persisted_moderation_status,
            "audit_seq": audit_entry["seq"],
            "audit_entry_hash": audit_entry["entry_hash"],
            "quarantine_note_bn": QUARANTINE_NOTE_BN,
            "quarantine_note_en": QUARANTINE_NOTE_EN,
        }
    )
    return JSONResponse(status_code=202 if cgnat_soft_queued else 201, content=scorecard)


def _fetch_public_submissions(
    conn: sqlite3.Connection,
    *,
    district: str | None = None,
    report_type: str | None = None,
    verdict_tier: str | None = None,
    settlement_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[dict[str, Any]]]:
    """Query strictly allowlisted public submission columns (zero PII/editor-sealed notes)."""
    sub_cols = _table_columns(conn, "submissions")
    pk_col = "submission_id" if "submission_id" in sub_cols else "id"
    tier_col = "verdict_tier" if "verdict_tier" in sub_cols else "tier"
    dist_col = "district" if "district" in sub_cols else "district_en"

    clauses: list[str] = []
    params: list[Any] = []

    if verdict_tier:
        clauses.append(f"{tier_col} = ?")
        params.append(verdict_tier.strip())
    else:
        clauses.append(f"{tier_col} != 'TIER_5_FLAGGED_REJECTED'")

    if "moderation_status" in sub_cols:
        clauses.append("COALESCE(moderation_status, 'pending_review') NOT IN ('suppressed', 'rejected')")

    if district:
        clauses.append(f"LOWER({dist_col}) = LOWER(?)")
        params.append(district.strip())
    if report_type:
        clauses.append("report_type = ?")
        params.append(report_type.strip())
    if settlement_id:
        clauses.append("settlement_id = ?")
        params.append(settlement_id.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    total = int(
        conn.execute(f"SELECT COUNT(*) FROM submissions {where_sql}", params).fetchone()[0]
    )

    # Allowlist public columns only — NEVER select ip_hash, subnet_hash, contact_hash,
    # perpetrator_note, perpetrator_names_json, or takedown_token_hash.
    public_candidates = [
        pk_col,
        "settlement_id",
        "settlement_name_bn",
        "settlement_name_en",
        dist_col,
        "upazila",
        "report_type",
        "incident_date",
        "date_1971",
        "narrative_bn",
        "narrative",
        "narrative_en",
        "estimated_killed",
        "source_urls_json",
        "source_urls",
        "source_citation_bn",
        "submitter_relation",
        "submitted_on_behalf_of",
        "elder_relationship",
        "blinded_sentinel_mode",
        "ai_score",
        "score",
        tier_col,
        "verdict_label_bn",
        "checks_json",
        "checks",
        "flags_json",
        "flags",
        "corroborated_sites_json",
        "corroborated_nearby_sites",
        "moderation_status",
        "created_at",
    ]
    selected_cols = list(dict.fromkeys(c for c in public_candidates if c in sub_cols))
    col_sql = ", ".join(selected_cols)
    order_col = "created_at" if "created_at" in sub_cols else pk_col
    rows = conn.execute(
        f"SELECT {col_sql} FROM submissions {where_sql} ORDER BY {order_col} DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()

    sub_ids = [str(r[pk_col]) for r in rows]
    victims_by_sub: dict[str, list[dict[str, Any]]] = {sid: [] for sid in sub_ids}
    if sub_ids:
        v_cols = _table_columns(conn, "named_victims")
        v_public = [
            c
            for c in (
                "submission_id",
                "name_bn",
                "victim_name_bn",
                "name_en",
                "victim_name_en",
                "age_1971",
                "occupation_bn",
                "relation_bn",
                "fate_bn",
                "date_1971",
            )
            if c in v_cols
        ]
        if v_public and "submission_id" in v_public:
            placeholders = ", ".join("?" for _ in sub_ids)
            v_rows = conn.execute(
                f"SELECT {', '.join(v_public)} FROM named_victims WHERE submission_id IN ({placeholders})",
                sub_ids,
            ).fetchall()
            for vr in v_rows:
                sid = str(vr["submission_id"])
                victims_by_sub.setdefault(sid, []).append(
                    {
                        "name_bn": _row_value(vr, "name_bn", "victim_name_bn", default=""),
                        "name_en": _row_value(vr, "name_en", "victim_name_en", default=""),
                        "age_1971": _row_value(vr, "age_1971", default=None),
                        "occupation_bn": _row_value(vr, "occupation_bn", default=""),
                        "relation_bn": _row_value(vr, "relation_bn", default=""),
                        "fate_bn": _row_value(vr, "fate_bn", default="শহীদ"),
                        "date_1971": _row_value(vr, "date_1971", default=""),
                    }
                )

    items: list[dict[str, Any]] = []
    for row in rows:
        sid = str(row[pk_col])
        tier = str(_row_value(row, "verdict_tier", "tier", default="TIER_3_UNCORROBORATED_PENDING"))
        item = _strip_private_fields(
            {
                "submission_id": sid,
                "settlement_id": str(_row_value(row, "settlement_id", default="")),
                "settlement_name_bn": str(_row_value(row, "settlement_name_bn", default="")),
                "settlement_name_en": str(_row_value(row, "settlement_name_en", default="")),
                "district": str(_row_value(row, "district", "district_en", default="")),
                "upazila": str(_row_value(row, "upazila", default="")),
                "report_type": str(_row_value(row, "report_type", default="")),
                "incident_date": str(_row_value(row, "incident_date", "date_1971", default="")),
                "narrative_bn": str(_row_value(row, "narrative_bn", "narrative", default="")),
                "narrative_en": str(_row_value(row, "narrative_en", default="")),
                "estimated_killed": _row_value(row, "estimated_killed", default=None),
                "source_urls": _safe_json_loads(_row_value(row, "source_urls_json", "source_urls"), []),
                "source_citation_bn": str(_row_value(row, "source_citation_bn", default="")),
                "submitter_relation": str(_row_value(row, "submitter_relation", default="")),
                "submitted_on_behalf_of": str(_row_value(row, "submitted_on_behalf_of", default="")),
                "elder_relationship": str(_row_value(row, "elder_relationship", default="")),
                "blinded_sentinel_mode": bool(_row_value(row, "blinded_sentinel_mode", default=0)),
                "ai_score": float(_row_value(row, "ai_score", "score", default=0.0)),
                "verdict_tier": tier,
                "verdict_label_bn": str(
                    _row_value(row, "verdict_label_bn", default="")
                    or TIER_LABELS_BN.get(tier, "")
                ),
                "checks": _safe_json_loads(_row_value(row, "checks_json", "checks"), []),
                "flags": _safe_json_loads(_row_value(row, "flags_json", "flags"), []),
                "corroborated_nearby_sites": _safe_json_loads(
                    _row_value(row, "corroborated_sites_json", "corroborated_nearby_sites"),
                    [],
                ),
                "named_victims": victims_by_sub.get(sid, []),
                "moderation_status": str(_row_value(row, "moderation_status", default="pending_review")),
                "created_at": str(_row_value(row, "created_at", default="")),
            }
        )
        items.append(item)

    return total, items


@router.get("/submissions")
@limiter.limit("60/minute")
def list_public_submissions(
    request: Request,
    district: str | None = Query(default=None, max_length=80),
    report_type: str | None = Query(default=None, max_length=64),
    verdict_tier: str | None = Query(default=None, max_length=64),
    settlement_id: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Public sanitized feed of citizen submissions (zero PII/IP/contact hashes)."""
    with _roster_db() as (conn, _db_path):
        total, items = _fetch_public_submissions(
            conn,
            district=district,
            report_type=report_type,
            verdict_tier=verdict_tier,
            settlement_id=settlement_id,
            limit=limit,
            offset=offset,
        )

    return {
        "total": total,
        "count": len(items),
        "limit": limit,
        "offset": offset,
        "excluded_flagged_by_default": verdict_tier is None,
        "submissions": items,
        "quarantine_note_bn": QUARANTINE_NOTE_BN,
        "quarantine_note_en": QUARANTINE_NOTE_EN,
    }


@router.get("/village/{settlement_id}")
@limiter.limit("60/minute")
def get_village_submissions(
    request: Request,
    settlement_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return settlement details and sanitized public submissions for a single village/ward."""
    settlement = _call_guard(
        load_settlement_by_id,
        positional=(settlement_id,),
        settlement_id=settlement_id,
        data_dir=str(_get_data_dir()),
    )
    if not settlement:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "SETTLEMENT_NOT_FOUND",
                "settlement_id": settlement_id,
                "message_bn": "নির্বাচিত গ্রাম বা মহল্লাটি তালিকায় পাওয়া যায়নি।",
                "message_en": "Settlement ID was not found in the 104,820-settlement register.",
            },
        )

    with _roster_db() as (conn, _db_path):
        total, items = _fetch_public_submissions(
            conn,
            settlement_id=settlement_id,
            limit=limit,
            offset=offset,
        )

    return {
        "settlement_id": settlement_id,
        "settlement": _strip_private_fields(dict(settlement)),
        "total": total,
        "count": len(items),
        "limit": limit,
        "offset": offset,
        "submissions": items,
        "quarantine_note_bn": QUARANTINE_NOTE_BN,
        "quarantine_note_en": QUARANTINE_NOTE_EN,
    }


@router.get("/estimator")
@limiter.limit("60/minute")
def get_chapman_estimator(request: Request) -> dict[str, Any]:
    """Return live Chapman/Sekar-Deming MSE and 104,820-village stratified coverage status."""
    try:
        frame = _load_sampling_frame(str(_get_data_dir()))
    except FileNotFoundError as exc:
        logger.error("1971 sampling frame unavailable: %s", exc)
        raise HTTPException(status_code=503, detail="1971 village sampling frame unavailable.") from exc

    totals = frame.get("national_totals", {})
    total_settlements = int(totals.get("total_settlements", 0))
    archive_documented = int(totals.get("archive_documented", 0))
    near_documented_5km = int(totals.get("near_documented_5km", 0))
    unsurveyed = int(totals.get("unsurveyed", 0))

    with _roster_db() as (conn, db_path):
        live = _query_live_counts(conn)
        sub_cols = _table_columns(conn, "submissions")
        tier_col = "verdict_tier" if "verdict_tier" in sub_cols else "tier"
        active_mod_clause = (
            "COALESCE(moderation_status, 'pending_review') NOT IN ('suppressed', 'rejected')"
            if "moderation_status" in sub_cols
            else "1=1"
        )
        n2_citizen = int(live["villages_with_submissions"])
        raw_m2_overlap = int(
            conn.execute(
                f"""
                SELECT COUNT(DISTINCT settlement_id) FROM submissions
                WHERE {tier_col} IN (
                    'TIER_1_CORROBORATED_ARCHIVE',
                    'TIER_1_CORROBORATED_PRIMARY',
                    'TIER_2_PLAUSIBLE_CORROBORATED'
                )
                  AND {active_mod_clause}
                """
            ).fetchone()[0]
        )
        m2_overlap = min(raw_m2_overlap, archive_documented, n2_citizen)
        mse = _call_guard(
            compute_chapman_mse,
            conn=conn,
            db_path=db_path,
            list1_count=archive_documented,
            list2_count=n2_citizen,
            overlap_count=m2_overlap,
            n1=archive_documented,
            n2=n2_citizen,
            m2=m2_overlap,
            total_settlements=total_settlements,
            sampling_frame=frame,
        )

    citizen_pct = round((n2_citizen / total_settlements) * 100, 4) if total_settlements else 0.0
    combined_documented = min(total_settlements, archive_documented + max(0, n2_citizen - m2_overlap))
    combined_pct = round((combined_documented / total_settlements) * 100, 4) if total_settlements else 0.0

    return {
        "generated_on": frame.get("generated_on"),
        "sampling_frame": {
            "total_settlements": total_settlements,
            "rural_villages": int(totals.get("rural_villages", 0)),
            "urban_mahallas": int(totals.get("urban_mahallas", 0)),
            "districts": int(totals.get("districts", 0)),
            "strata": {
                "archive_documented": archive_documented,
                "near_documented_5km": near_documented_5km,
                "unsurveyed": unsurveyed,
            },
            "citizen_reported_settlements": n2_citizen,
            "citizen_confirmed_zero_settlements": int(live["confirmed_zero_villages"]),
            "archive_citizen_overlap": m2_overlap,
            "citizen_coverage_pct": citizen_pct,
            "combined_coverage_pct": combined_pct,
        },
        "chapman_mse": mse if isinstance(mse, dict) else {"result": mse},
        "quarantine_note_bn": QUARANTINE_NOTE_BN,
        "quarantine_note_en": QUARANTINE_NOTE_EN,
    }


def _multilevel_validation_error(exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail={
            "error": "MULTILEVEL_VALIDATION_FAILED",
            "message_bn": "ভৌগোলিক স্তর বা প্রতিবেদনের তথ্য যাচাই উত্তীর্ণ হয়নি।",
            "message_en": str(exc),
        },
    )


@router.post("/multilevel-submit", status_code=201)
@limiter.limit("30/minute")
def submit_multilevel_geographic_report(
    request: Request,
    payload: MultilevelSubmissionRequest,
) -> JSONResponse:
    """Accept a 4-level (district/upazila/union/village) 1971 archive submission.

    Seals perpetrator_note with HMAC integrity (never echoed in public JSON),
    stores only the SHA-256 hash of the one-time takedown_reference_code,
    and returns an HTTP 201 receipt for MultiLevelCollectorBn.
    """
    for hp_name in HONEYPOT_FIELDS:
        hp_val = getattr(payload, hp_name, "")
        if isinstance(hp_val, str) and hp_val.strip():
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "HONEYPOT_TRIGGERED",
                    "message_bn": "অবৈধ ফর্ম অনুরোধ গ্রহণ করা হয়নি।",
                    "message_en": "Submission rejected by anti-bot validation.",
                },
            )

    client_ip = _extract_client_ip(request)
    subnet_hash = _hash_value(_subnet_prefix(client_ip), "subnet")
    db_path = _get_multilevel_db_path()
    identity_db_path = _get_identity_db_path()
    hierarchy_path = _get_multilevel_hierarchy_path()

    identity = _resolve_submission_identity(
        client_ip=client_ip,
        identity_db_path=identity_db_path,
        turnstile_token=payload.turnstile_token,
        identity_token=payload.identity_token,
        google_id_token=payload.google_id_token,
        partner_code=payload.partner_code,
        submitter_phone_bd=payload.submitter_phone_bd,
    )
    try:
        geo = validate_admin_location(
            payload.geo_level,
            payload.district_slug,
            payload.upazila_en or "",
            payload.union_en or "",
            payload.settlement_id or "",
            hierarchy_path=hierarchy_path,
        )
    except FileNotFoundError as exc:
        logger.error("1971 4-level admin hierarchy unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "HIERARCHY_UNAVAILABLE",
                "message_bn": "ভৌগোলিক সূচক এই মুহূর্তে পাওয়া যাচ্ছে না।",
                "message_en": "4-level administrative hierarchy index unavailable.",
            },
        ) from exc
    except (ValueError, TypeError) as exc:
        raise _multilevel_validation_error(exc) from exc
    try:
        quota = record_daily_submission_quota(
            identity_db_path,
            client_ip=client_ip,
            verification_method=identity["verification_method"],
            contact_hash=identity["contact_hash"],
            target_key=f"geo:{geo['canonical_geo_key']}",
            endpoint="multilevel_submit",
        )
    except DailySubmissionQuotaError as exc:
        _raise_daily_quota_429(exc)

    report_payload: dict[str, Any] = {
        "geo_level": payload.geo_level,
        "district_slug": payload.district_slug,
        "upazila_en": payload.upazila_en or "",
        "union_en": payload.union_en or "",
        "settlement_id": payload.settlement_id or "",
        "settlement_name_bn": payload.settlement_name_bn or "",
        "report_type": payload.report_type,
        "incident_date": payload.incident_date or payload.event_date_1971 or "",
        "estimated_killed": payload.estimated_killed,
        "named_martyrs_count": payload.named_martyrs_count,
        "named_martyrs": payload.named_martyrs or payload.named_victims,
        "nsum_para_total_households_1971": payload.nsum_para_total_households_1971,
        "nsum_erased_families_count": payload.nsum_erased_families_count,
        "nsum_erased_family_surnames_bn": payload.nsum_erased_family_surnames_bn or "",
        "custodian_role": payload.custodian_role,
        "custodian_institution_bn": payload.custodian_institution_bn or "",
        "is_proxy_elder": payload.is_proxy_elder,
        "proxy_elder_cohort_bn": payload.proxy_elder_cohort_bn or "",
        "plaque_or_document_citation_bn": payload.plaque_or_document_citation_bn or "",
        "source_urls": list(payload.source_urls),
        "narrative_bn": payload.narrative_bn or "",
        "perpetrator_note": payload.perpetrator_note or "",
        "moderation_status": "pending_review",
    }

    try:
        saved = submit_multilevel_report(
            report_payload,
            db_path=db_path,
            hierarchy_path=hierarchy_path,
            subnet_hash=subnet_hash,
        )
    except FileNotFoundError as exc:
        release_daily_submission_quota(identity_db_path, quota["quota_rowid"])
        logger.error("1971 4-level admin hierarchy unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={
                "error": "HIERARCHY_UNAVAILABLE",
                "message_bn": "ভৌগোলিক সূচক এই মুহূর্তে পাওয়া যাচ্ছে না।",
                "message_en": "4-level administrative hierarchy index unavailable.",
            },
        ) from exc
    except (ValueError, TypeError) as exc:
        release_daily_submission_quota(identity_db_path, quota["quota_rowid"])
        raise _multilevel_validation_error(exc) from exc
    except Exception:
        release_daily_submission_quota(identity_db_path, quota["quota_rowid"])
        raise

    recruitment_channel = normalize_recruitment_channel(payload.recruitment_channel)
    takedown_reference_code = f"TD-1971-{secrets.token_urlsafe(18)}"
    takedown_token_hash = hashlib.sha256(takedown_reference_code.encode()).hexdigest()
    _store_multilevel_takedown_hash(db_path, saved["report_id"], takedown_token_hash)
    _store_multilevel_identity_metadata(
        db_path,
        saved["report_id"],
        contact_hash=identity["contact_hash"],
        phone_hash=identity["phone_hash"],
        verification_method=identity["verification_method"],
        custodian_org=identity["custodian_org"],
        recruitment_channel=recruitment_channel,
    )
    if identity["has_verified_contact"]:
        store_private_contact(
            identity_db_path,
            saved["report_id"],
            "multilevel_reports",
            email=identity["email_raw"] or None,
            phone_e164=identity["phone_e164"] or None,
            contact_hash=identity["contact_hash"],
            verification_method=identity["verification_method"],
            custodian_org=identity["custodian_org"],
        )

    _record_content_hash(db_path, saved["report_id"])
    audit_entry = _append_audit_chain_entry(
        event_type="MULTILEVEL_SUBMISSION",
        record_id=saved["report_id"],
        payload_obj={
            "record_source": "multilevel",
            "geo_level": saved["geo_level"],
            "canonical_geo_key": saved["canonical_geo_key"],
            "district_slug": saved["district_slug"],
            "report_type": saved["report_type"],
            "incident_date": saved.get("incident_date", ""),
            "estimated_killed": saved.get("estimated_killed"),
            "moderation_status": saved["moderation_status"],
            "verification_method": identity["verification_method"],
            "custodian_org": identity["custodian_org"],
            "recruitment_channel": recruitment_channel,
            "has_verified_contact": identity["has_verified_contact"],
            "turnstile_mode": identity["turnstile_mode"],
        },
    )

    receipt = _strip_private_fields(
        {
            **saved,
            "geo_key": saved["canonical_geo_key"],
            "status": saved["moderation_status"],
            "verification_method": identity["verification_method"],
            "custodian_org": identity["custodian_org"],
            "recruitment_channel": recruitment_channel,
            "takedown_reference_code": takedown_reference_code,
            "audit_seq": audit_entry["seq"],
            "audit_entry_hash": audit_entry["entry_hash"],
            "quarantine_note_bn": QUARANTINE_NOTE_BN,
            "quarantine_note_en": QUARANTINE_NOTE_EN,
        }
    )
    return JSONResponse(status_code=201, content=receipt)


@router.get("/multilevel-summary")
@limiter.limit("60/minute")
def get_multilevel_summary(
    request: Request,
    district_slug: str | None = Query(default=None, max_length=80),
    district: str | None = Query(default=None, max_length=80),
) -> dict[str, Any]:
    """Return strictly level-separated & anti-double-counting 4-level geographic rollups."""
    effective_district = (district_slug or district or "").strip().lower() or None
    rollup = compute_hierarchical_rollup(
        db_path=_get_multilevel_db_path(),
        district_slug=effective_district,
    )
    return _strip_private_fields(
        {
            **rollup,
            "district_slug": effective_district,
            "quarantine_note_bn": QUARANTINE_NOTE_BN,
            "quarantine_note_en": QUARANTINE_NOTE_EN,
        }
    )


# ── Tamper-Evident Audit Chain, Self-Service Family Takedown & Editor Inbox ──


def _find_record_by_takedown_hash(token_hash: str, record_id_hint: str | None = None) -> tuple[str, str, str] | None:
    """Locate a record matching `takedown_token_hash` across multilevel & roster SQLite stores.

    Returns `(record_source, record_id, current_moderation_status)` or `None`.
    """
    if _should_query_multilevel_db():
        ml_path = _get_multilevel_db_path()
        init_multilevel_db(ml_path)
        with multilevel_db_connection(ml_path) as conn:
            cols = _table_columns(conn, "multilevel_reports")
            if "takedown_token_hash" in cols:
                row = conn.execute(
                    "SELECT report_id, moderation_status FROM multilevel_reports WHERE takedown_token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if row is not None:
                    rid = str(row["report_id"])
                    if not record_id_hint or record_id_hint.strip() == rid:
                        return "multilevel", rid, str(row["moderation_status"] or "pending_review")

    if _should_query_roster_db():
        with _roster_db() as (conn, _db_path):
            sub_cols = _table_columns(conn, "submissions")
            pk_col = "submission_id" if "submission_id" in sub_cols else "id"
            if "takedown_token_hash" in sub_cols:
                row = conn.execute(
                    f"SELECT {pk_col} AS rid, moderation_status FROM submissions WHERE takedown_token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if row is not None:
                    rid = str(row["rid"])
                    if not record_id_hint or record_id_hint.strip() == rid:
                        return "roster", rid, str(row["moderation_status"] or "pending_review")
    return None


def _find_record_by_id(record_id: str) -> tuple[str, str, str] | None:
    """Locate a record by ID across multilevel & roster SQLite stores."""
    rid = record_id.strip()
    if not rid:
        return None

    if _should_query_multilevel_db():
        ml_path = _get_multilevel_db_path()
        init_multilevel_db(ml_path)
        with multilevel_db_connection(ml_path) as conn:
            row = conn.execute(
                "SELECT report_id, moderation_status FROM multilevel_reports WHERE report_id = ?",
                (rid,),
            ).fetchone()
            if row is not None:
                return "multilevel", str(row["report_id"]), str(row["moderation_status"] or "pending_review")

    if _should_query_roster_db():
        with _roster_db() as (conn, _db_path):
            sub_cols = _table_columns(conn, "submissions")
            pk_col = "submission_id" if "submission_id" in sub_cols else "id"
            row = conn.execute(
                f"SELECT {pk_col} AS rid, moderation_status FROM submissions WHERE {pk_col} = ?",
                (rid,),
            ).fetchone()
            if row is not None:
                return "roster", str(row["rid"]), str(row["moderation_status"] or "pending_review")
    return None


def _update_record_moderation_status(record_source: str, record_id: str, new_status: str) -> None:
    """Reversibly update moderation_status on the matching multilevel or roster record."""
    if record_source == "multilevel":
        ml_path = _get_multilevel_db_path()
        init_multilevel_db(ml_path)
        with multilevel_db_connection(ml_path) as conn:
            conn.execute(
                "UPDATE multilevel_reports SET moderation_status = ? WHERE report_id = ?",
                (new_status, record_id),
            )
            conn.commit()
        return

    with _roster_db() as (conn, _db_path):
        sub_cols = _table_columns(conn, "submissions")
        pk_col = "submission_id" if "submission_id" in sub_cols else "id"
        conn.execute(
            f"UPDATE submissions SET moderation_status = ? WHERE {pk_col} = ?",
            (new_status, record_id),
        )
        try:
            rsub_cols = _table_columns(conn, "roster_submissions")
            if "submission_id" in rsub_cols and "moderation_status" in rsub_cols:
                now_epoch = int(time.time())
                conn.execute(
                    "UPDATE roster_submissions SET moderation_status = ?, updated_at = ? WHERE submission_id = ?",
                    (new_status, now_epoch, record_id),
                )
        except sqlite3.Error:
            pass
        conn.commit()


@router.get("/audit-chain/checkpoint")
@limiter.limit("60/minute")
def get_audit_chain_checkpoint(request: Request) -> JSONResponse:
    """Read-only tamper-evident audit chain checkpoint (latest_seq, head_hash, chain_verified)."""
    with _audit_db() as (conn, _db_path):
        checkpoint = _verify_audit_chain(conn)
    return JSONResponse(content=checkpoint, headers={"Cache-Control": "no-store"})


@router.post("/takedown")
@limiter.limit("20/minute")
def request_family_takedown(request: Request, payload: TakedownRequest) -> JSONResponse:
    """Self-service family takedown & reversible suppression endpoint.

    Two supported pathways:
      1. `takedown_reference_code` -> instant reversible suppression (`moderation_status = 'suppressed'`).
      2. `record_id` + `family_appeal_reason` (without token) -> opens a priority suppression appeal ticket.
    Every action is recorded in the append-only SHA-256 `audit_chain`.
    """
    code = (payload.takedown_reference_code or "").strip()
    record_id_hint = (payload.record_id or "").strip()
    appeal_reason = _clean_appeal_text(payload.family_appeal_reason or payload.reason, 2000)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    if code:
        token_hash = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        matched = _find_record_by_takedown_hash(token_hash, record_id_hint or None)
        if matched is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "TAKEDOWN_CODE_INVALID",
                    "message_bn": "প্রদত্ত অপসারণ কোডটি কোনো প্রতিবেদনের সাথে মেলেনি।",
                    "message_en": "Takedown reference code did not match any stored record.",
                },
            )
        record_source, matched_id, prev_status = matched
        _update_record_moderation_status(record_source, matched_id, "suppressed")

        ticket_id = f"TDK-1971-{secrets.token_hex(6).upper()}"
        with _audit_db() as (conn, _db_path):
            conn.execute(
                """
                INSERT INTO takedown_appeals (
                    ticket_id, record_id, record_source, mode, priority,
                    reason_text, previous_status, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    matched_id,
                    record_source,
                    "self_service_code",
                    "immediate",
                    appeal_reason,
                    prev_status,
                    "suppressed",
                    now_iso,
                ),
            )

        audit_entry = _append_audit_chain_entry(
            event_type="TAKEDOWN_SELF_SERVICE_SUPPRESSED",
            record_id=matched_id,
            payload_obj={
                "ticket_id": ticket_id,
                "record_source": record_source,
                "mode": "self_service_code",
                "previous_status": prev_status,
                "new_status": "suppressed",
                "reversible": True,
            },
        )
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "action": "suppressed",
                "mode": "self_service_code",
                "reversible": True,
                "ticket_id": ticket_id,
                "record_id": matched_id,
                "record_source": record_source,
                "previous_status": prev_status,
                "moderation_status": "suppressed",
                "audit_seq": audit_entry["seq"],
                "audit_entry_hash": audit_entry["entry_hash"],
                "message_bn": "আপনার অনুরোধ অনুযায়ী প্রতিবেদনটি তাৎক্ষণিকভাবে জনসম্মুখ থেকে স্থগিত (suppressed) করা হয়েছে।",
                "message_en": "Record immediately and reversibly suppressed from public display.",
            },
        )

    if record_id_hint and len(appeal_reason) >= 5:
        matched = _find_record_by_id(record_id_hint)
        if matched is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "RECORD_NOT_FOUND",
                    "record_id": record_id_hint,
                    "message_bn": "নির্দিষ্ট প্রতিবেদনটি খুঁজে পাওয়া যায়নি।",
                    "message_en": "Specified record_id was not found.",
                },
            )
        record_source, matched_id, prev_status = matched
        ticket_id = f"APP-1971-{secrets.token_hex(6).upper()}"
        with _audit_db() as (conn, _db_path):
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT ticket_id FROM takedown_appeals WHERE record_id = ? AND status = 'open_priority' LIMIT 1",
                (matched_id,),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return JSONResponse(
                    status_code=202,
                    content={
                        "ok": True,
                        "action": "priority_appeal_opened",
                        "mode": "family_appeal_no_token",
                        "ticket_id": str(existing["ticket_id"]),
                        "ticket_status": "open_priority",
                        "record_id": matched_id,
                        "message_bn": "এই তথ্য নিয়ে একটি আবেদন আগেই জমা আছে। সম্পাদক সেটি দেখবেন।",
                        "message_en": "An appeal for this record is already open.",
                    },
                )
            conn.execute(
                """
                INSERT INTO takedown_appeals (
                    ticket_id, record_id, record_source, mode, priority,
                    reason_text, previous_status, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    matched_id,
                    record_source,
                    "family_appeal_no_token",
                    "high",
                    appeal_reason,
                    prev_status,
                    "open_priority",
                    now_iso,
                ),
            )
            conn.execute("COMMIT")

        audit_entry = _append_audit_chain_entry(
            event_type="TAKEDOWN_FAMILY_APPEAL_OPENED",
            record_id=matched_id,
            payload_obj={
                "ticket_id": ticket_id,
                "record_source": record_source,
                "mode": "family_appeal_no_token",
                "priority": "high",
                "reason_sha256": hashlib.sha256(appeal_reason.encode("utf-8")).hexdigest(),
                "current_status": prev_status,
            },
        )
        return JSONResponse(
            status_code=202,
            content={
                "ok": True,
                "action": "priority_appeal_opened",
                "mode": "family_appeal_no_token",
                "priority": "high",
                "ticket_id": ticket_id,
                "ticket_status": "open_priority",
                "record_id": matched_id,
                "record_source": record_source,
                "moderation_status": prev_status,
                "audit_seq": audit_entry["seq"],
                "audit_entry_hash": audit_entry["entry_hash"],
                "message_bn": "আপনার পারিবারিক অপসারণ আবেদনটি অগ্রাধিকার তালিকায় নথিভুক্ত হয়েছে।",
                "message_en": "Priority family suppression appeal ticket opened for editorial review.",
            },
        )

    raise HTTPException(
        status_code=422,
        detail={
            "error": "TAKEDOWN_INVALID_REQUEST",
            "message_bn": "অপসারণ কোড অথবা প্রতিবেদন আইডি ও পারিবারিক কারণ (ন্যূনতম ৫ অক্ষর) প্রদান করুন।",
            "message_en": "Provide either takedown_reference_code, or record_id plus family_appeal_reason (>= 5 chars).",
        },
    )


@router.get("/admin/queue")
@limiter.limit("60/minute")
def get_admin_moderation_queue(
    request: Request,
    status: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=24),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
) -> JSONResponse:
    """Token-gated editor moderation inbox listing pending submissions and priority family appeals."""
    _require_admin_token(request)

    open_appeals: list[dict[str, Any]] = []
    appealed_record_ids: set[str] = set()
    with _audit_db() as (conn, _db_path):
        appeal_rows = conn.execute(
            """
            SELECT ticket_id, record_id, record_source, mode, priority,
                   reason_text, previous_status, status, created_at
            FROM takedown_appeals
            WHERE status = 'open_priority'
            ORDER BY created_at ASC
            LIMIT 1000
            """
        ).fetchall()
        for ar in appeal_rows:
            d = dict(ar)
            open_appeals.append(d)
            appealed_record_ids.add(str(d["record_id"]))

    status_filter = (status or "").strip().lower()
    if not status_filter:
        target_statuses = tuple(PENDING_MODERATION_STATUSES)
    elif status_filter == "all":
        target_statuses = ()
    else:
        target_statuses = (status_filter,)

    source_filter = (source or "").strip().lower()
    items: list[dict[str, Any]] = []
    # Fetch enough rows across sources so global priority sorting (appeals -> verified -> newest)
    # and cross-table pagination never drop or mis-order queued records.
    fetch_cap = min(max(limit + offset, 5000), 100_000)

    if source_filter in ("", "all", "multilevel") and _should_query_multilevel_db():
        ml_path = _get_multilevel_db_path()
        init_multilevel_db(ml_path)
        with multilevel_db_connection(ml_path) as conn:
            ml_params: list[Any] = []
            ml_where = ""
            if target_statuses:
                ph = ", ".join("?" for _ in target_statuses)
                ml_where = f"WHERE moderation_status IN ({ph})"
                ml_params.extend(target_statuses)
            ml_cols = _table_columns(conn, "multilevel_reports")
            ml_vm_expr = "verification_method" if "verification_method" in ml_cols else "'unverified' AS verification_method"
            ml_org_expr = "custodian_org" if "custodian_org" in ml_cols else "'' AS custodian_org"
            ml_ch_expr = "contact_hash" if "contact_hash" in ml_cols else "'' AS contact_hash"
            ml_ph_expr = "phone_hash" if "phone_hash" in ml_cols else "'' AS phone_hash"
            rows = conn.execute(
                f"""
                SELECT report_id, geo_level, canonical_geo_key, district_slug, district_en,
                       report_type, incident_date, estimated_killed, named_martyrs_count,
                       custodian_role, is_four_custodian, is_proxy_elder,
                       has_sealed_perpetrator_note, verdict_tier, moderation_status, created_at,
                       upazila_en, union_en, settlement_id, settlement_name_bn,
                       named_martyrs_json, narrative_bn, plaque_or_document_citation_bn, source_urls_json,
                       {ml_vm_expr}, {ml_org_expr}, {ml_ch_expr}, {ml_ph_expr}
                FROM multilevel_reports
                {ml_where}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                [*ml_params, fetch_cap],
            ).fetchall()
            for r in rows:
                rid = str(r["report_id"])
                vm = str(r["verification_method"] or "unverified")
                corg = str(r["custodian_org"] or "")
                has_vc = bool(vm != "unverified" or r["contact_hash"] or r["phone_hash"])
                items.append(
                    _strip_private_fields(
                        {
                            "record_id": rid,
                            "record_source": "multilevel",
                            "geo_level": str(r["geo_level"]),
                            "canonical_geo_key": str(r["canonical_geo_key"]),
                            "district": str(r["district_en"] or r["district_slug"]),
                            "district_slug": str(r["district_slug"]),
                            "report_type": str(r["report_type"]),
                            "incident_date": str(r["incident_date"] or ""),
                            "estimated_killed": r["estimated_killed"],
                            "named_martyrs_count": int(r["named_martyrs_count"] or 0),
                            "upazila": str(r["upazila_en"] or ""),
                            "union_or_ward": str(r["union_en"] or ""),
                            "settlement_id": str(r["settlement_id"] or ""),
                            "settlement_name_bn": str(r["settlement_name_bn"] or ""),
                            "named_martyrs": (
                                parsed_m
                                if isinstance(parsed_m := _safe_json_loads(r["named_martyrs_json"], []), list)
                                else []
                            ),
                            "narrative_bn": str(r["narrative_bn"] or ""),
                            "citation_bn": str(r["plaque_or_document_citation_bn"] or ""),
                            "source_urls": (
                                parsed_u
                                if isinstance(parsed_u := _safe_json_loads(r["source_urls_json"], []), list)
                                else []
                            ),
                            "custodian_role": str(r["custodian_role"] or ""),
                            "is_four_custodian": bool(r["is_four_custodian"]),
                            "is_proxy_elder": bool(r["is_proxy_elder"]),
                            "has_sealed_perpetrator_note": bool(r["has_sealed_perpetrator_note"]),
                            "verdict_tier": str(r["verdict_tier"] or ""),
                            "moderation_status": str(r["moderation_status"] or "pending_review"),
                            "verification_method": vm,
                            "custodian_org": corg,
                            "has_verified_contact": has_vc,
                            "has_open_appeal": rid in appealed_record_ids,
                            "created_at": str(r["created_at"] or ""),
                        }
                    )
                )

    if source_filter in ("", "all", "roster") and _should_query_roster_db():
        with _roster_db() as (conn, _db_path):
            sub_cols = _table_columns(conn, "submissions")
            pk_col = "submission_id" if "submission_id" in sub_cols else "id"
            tier_col = "verdict_tier" if "verdict_tier" in sub_cols else "tier"
            dist_col = "district" if "district" in sub_cols else "district_en"
            r_vm_expr = "verification_method" if "verification_method" in sub_cols else "'unverified' AS verification_method"
            r_org_expr = "custodian_org" if "custodian_org" in sub_cols else "'' AS custodian_org"
            r_ch_expr = "contact_hash" if "contact_hash" in sub_cols else "'' AS contact_hash"
            r_ph_expr = "phone_hash" if "phone_hash" in sub_cols else "'' AS phone_hash"
            r_params: list[Any] = []
            r_where = ""
            if target_statuses and "moderation_status" in sub_cols:
                ph = ", ".join("?" for _ in target_statuses)
                r_where = f"WHERE moderation_status IN ({ph})"
                r_params.extend(target_statuses)
            rows = conn.execute(
                f"""
                SELECT {pk_col} AS rid, settlement_id, {dist_col} AS dist, upazila,
                       report_type, incident_date, estimated_killed,
                       {tier_col} AS tier, moderation_status, created_at,
                       {r_vm_expr}, {r_org_expr}, {r_ch_expr}, {r_ph_expr}
                FROM submissions
                {r_where}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                [*r_params, fetch_cap],
            ).fetchall()
            for r in rows:
                rid = str(r["rid"])
                vm = str(r["verification_method"] or "unverified")
                corg = str(r["custodian_org"] or "")
                has_vc = bool(vm != "unverified" or r["contact_hash"] or r["phone_hash"])
                items.append(
                    _strip_private_fields(
                        {
                            "record_id": rid,
                            "record_source": "roster",
                            "settlement_id": str(r["settlement_id"] or ""),
                            "district": str(r["dist"] or ""),
                            "upazila": str(r["upazila"] or ""),
                            "report_type": str(r["report_type"] or ""),
                            "incident_date": str(r["incident_date"] or ""),
                            "estimated_killed": r["estimated_killed"],
                            "verdict_tier": str(r["tier"] or ""),
                            "moderation_status": str(r["moderation_status"] or "pending_review"),
                            "verification_method": vm,
                            "custodian_org": corg,
                            "has_verified_contact": has_vc,
                            "has_open_appeal": rid in appealed_record_ids,
                            "created_at": str(r["created_at"] or ""),
                        }
                    )
                )

    contact_flags = lookup_private_contact_flags(
        _get_identity_db_path(), [str(item["record_id"]) for item in items]
    )
    for item in items:
        cflag = contact_flags.get(str(item["record_id"]))
        if cflag:
            if item.get("verification_method") in ("", "unverified") and cflag.get("verification_method"):
                item["verification_method"] = cflag["verification_method"]
            if not item.get("custodian_org") and cflag.get("custodian_org"):
                item["custodian_org"] = cflag["custodian_org"]
            if cflag.get("has_verified_contact"):
                item["has_verified_contact"] = True

    items.sort(
        key=lambda item: (
            1 if item.get("has_open_appeal") else 0,
            1 if item.get("has_verified_contact") else 0,
            item.get("created_at", ""),
            str(item.get("record_id", "")),
        ),
        reverse=True,
    )
    total_count = len(items)
    total_pending = sum(1 for i in items if i["moderation_status"] in PENDING_MODERATION_STATUSES)
    items = items[offset : offset + limit]

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content={
            "count": len(items),
            "total_count": total_count,
            "pending_count": total_pending,
            "open_appeals_count": len(open_appeals),
            "open_appeals": open_appeals,
            "items": items,
        },
    )


@router.post("/admin/adjudicate")
@limiter.limit("60/minute")
def adjudicate_submission(request: Request, payload: AdminAdjudicationRequest) -> JSONResponse:
    """Token-gated editorial adjudication endpoint supporting approve, reject, and suppress."""
    _require_admin_token(request)

    action_norm = payload.action.strip().lower()
    if action_norm not in _ADJUDICATION_ACTION_TO_STATUS:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "INVALID_ADJUDICATION_ACTION",
                "allowed_actions": sorted(_ADJUDICATION_ACTION_TO_STATUS.keys()),
                "message_bn": "অনুমোদিত সিদ্ধান্ত হলো: approve, reject, অথবা suppress।",
                "message_en": "Action must be one of: approve, reject, suppress.",
            },
        )

    matched = _find_record_by_id(payload.record_id)
    if matched is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "RECORD_NOT_FOUND",
                "record_id": payload.record_id,
                "message_bn": "নির্দিষ্ট প্রতিবেদনটি খুঁজে পাওয়া যায়নি।",
                "message_en": "Record not found for adjudication.",
            },
        )

    record_source, matched_id, prev_status = matched
    new_status = _ADJUDICATION_ACTION_TO_STATUS[action_norm]
    if new_status == "approved" and not payload.override_withdrawal:
        has_active_withdrawal = prev_status == "suppressed"
        if not has_active_withdrawal:
            with _audit_db() as (conn, _db_path):
                latest_wd = conn.execute(
                    """
                    SELECT event_type FROM audit_chain
                    WHERE record_id = ?
                      AND event_type IN ('TAKEDOWN_SELF_SERVICE_SUPPRESSED', 'ADMIN_ADJUDICATION_APPROVE')
                    ORDER BY seq DESC
                    LIMIT 1
                    """,
                    (matched_id,),
                ).fetchone()
                if latest_wd is not None and str(latest_wd["event_type"]) == "TAKEDOWN_SELF_SERVICE_SUPPRESSED":
                    has_active_withdrawal = True
        if has_active_withdrawal:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "RECORD_WITHDRAWN",
                    "message_bn": "এই তথ্য তুলে নেওয়া হয়েছে। পরিবারের সম্মতি ছাড়া আবার অনুমোদন করা যাবে না।",
                    "message_en": "This record was withdrawn. Approve it again only with the family's consent (override_withdrawal).",
                },
            )
    reviewer = _clean_plain_text(payload.reviewer, 120) or "editorial_desk"
    note = _clean_appeal_text(payload.note, 1000)

    _update_record_moderation_status(record_source, matched_id, new_status)

    with _audit_db() as (conn, _db_path):
        conn.execute(
            """
            UPDATE takedown_appeals
            SET status = ?
            WHERE record_id = ? AND status = 'open_priority'
            """,
            (f"resolved_{new_status}", matched_id),
        )

    audit_entry = _append_audit_chain_entry(
        event_type=f"ADMIN_ADJUDICATION_{action_norm.upper()}",
        record_id=matched_id,
        payload_obj={
            "record_source": record_source,
            "action": action_norm,
            "previous_status": prev_status,
            "new_status": new_status,
            "reviewer": reviewer,
            "note_sha256": hashlib.sha256(note.encode("utf-8")).hexdigest() if note else "",
        },
    )

    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content={
            "ok": True,
            "record_id": matched_id,
            "record_source": record_source,
            "action": action_norm,
            "previous_status": prev_status,
            "moderation_status": new_status,
            "reviewer": reviewer,
            "audit_seq": audit_entry["seq"],
            "audit_entry_hash": audit_entry["entry_hash"],
            "message_bn": f"প্রতিবেদনটির সম্পাদকীয় অবস্থা '{new_status}' হিসেবে হালনাগাদ করা হয়েছে।",
            "message_en": f"Record adjudicated with action '{action_norm}' -> status '{new_status}'.",
        },
    )


@router.get("/smart-solicit")
@limiter.limit("60/minute")
def get_smart_solicitation(
    request: Request,
    district: str | None = Query(default=None, max_length=80),
    upazila: str | None = Query(default=None, max_length=120),
    union_or_ward: str | None = Query(default=None, max_length=160),
    tier: str | None = Query(default=None, max_length=48),
    limit: int = Query(default=12, ge=1, le=100),
    villages_per_union: int = Query(default=8, ge=1, le=50),
) -> JSONResponse:
    """Return the dynamic Union-Level Killing-Field Solicitation Plan.

    Identifies unions with documented 1971 killing fields and silent neighbor
    villages, strictly excluding the 1,000 Blinded Sentinel villages and
    dynamically removing villages once they receive approved citizen testimony.
    """
    plan = get_smart_solicitation_plan(
        data_dir=_get_data_dir(),
        db_path=_get_db_path(),
        multilevel_db_path=_get_multilevel_db_path(),
        district=district,
        upazila=upazila,
        union_or_ward=union_or_ward,
        tier=tier,
        limit=limit,
        villages_per_union=villages_per_union,
    )
    return JSONResponse(
        status_code=200,
        headers={"Cache-Control": "no-store"},
        content=plan,
    )
