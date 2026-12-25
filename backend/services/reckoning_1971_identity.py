"""Zero-cost Human & Active-Identity Verification Layer for the 1971 Citizen Archive.

Provides five $0-cost verification mechanisms with zero PII leaks on public surfaces:
  1. Cloudflare Turnstile server-side verification (with safe unconfigured dev/test bypass).
  2. Google Identity Services ID-token verification via tokeninfo (strict aud/iss/exp/email checks).
  3. SQLite-backed 6-digit Email OTP engine with disposable-domain blocking, rate limits,
     salted SHA-256 code hashing, 10-minute TTL, 5-attempt lockout, and single-use consumption.
  4. Partner / Custodian organization verification codes (env JSON + SQLite table).
  5. Bangladesh mobile number normalization (Bangla/ASCII digits -> E.164, masked display,
     salted SHA-256 hash) with raw callback contact stored ONLY in `private_submitter_contacts`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import smtplib
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from services.reckoning_1971_guard import required_setting

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_IDENTITY_DB = BACKEND_DIR / "data" / "reckoning_1971_roster.db"

TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
BREVO_SMTP_API_URL = "https://api.brevo.com/v3/smtp/email"

GOOGLE_VALID_ISSUERS: frozenset[str] = frozenset(
    {"accounts.google.com", "https://accounts.google.com"}
)

OTP_TTL_SECONDS = 600  # 10 minutes
OTP_MAX_ATTEMPTS = 5
OTP_RATE_WINDOW_SECONDS = 900  # 15 minutes
OTP_MAX_PER_EMAIL_WINDOW = 3
OTP_MAX_PER_IP_WINDOW = 10
IDENTITY_TOKEN_TTL_SECONDS = 3600  # 60 minutes

_BN_TO_ASCII_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_BD_LOCAL_MOBILE_RE = re.compile(r"^01[3-9]\d{8}$")
_BD_CC_MOBILE_RE = re.compile(r"^8801[3-9]\d{8}$")
_BD_IDD_MOBILE_RE = re.compile(r"^008801[3-9]\d{8}$")
_BD_E164_MOBILE_RE = re.compile(r"^\+8801[3-9]\d{8}$")

DISPOSABLE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "10minutemail.com",
        "10minutemail.net",
        "10minutemail.org",
        "20minutemail.com",
        "burnermail.io",
        "cool.fr.nf",
        "crazymailing.com",
        "discard.email",
        "discardmail.com",
        "dispostable.com",
        "dropmail.me",
        "emailondeck.com",
        "fakeinbox.com",
        "fakemail.net",
        "fakemailgenerator.com",
        "getairmail.com",
        "getnada.com",
        "grr.la",
        "guerrillamail.biz",
        "guerrillamail.com",
        "guerrillamail.de",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "guerrillamailblock.com",
        "harakirimail.com",
        "inboxbear.com",
        "incognitomail.org",
        "jetable.fr.nf",
        "mail-temporaire.fr",
        "mailcatch.com",
        "maildrop.cc",
        "mailinator.com",
        "mailinator.net",
        "mailinator2.com",
        "mailnesia.com",
        "mailnull.com",
        "mintemail.com",
        "minutemail.com",
        "mohmal.com",
        "mytemp.email",
        "nada.email",
        "nowmymail.com",
        "pokemail.net",
        "sharklasers.com",
        "spam4.me",
        "spambog.com",
        "spamgourmet.com",
        "temp-mail.io",
        "temp-mail.org",
        "tempail.com",
        "tempinbox.com",
        "tempmail.com",
        "tempmail.net",
        "tempmailaddress.com",
        "tempmailo.com",
        "tempr.email",
        "throwawaymail.com",
        "trashmail.com",
        "trashmail.de",
        "trashmail.me",
        "trashmail.net",
        "trashmail.org",
        "wegwerfmail.de",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
    }
)

_IDENTITY_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS identity_email_otps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_hash TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    consumed INTEGER NOT NULL DEFAULT 0,
    client_ip_hash TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_r1971_otp_email_created
    ON identity_email_otps(email_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_r1971_otp_ip_created
    ON identity_email_otps(client_ip_hash, created_at);

CREATE TABLE IF NOT EXISTS private_submitter_contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL,
    record_table TEXT NOT NULL,
    contact_hash TEXT NOT NULL DEFAULT '',
    email_raw TEXT NOT NULL DEFAULT '',
    phone_e164 TEXT NOT NULL DEFAULT '',
    verification_method TEXT NOT NULL DEFAULT 'unverified',
    custodian_org TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_r1971_priv_contact_record
    ON private_submitter_contacts(record_id, record_table);
CREATE INDEX IF NOT EXISTS idx_r1971_priv_contact_hash
    ON private_submitter_contacts(contact_hash);

CREATE TABLE IF NOT EXISTS partner_custodian_codes (
    code_hash TEXT PRIMARY KEY,
    org_name TEXT NOT NULL,
    org_type TEXT NOT NULL DEFAULT 'partner',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_submission_quota_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    quota_date TEXT NOT NULL,
    actor_key TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    target_key TEXT NOT NULL DEFAULT '',
    verification_method TEXT NOT NULL DEFAULT 'unverified',
    is_partner INTEGER NOT NULL DEFAULT 0,
    endpoint TEXT NOT NULL DEFAULT 'submit',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_r1971_daily_quota_actor
    ON daily_submission_quota_log(quota_date, actor_key);
CREATE INDEX IF NOT EXISTS idx_r1971_daily_quota_ip
    ON daily_submission_quota_log(quota_date, ip_hash);
CREATE INDEX IF NOT EXISTS idx_r1971_daily_quota_target
    ON daily_submission_quota_log(quota_date, target_key);
CREATE INDEX IF NOT EXISTS idx_r1971_daily_quota_global
    ON daily_submission_quota_log(quota_date, is_partner);
"""


# ── Internal Crypto, Time & DB Helpers ───────────────────────────────────────


def _now_epoch() -> float:
    test_now = os.getenv("BDFACTS_TEST_NOW")
    if test_now:
        try:
            val = float(test_now)
            if math.isfinite(val):
                return val
        except ValueError:
            pass
    return time.time()


def _hash_salt() -> str:
    return required_setting("RECKONING_1971_IDENTITY_SALT", "ROSTER_1971_HASH_SALT")


def _hmac_secret_bytes() -> bytes:
    secret = required_setting("RECKONING_1971_IDENTITY_HMAC_SECRET")
    return secret.encode("utf-8")


def salted_sha256(value: str, purpose: str) -> str:
    """Compute a deterministic salted SHA-256 hex digest scoped by purpose."""
    if not value:
        return ""
    raw = f"{_hash_salt()}:{purpose}:{value}".encode()
    return hashlib.sha256(raw).hexdigest()


def get_identity_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite DB path using the same convention as the 1971 roster DB."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("RECKONING_1971_ROSTER_DB_PATH") or os.getenv("ROSTER_1971_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_IDENTITY_DB


@contextmanager
def _identity_db_connection(db_path: str | Path | None = None):
    path = get_identity_db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(_IDENTITY_SCHEMA_DDL)
        yield conn
    finally:
        conn.close()


def init_identity_db(db_path: str | Path | None = None) -> Path:
    """Ensure all identity tables exist in the target SQLite database."""
    path = get_identity_db_path(db_path)
    with _identity_db_connection(path) as conn:
        conn.commit()
    return path


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + pad).encode("ascii"))


# ── Email, Disposable Domain & BD Mobile Helpers ─────────────────────────────


def normalize_email(email: str | None) -> str:
    return str(email or "").strip().lower()


def is_valid_email_syntax(email: str | None) -> bool:
    norm = normalize_email(email)
    if not norm or len(norm) > 254:
        return False
    return bool(_EMAIL_RE.match(norm))


def mask_email(email: str | None) -> str:
    norm = normalize_email(email)
    if "@" not in norm:
        return ""
    local, domain = norm.split("@", 1)
    if len(local) <= 2:
        prefix = local[:1] or "*"
    else:
        prefix = local[:2]
    return f"{prefix}***@{domain}"


def is_disposable_email(email: str) -> bool:
    """Return True if the email address belongs to a known throwaway/disposable domain."""
    norm = normalize_email(email)
    if "@" not in norm:
        return False
    domain = norm.rsplit("@", 1)[1].strip(".")
    if not domain:
        return False
    if domain in DISPOSABLE_EMAIL_DOMAINS:
        return True
    parts = domain.split(".")
    for idx in range(1, len(parts) - 1):
        parent = ".".join(parts[idx:])
        if parent in DISPOSABLE_EMAIL_DOMAINS:
            return True
    return False


def normalize_bd_mobile(raw: str | None) -> dict[str, Any]:
    """Validate and normalize a Bangladesh mobile number (Bangla or ASCII digits).

    Accepts 01[3-9]XXXXXXXX, 8801[3-9]XXXXXXXX, or +8801[3-9]XXXXXXXX with
    optional spaces, hyphens, or parentheses.
    """
    text = str(raw or "").strip()
    if not text:
        return {
            "valid": False,
            "error": "সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।",
        }

    translated = text.translate(_BN_TO_ASCII_DIGITS)
    cleaned = re.sub(r"[\s\-().]+", "", translated)

    e164 = ""
    if _BD_LOCAL_MOBILE_RE.match(cleaned):
        e164 = f"+88{cleaned}"
    elif _BD_CC_MOBILE_RE.match(cleaned):
        e164 = f"+{cleaned}"
    elif _BD_IDD_MOBILE_RE.match(cleaned):
        e164 = f"+{cleaned[2:]}"
    elif _BD_E164_MOBILE_RE.match(cleaned):
        e164 = cleaned
    else:
        return {
            "valid": False,
            "error": "সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।",
        }

    masked = f"{e164[:6]}****{e164[-4:]}"
    return {
        "valid": True,
        "e164": e164,
        "masked": masked,
        "phone_hash": salted_sha256(e164, "phone"),
    }


# ── Signed HMAC Identity Tokens ──────────────────────────────────────────────


def issue_identity_token(
    *,
    verification_method: str,
    contact_hash: str,
    email: str = "",
    masked_email: str = "",
    custodian_org: str = "",
    org_type: str = "",
    display_name: str = "",
    ttl_seconds: int = IDENTITY_TOKEN_TTL_SECONDS,
) -> str:
    """Mint a short-lived HMAC-SHA256 signed identity token."""
    now = int(_now_epoch())
    claims: dict[str, Any] = {
        "ver": 1,
        "verification_method": verification_method,
        "contact_hash": contact_hash,
        "custodian_org": custodian_org,
        "org_type": org_type,
        "email": normalize_email(email) if email else "",
        "masked_email": masked_email or (mask_email(email) if email else ""),
        "display_name": display_name,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    payload_bytes = json.dumps(
        claims, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        _hmac_secret_bytes(), payload_b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_identity_token(token: str | None) -> dict[str, Any] | None:
    """Verify HMAC signature and expiry of an identity token; return claims or None."""
    if not token or not isinstance(token, str) or "." not in token:
        return None
    if not token.isascii():
        return None
    parts = token.strip().split(".")
    if len(parts) != 2:
        return None
    payload_b64, provided_sig = parts
    if not payload_b64 or not provided_sig:
        return None

    expected_sig = hmac.new(
        _hmac_secret_bytes(), payload_b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None

    try:
        raw_bytes = _b64url_decode(payload_b64)
        claims = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None

    if not isinstance(claims, dict):
        return None

    exp = claims.get("exp")
    if (
        isinstance(exp, bool)
        or not isinstance(exp, (int, float))
        or not math.isfinite(float(exp))
        or _now_epoch() > float(exp)
    ):
        return None

    method = str(claims.get("verification_method") or "").strip()
    if not method:
        return None
    return claims


# ── Cloudflare Turnstile Verification ────────────────────────────────────────


def _invoke_callable_flex(fn: Callable[..., Any], *args: Any) -> Any:
    """Invoke a test verifier callable with as many positional arguments as it accepts."""
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return fn(*args)
    positional = [
        p
        for p in params
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]
    return fn(*args[: len(positional)])


def verify_turnstile_token(
    token: str | None,
    client_ip: str | None = None,
    *,
    verifier: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Verify a Cloudflare Turnstile token, or bypass cleanly when unconfigured."""
    secret = (
        os.getenv("RECKONING_1971_TURNSTILE_SECRET_KEY")
        or os.getenv("TURNSTILE_SECRET_KEY")
        or ""
    ).strip()
    if not secret:
        return {
            "verified": True,
            "mode": "unconfigured_bypass",
            "required": False,
            "error_codes": [],
        }

    token_clean = str(token or "").strip()
    if not token_clean:
        return {
            "verified": False,
            "mode": "cloudflare_turnstile",
            "required": True,
            "error_codes": ["missing-input-response"],
        }

    if verifier is not None:
        raw_result = _invoke_callable_flex(verifier, token_clean, secret, client_ip)
        if isinstance(raw_result, bool):
            return {
                "verified": raw_result,
                "mode": "cloudflare_turnstile",
                "required": True,
                "error_codes": [] if raw_result else ["verification-failed"],
            }
        if isinstance(raw_result, dict):
            ok = bool(raw_result.get("success", raw_result.get("verified", False)))
            codes = raw_result.get("error-codes") or raw_result.get("error_codes") or []
            return {
                "verified": ok,
                "mode": "cloudflare_turnstile",
                "required": True,
                "error_codes": list(codes) if isinstance(codes, (list, tuple)) else [str(codes)],
            }
        return {
            "verified": False,
            "mode": "cloudflare_turnstile",
            "required": True,
            "error_codes": ["invalid-verifier-response"],
        }

    form_fields: dict[str, str] = {"secret": secret, "response": token_clean}
    if client_ip:
        form_fields["remoteip"] = client_ip
    encoded = urllib.parse.urlencode(form_fields).encode("utf-8")
    req = urllib.request.Request(
        TURNSTILE_SITEVERIFY_URL,
        data=encoded,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        logger.warning("Turnstile verification request failed: %s", exc)
        return {
            "verified": False,
            "mode": "cloudflare_turnstile",
            "required": True,
            "error_codes": ["siteverify-request-failed"],
        }

    ok = bool(data.get("success"))
    codes = data.get("error-codes") or []
    return {
        "verified": ok,
        "mode": "cloudflare_turnstile",
        "required": True,
        "error_codes": list(codes) if isinstance(codes, list) else [str(codes)],
    }


# ── Google Identity Token Verification ───────────────────────────────────────


def verify_google_id_token(
    id_token: str,
    *,
    verifier: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Verify a Google ID token via Google's tokeninfo endpoint (or injected test verifier)."""
    token_clean = str(id_token or "").strip()
    if not token_clean:
        return {
            "verified": False,
            "error": "MISSING_GOOGLE_TOKEN",
            "message_bn": "গুগল যাচাই টোকেন পাওয়া যায়নি।",
        }

    if verifier is not None:
        info = _invoke_callable_flex(verifier, token_clean)
    else:
        url = f"{GOOGLE_TOKENINFO_URL}?id_token={urllib.parse.quote(token_clean, safe='')}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                info = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Google tokeninfo request failed: %s", exc)
            return {
                "verified": False,
                "error": "GOOGLE_VERIFY_FAILED",
                "message_bn": "গুগল যাচাই সম্পন্ন করা যায়নি। অনুগ্রহ করে ইমেইল কোড ব্যবহার করুন।",
            }

    if not isinstance(info, dict):
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_PAYLOAD",
            "message_bn": "গুগল যাচাই তথ্য সঠিক নয়।",
        }

    client_id = (
        os.getenv("RECKONING_1971_GOOGLE_CLIENT_ID")
        or os.getenv("GOOGLE_CLIENT_ID")
        or ""
    ).strip()
    aud = str(info.get("aud") or "").strip()
    if not client_id or aud != client_id:
        return {
            "verified": False,
            "error": "GOOGLE_AUD_MISMATCH",
            "message_bn": "গুগল যাচাই টোকেনটি এই সাইটের জন্য প্রযোজ্য নয়।",
        }

    iss = str(info.get("iss") or "").strip()
    if iss not in GOOGLE_VALID_ISSUERS:
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_ISSUER",
            "message_bn": "গুগল যাচাই উৎস সঠিক নয়।",
        }

    email_verified = info.get("email_verified")
    if email_verified not in (True, "true", "True"):
        return {
            "verified": False,
            "error": "GOOGLE_EMAIL_UNVERIFIED",
            "message_bn": "আপনার গুগল অ্যাকাউন্টের ইমেইলটি যাচাইকৃত নয়।",
        }

    raw_exp = info.get("exp")
    if isinstance(raw_exp, bool):
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_EXPIRY",
            "message_bn": "গুগল যাচাই টোকেনের মেয়াদ সঠিক নয়।",
        }
    try:
        exp_val = float(raw_exp)
    except (TypeError, ValueError):
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_EXPIRY",
            "message_bn": "গুগল যাচাই টোকেনের মেয়াদ সঠিক নয়।",
        }
    if not math.isfinite(exp_val):
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_EXPIRY",
            "message_bn": "গুগল যাচাই টোকেনের মেয়াদ সঠিক নয়।",
        }
    if exp_val <= _now_epoch():
        return {
            "verified": False,
            "error": "GOOGLE_TOKEN_EXPIRED",
            "message_bn": "গুগল সেশনের মেয়াদ শেষ হয়েছে। অনুগ্রহ করে পুনরায় যাচাই করুন।",
        }

    norm_email = normalize_email(info.get("email"))
    if not is_valid_email_syntax(norm_email):
        return {
            "verified": False,
            "error": "GOOGLE_INVALID_EMAIL",
            "message_bn": "গুগল অ্যাকাউন্ট থেকে বৈধ ইমেইল পাওয়া যায়নি।",
        }
    if is_disposable_email(norm_email):
        return {
            "verified": False,
            "error": "DISPOSABLE_EMAIL",
            "message_bn": "অস্থায়ী ইমেইল ঠিকানা গ্রহণযোগ্য নয়।",
        }

    display_name = str(info.get("name") or "").strip()[:160]
    contact_hash = salted_sha256(norm_email, "contact")
    masked = mask_email(norm_email)
    identity_token = issue_identity_token(
        verification_method="google_oauth",
        contact_hash=contact_hash,
        email=norm_email,
        masked_email=masked,
        display_name=display_name,
    )
    return {
        "verified": True,
        "verification_method": "google_oauth",
        "email": norm_email,
        "masked_email": masked,
        "contact_hash": contact_hash,
        "display_name": display_name,
        "identity_token": identity_token,
    }


# ── SQLite-Backed 6-Digit Email OTP Engine ───────────────────────────────────


def _send_via_brevo(
    *,
    api_key: str,
    sender_email: str,
    recipient_email: str,
    subject: str,
    body_text: str,
) -> None:
    payload = {
        "sender": {"name": "আমাদের ১৯৭১ আর্কাইভ", "email": sender_email},
        "to": [{"email": recipient_email}],
        "subject": subject,
        "textContent": body_text,
    }
    req = urllib.request.Request(
        BREVO_SMTP_API_URL,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "accept": "application/json",
            "api-key": api_key,
            "content-type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status >= 400:
            raise OSError(f"Brevo API HTTP {resp.status}")


def _send_via_smtp(
    *,
    host: str,
    port: int,
    user: str,
    password: str,
    sender_email: str,
    recipient_email: str,
    subject: str,
    body_text: str,
) -> None:
    msg = EmailMessage()
    msg["From"] = sender_email
    msg["To"] = recipient_email
    msg["Subject"] = subject
    msg.set_content(body_text, subtype="plain", charset="utf-8")

    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)


def is_email_delivery_configured() -> bool:
    """True only when a real mail provider is set, so the page never offers a code it cannot send."""
    if (os.getenv("BREVO_API_KEY") or "").strip():
        return True
    return all((os.getenv(k) or "").strip() for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS"))


def _dispatch_otp_email(
    recipient_email: str,
    code: str,
    *,
    mailer: Callable[..., Any] | None = None,
) -> str:
    subject = "আমাদের ১৯৭১ আর্কাইভ: আপনার ৬ অঙ্কের যাচাই কোড"
    body_text = (
        "আসসালামু আলাইকুম / শুভেচ্ছা,\n\n"
        f"আমাদের ১৯৭১ নাগরিক আর্কাইভে আপনার ৬ অঙ্কের যাচাই কোড হলো: {code}\n\n"
        "এই কোডটি আগামী ১০ মিনিট কার্যকর থাকবে এবং একবারই ব্যবহার করা যাবে।\n"
        "আপনার ইমেইল ঠিকানা কখনো জনসমক্ষে প্রকাশ করা হবে না।\n\n"
        "ধন্যবাদ,\n"
        "আমাদের ১৯৭১ সম্পাদকীয় ডেস্ক\n"
    )
    if mailer is not None:
        _invoke_callable_flex(mailer, recipient_email, code, subject, body_text)
        return "custom_mailer"

    sender_email = required_setting("RECKONING_1971_DESK_EMAIL")
    brevo_key = (os.getenv("BREVO_API_KEY") or "").strip()
    if brevo_key:
        _send_via_brevo(
            api_key=brevo_key,
            sender_email=sender_email,
            recipient_email=recipient_email,
            subject=subject,
            body_text=body_text,
        )
        return "brevo_api"

    smtp_host = (os.getenv("SMTP_HOST") or "").strip()
    smtp_user = (os.getenv("SMTP_USER") or "").strip()
    smtp_pass = (os.getenv("SMTP_PASS") or "").strip()
    if smtp_host and smtp_user and smtp_pass:
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        _send_via_smtp(
            host=smtp_host,
            port=smtp_port,
            user=smtp_user,
            password=smtp_pass,
            sender_email=sender_email,
            recipient_email=recipient_email,
            subject=subject,
            body_text=body_text,
        )
        return "smtp"

    logger.info(
        "Email OTP dry-run (no BREVO_API_KEY/SMTP configured) for %s",
        mask_email(recipient_email),
    )
    return "dry_run_unconfigured"


def request_email_otp(
    db_path: str | Path | None,
    email: str,
    client_ip: str | None,
    *,
    mailer: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Generate and dispatch a 6-digit single-use Email OTP stored strictly as salted SHA-256."""
    norm_email = normalize_email(email)
    if not is_valid_email_syntax(norm_email):
        return {
            "ok": False,
            "error": "INVALID_EMAIL",
            "message_bn": "অনুগ্রহ করে একটি সঠিক ইমেইল ঠিকানা লিখুন।",
        }
    if is_disposable_email(norm_email):
        return {
            "ok": False,
            "error": "DISPOSABLE_EMAIL",
            "message_bn": "অস্থায়ী বা একবার ব্যবহারের ইমেইল গ্রহণযোগ্য নয়। আপনার নিয়মিত ইমেইল দিন।",
        }

    if mailer is None and not is_email_delivery_configured():
        return {
            "ok": False,
            "error": "EMAIL_DELIVERY_UNAVAILABLE",
            "message_bn": "ইমেইল কোড এখন পাঠানো যাচ্ছে না। গুগল দিয়ে যাচাই করুন, অথবা যাচাই ছাড়াই নাম জমা দিন।",
        }

    email_hash = salted_sha256(norm_email, "contact")
    ip_hash = salted_sha256(_ip_bucket(client_ip), "otp_ip")
    now = _now_epoch()
    window_start = now - OTP_RATE_WINDOW_SECONDS

    with _identity_db_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        email_count = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM identity_email_otps
                WHERE email_hash = ? AND created_at >= ?
                """,
                (email_hash, window_start),
            ).fetchone()[0]
        )
        if email_count >= OTP_MAX_PER_EMAIL_WINDOW:
            return {
                "ok": False,
                "error": "RATE_LIMITED_EMAIL",
                "retry_after": OTP_RATE_WINDOW_SECONDS,
                "message_bn": "এই ইমেইলে অল্প সময়ে একাধিক কোড পাঠানো হয়েছে। ১৫ মিনিট পর আবার চেষ্টা করুন।",
            }

        ip_count = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM identity_email_otps
                WHERE client_ip_hash = ? AND created_at >= ?
                """,
                (ip_hash, window_start),
            ).fetchone()[0]
        )
        if ip_count >= OTP_MAX_PER_IP_WINDOW:
            return {
                "ok": False,
                "error": "RATE_LIMITED_IP",
                "retry_after": OTP_RATE_WINDOW_SECONDS,
                "message_bn": "অল্প সময়ে অনেক কোড অনুরোধ পাঠানো হয়েছে। ১৫ মিনিট পর আবার চেষ্টা করুন।",
            }

        code = f"{secrets.randbelow(1_000_000):06d}"
        otp_hash = salted_sha256(f"{email_hash}:{code}", "email_otp")
        expires_at = now + OTP_TTL_SECONDS

        conn.execute(
            """
            INSERT INTO identity_email_otps (
                email_hash, otp_hash, expires_at, attempts, consumed, client_ip_hash, created_at
            ) VALUES (?, ?, ?, 0, 0, ?, ?)
            """,
            (email_hash, otp_hash, expires_at, ip_hash, now),
        )
        conn.commit()

    try:
        delivery_mode = _dispatch_otp_email(norm_email, code, mailer=mailer)
    except (urllib.error.URLError, smtplib.SMTPException, OSError, ValueError, RuntimeError) as exc:
        logger.warning("Email OTP dispatch error: %s", type(exc).__name__)
        return {
            "ok": False,
            "error": "OTP_DELIVERY_FAILED",
            "message_bn": "ইমেইল পাঠাতে সাময়িক সমস্যা হয়েছে। কিছুক্ষণ পর আবার চেষ্টা করুন।",
        }

    return {
        "ok": True,
        "masked_email": mask_email(norm_email),
        "expires_in_sec": OTP_TTL_SECONDS,
        "delivery_mode": delivery_mode,
        "message_bn": "আপনার ইমেইলে ৬ অঙ্কের যাচাই কোড পাঠানো হয়েছে। কোডটি ১০ মিনিট কার্যকর থাকবে।",
    }


def verify_email_otp(
    db_path: str | Path | None,
    email: str,
    code: str,
) -> dict[str, Any]:
    """Verify a 6-digit Email OTP with constant-time comparison, 5-attempt lockout & single-use."""
    norm_email = normalize_email(email)
    if not is_valid_email_syntax(norm_email):
        return {
            "verified": False,
            "error": "INVALID_EMAIL",
            "message_bn": "ইমেইল ঠিকানা সঠিক নয়।",
        }

    code_ascii = re.sub(r"\s+", "", str(code or "").translate(_BN_TO_ASCII_DIGITS))
    if not re.match(r"^\d{6}$", code_ascii):
        return {
            "verified": False,
            "error": "INVALID_OTP_FORMAT",
            "message_bn": "অনুগ্রহ করে ৬ অঙ্কের সঠিক কোড লিখুন।",
        }

    email_hash = salted_sha256(norm_email, "contact")
    candidate_hash = salted_sha256(f"{email_hash}:{code_ascii}", "email_otp")
    now = _now_epoch()

    with _identity_db_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, otp_hash, expires_at, attempts, consumed
            FROM identity_email_otps
            WHERE email_hash = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (email_hash,),
        ).fetchone()

        if row is None:
            return {
                "verified": False,
                "error": "OTP_NOT_FOUND",
                "message_bn": "কোনো সক্রিয় যাচাই কোড পাওয়া যায়নি। অনুগ্রহ করে নতুন কোড পাঠান।",
            }

        row_id = int(row["id"])
        attempts = int(row["attempts"])
        consumed = int(row["consumed"])
        expires_at = float(row["expires_at"])

        if attempts >= OTP_MAX_ATTEMPTS:
            return {
                "verified": False,
                "error": "OTP_LOCKED",
                "message_bn": "অনেকবার ভুল কোড দেওয়া হয়েছে। অনুগ্রহ করে নতুন কোড পাঠান।",
            }

        if consumed:
            return {
                "verified": False,
                "error": "OTP_ALREADY_USED",
                "message_bn": "এই কোডটি ইতিমধ্যে ব্যবহৃত হয়েছে। নতুন কোড পাঠান।",
            }

        if now > expires_at:
            return {
                "verified": False,
                "error": "OTP_EXPIRED",
                "message_bn": "কোডটির মেয়াদ শেষ হয়ে গেছে। অনুগ্রহ করে নতুন কোড পাঠান।",
            }

        # Count the guess before checking it, so parallel guesses cannot pass the limit.
        counted = conn.execute(
            "UPDATE identity_email_otps SET attempts = attempts + 1 "
            "WHERE id = ? AND attempts < ? AND consumed = 0",
            (row_id, OTP_MAX_ATTEMPTS),
        ).rowcount
        row_after = conn.execute(
            "SELECT attempts, consumed FROM identity_email_otps WHERE id = ?", (row_id,)
        ).fetchone()
        new_attempts = int(row_after["attempts"])
        was_consumed = int(row_after["consumed"])
        conn.commit()
        if counted != 1:
            if was_consumed:
                return {
                    "verified": False,
                    "error": "OTP_ALREADY_USED",
                    "message_bn": "এই কোডটি ইতিমধ্যে ব্যবহৃত হয়েছে। নতুন কোড পাঠান।",
                }
            return {
                "verified": False,
                "error": "OTP_LOCKED",
                "message_bn": "অনেকবার ভুল কোড দেওয়া হয়েছে। অনুগ্রহ করে নতুন কোড পাঠান।",
            }

        if not hmac.compare_digest(str(row["otp_hash"]), candidate_hash):
            if new_attempts >= OTP_MAX_ATTEMPTS:
                return {
                    "verified": False,
                    "error": "OTP_LOCKED",
                    "attempts_remaining": 0,
                    "message_bn": "পাঁচবার ভুল কোড দেওয়া হয়েছে। অনুগ্রহ করে নতুন কোড পাঠান।",
                }
            return {
                "verified": False,
                "error": "OTP_INVALID",
                "attempts_remaining": max(0, OTP_MAX_ATTEMPTS - new_attempts),
                "message_bn": "কোডটি মেলেনি। অনুগ্রহ করে আবার দেখে লিখুন।",
            }

        cur = conn.execute(
            "UPDATE identity_email_otps SET consumed = 1 WHERE id = ? AND consumed = 0",
            (row_id,),
        )
        conn.commit()
        if cur.rowcount != 1:
            return {
                "verified": False,
                "error": "OTP_ALREADY_USED",
                "message_bn": "এই কোডটি ইতিমধ্যে ব্যবহৃত হয়েছে। নতুন কোড পাঠান।",
            }

    masked = mask_email(norm_email)
    identity_token = issue_identity_token(
        verification_method="email_otp",
        contact_hash=email_hash,
        email=norm_email,
        masked_email=masked,
    )
    return {
        "verified": True,
        "verification_method": "email_otp",
        "contact_hash": email_hash,
        "masked_email": masked,
        "identity_token": identity_token,
        "expires_in_sec": IDENTITY_TOKEN_TTL_SECONDS,
    }


# ── Partner Custodian Codes ──────────────────────────────────────────────────


def register_partner_code(
    db_path: str | Path | None,
    code: str,
    org_name: str,
    org_type: str = "partner",
    *,
    active: bool = True,
) -> str:
    """Register or update a hashed partner/custodian code in SQLite."""
    code_norm = str(code or "").strip().upper()
    if not code_norm:
        raise ValueError("Partner code cannot be empty")
    code_hash = salted_sha256(code_norm, "partner_code")
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _identity_db_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO partner_custodian_codes (code_hash, org_name, org_type, active, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(code_hash) DO UPDATE SET
                org_name = excluded.org_name,
                org_type = excluded.org_type,
                active = excluded.active
            """,
            (code_hash, org_name.strip(), org_type.strip() or "partner", 1 if active else 0, now_iso),
        )
        conn.commit()
    return code_hash


def verify_partner_code(
    db_path: str | Path | None,
    code: str,
) -> dict[str, Any] | None:
    """Verify a partner/custodian code against env JSON and SQLite `partner_custodian_codes`."""
    code_raw = str(code or "").strip()
    if not code_raw:
        return None
    code_upper = code_raw.upper()

    matched_org = ""
    matched_type = ""

    # 1. Check RECKONING_1971_PARTNER_CODES_JSON env var
    env_raw = (os.getenv("RECKONING_1971_PARTNER_CODES_JSON") or "").strip()
    if env_raw:
        try:
            env_map = json.loads(env_raw)
        except json.JSONDecodeError:
            env_map = {}
        if isinstance(env_map, dict):
            for candidate_code, meta in env_map.items():
                if not isinstance(candidate_code, str) or not isinstance(meta, dict):
                    continue
                if hmac.compare_digest(
                    candidate_code.strip().upper().encode("utf-8", "replace"), code_upper.encode("utf-8", "replace")
                ):
                    if meta.get("active", True):
                        matched_org = str(meta.get("org_name") or "").strip()
                        matched_type = str(meta.get("org_type") or "partner").strip()
                    break

    # 2. Check partner_custodian_codes SQLite table
    if not matched_org:
        hash_upper = salted_sha256(code_upper, "partner_code")
        hash_raw = salted_sha256(code_raw, "partner_code")
        with _identity_db_connection(db_path) as conn:
            row = conn.execute(
                """
                SELECT org_name, org_type, active
                FROM partner_custodian_codes
                WHERE code_hash IN (?, ?) AND active = 1
                LIMIT 1
                """,
                (hash_upper, hash_raw),
            ).fetchone()
            if row is not None:
                matched_org = str(row["org_name"] or "").strip()
                matched_type = str(row["org_type"] or "partner").strip()

    if not matched_org:
        return None

    contact_hash = salted_sha256(f"partner:{matched_org}:{code_upper}", "contact")
    identity_token = issue_identity_token(
        verification_method="partner_custodian",
        contact_hash=contact_hash,
        custodian_org=matched_org,
        org_type=matched_type,
    )
    return {
        "verified": True,
        "verification_method": "partner_custodian",
        "custodian_org": matched_org,
        "org_type": matched_type,
        "contact_hash": contact_hash,
        "identity_token": identity_token,
    }


# ── Private Submitter Contact Storage ────────────────────────────────────────


def store_private_contact(
    db_path: str | Path | None,
    record_id: str,
    record_table: str,
    *,
    email: str | None = None,
    phone_e164: str | None = None,
    contact_hash: str = "",
    verification_method: str = "unverified",
    custodian_org: str = "",
) -> int:
    """Persist private callback contact strictly in `private_submitter_contacts`."""
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    email_clean = normalize_email(email) if email else ""
    phone_clean = str(phone_e164 or "").strip()
    with _identity_db_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO private_submitter_contacts (
                record_id, record_table, contact_hash, email_raw, phone_e164,
                verification_method, custodian_org, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(record_id).strip(),
                str(record_table).strip(),
                str(contact_hash or "").strip(),
                email_clean,
                phone_clean,
                str(verification_method or "unverified").strip(),
                str(custodian_org or "").strip(),
                now_iso,
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)


def lookup_private_contact_flags(
    db_path: str | Path | None,
    record_ids: list[str],
) -> dict[str, dict[str, Any]]:
    """Return non-PII moderator summary flags for a batch of record IDs."""
    if not record_ids:
        return {}
    clean_ids = list(dict.fromkeys(str(r).strip() for r in record_ids if str(r).strip()))
    if not clean_ids:
        return {}
    result: dict[str, dict[str, Any]] = {}
    batch_size = 500
    with _identity_db_connection(db_path) as conn:
        for start in range(0, len(clean_ids), batch_size):
            chunk = clean_ids[start : start + batch_size]
            placeholders = ", ".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT record_id, verification_method, custodian_org,
                       CASE WHEN email_raw != '' OR phone_e164 != '' OR verification_method != 'unverified'
                            THEN 1 ELSE 0 END AS has_contact
                FROM private_submitter_contacts
                WHERE record_id IN ({placeholders})
                ORDER BY id DESC
                """,
                chunk,
            ).fetchall()
            for row in rows:
                rid = str(row["record_id"])
                if rid not in result:
                    method = str(row["verification_method"] or "unverified")
                    result[rid] = {
                        "verification_method": method,
                        "custodian_org": str(row["custodian_org"] or ""),
                        "has_verified_contact": bool(row["has_contact"]) or method != "unverified",
                    }
    return result


# ── SQLite-Persistent Per-Day Anti-Brigade Submission Quotas ─────────────────

DEFAULT_DAILY_ACCOUNT_CAP = 5
DEFAULT_DAILY_PARTNER_CAP = 50
DEFAULT_DAILY_UNVERIFIED_IP_CAP = 20
DEFAULT_DAILY_IP_HARD_CAP = 25
DEFAULT_DAILY_TARGET_CAP = 10
DEFAULT_DAILY_GLOBAL_CAP = 500


class DailySubmissionQuotaError(RuntimeError):
    """Raised when a citizen, IP, target settlement, or global daily submission cap is exceeded."""

    def __init__(
        self,
        *,
        code: str,
        scope: str,
        limit: int,
        used: int,
        retry_after_seconds: int,
        message_bn: str,
        message_en: str,
    ) -> None:
        super().__init__(message_en)
        self.code = code
        self.scope = scope
        self.limit = int(limit)
        self.used = int(used)
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self.message_bn = message_bn
        self.message_en = message_en


def _env_positive_int(name: str, default: int) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 0 else default
    except ValueError:
        return default


def get_daily_submission_limits() -> dict[str, int]:
    """Return active UTC per-day anti-brigade submission caps."""
    return {
        "account_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_ACCOUNT_CAP", DEFAULT_DAILY_ACCOUNT_CAP
        ),
        "partner_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_PARTNER_CAP", DEFAULT_DAILY_PARTNER_CAP
        ),
        "unverified_ip_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_UNVERIFIED_IP_CAP", DEFAULT_DAILY_UNVERIFIED_IP_CAP
        ),
        "ip_hard_cap_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_IP_HARD_CAP", DEFAULT_DAILY_IP_HARD_CAP
        ),
        "per_target_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_TARGET_CAP", DEFAULT_DAILY_TARGET_CAP
        ),
        "global_citizen_per_day": _env_positive_int(
            "RECKONING_1971_DAILY_GLOBAL_CAP", DEFAULT_DAILY_GLOBAL_CAP
        ),
    }


def _utc_quota_date_and_retry_after() -> tuple[str, int, str]:
    now_epoch = _now_epoch()
    now_dt = datetime.fromtimestamp(now_epoch, tz=UTC)
    quota_date = now_dt.strftime("%Y-%m-%d")
    seconds_today = now_dt.hour * 3600 + now_dt.minute * 60 + now_dt.second
    retry_after = max(60, 86400 - seconds_today)
    return quota_date, retry_after, now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_target_key(target_key: str | None) -> str:
    cleaned = re.sub(r"\s+", " ", str(target_key or "").strip().lower())
    return cleaned[:160]


def _bn_digits(value: int) -> str:
    return str(value).translate(str.maketrans("0123456789", "০১২৩৪৫৬৭৮৯"))


def _evaluate_daily_quota_conn(
    conn: sqlite3.Connection,
    *,
    quota_date: str,
    retry_after: int,
    actor_key: str,
    ip_hash: str,
    target_key: str,
    verification_method: str,
    is_partner: bool,
) -> dict[str, Any]:
    limits = get_daily_submission_limits()

    if is_partner:
        partner_cap = limits["partner_per_day"]
        used_partner = int(
            conn.execute(
                "SELECT COUNT(*) FROM daily_submission_quota_log "
                "WHERE quota_date = ? AND actor_key = ?",
                (quota_date, actor_key),
            ).fetchone()[0]
        )
        if partner_cap > 0 and used_partner >= partner_cap:
            raise DailySubmissionQuotaError(
                code="DAILY_PARTNER_QUOTA_EXCEEDED",
                scope="partner",
                limit=partner_cap,
                used=used_partner,
                retry_after_seconds=retry_after,
                message_bn=(
                    f"এই সংস্থার আজকের দৈনিক জমার সীমা ({_bn_digits(partner_cap)}টি প্রতিবেদন) পূর্ণ হয়েছে। "
                    "আগামীকাল পুনরায় জমা দিতে পারবেন।"
                ),
                message_en=f"Daily partner submission limit ({partner_cap}/day) reached.",
            )
        return {
            "allowed": True,
            "quota_date": quota_date,
            "scope": "partner",
            "used": used_partner,
            "limit": partner_cap,
            "remaining": max(0, partner_cap - used_partner),
        }

    # 1. Global normal-citizen daily circuit breaker (stops coordinated brigade floods)
    global_cap = limits["global_citizen_per_day"]
    if global_cap > 0:
        used_global = int(
            conn.execute(
                "SELECT COUNT(*) FROM daily_submission_quota_log "
                "WHERE quota_date = ? AND is_partner = 0",
                (quota_date,),
            ).fetchone()[0]
        )
        if used_global >= global_cap:
            raise DailySubmissionQuotaError(
                code="DAILY_GLOBAL_QUOTA_EXCEEDED",
                scope="global",
                limit=global_cap,
                used=used_global,
                retry_after_seconds=retry_after,
                message_bn=(
                    "আজকের জাতীয় নাগরিক প্রতিবেদন গ্রহণের দৈনিক সীমা পূর্ণ হয়েছে। "
                    f"আগামীকাল পুনরায় চেষ্টা করুন অথবা {required_setting('RECKONING_1971_DESK_EMAIL')} ঠিকানায় পাঠান।"
                ),
                message_en=(
                    f"Daily citizen submission circuit breaker ({global_cap}/day) reached. "
                    "Please retry tomorrow."
                ),
            )

    # 2. Verified account vs unverified IP daily cap
    is_verified_citizen = verification_method in ("google_oauth", "email_otp") and actor_key.startswith(
        "acct:"
    )
    if is_verified_citizen:
        acct_cap = limits["account_per_day"]
        used_acct = int(
            conn.execute(
                "SELECT COUNT(*) FROM daily_submission_quota_log "
                "WHERE quota_date = ? AND actor_key = ?",
                (quota_date, actor_key),
            ).fetchone()[0]
        )
        if acct_cap > 0 and used_acct >= acct_cap:
            raise DailySubmissionQuotaError(
                code="DAILY_ACCOUNT_QUOTA_EXCEEDED",
                scope="account",
                limit=acct_cap,
                used=used_acct,
                retry_after_seconds=retry_after,
                message_bn=(
                    f"একটি যাচাইকৃত অ্যাকাউন্ট থেকে দিনে সর্বোচ্চ {_bn_digits(acct_cap)}টি প্রতিবেদন জমা দেওয়া যায়। "
                    f"আগামীকাল আবার জমা দিন অথবা একসাথে বেশি নথি পাঠাতে {required_setting('RECKONING_1971_DESK_EMAIL')}-এ যোগাযোগ করুন।"
                ),
                message_en=(
                    f"Daily verified-account submission limit ({acct_cap}/day) reached."
                ),
            )
    else:
        unverified_cap = limits["unverified_ip_per_day"]
        used_unverified = int(
            conn.execute(
                "SELECT COUNT(*) FROM daily_submission_quota_log "
                "WHERE quota_date = ? AND ip_hash = ? AND verification_method = 'unverified'",
                (quota_date, ip_hash),
            ).fetchone()[0]
        )
        if unverified_cap > 0 and used_unverified >= unverified_cap:
            raise DailySubmissionQuotaError(
                code="DAILY_UNVERIFIED_IP_QUOTA_EXCEEDED",
                scope="unverified_ip",
                limit=unverified_cap,
                used=used_unverified,
                retry_after_seconds=retry_after,
                message_bn=(
                    f"পরিচয় যাচাই ছাড়া এই সংযোগ থেকে দিনে সর্বোচ্চ {_bn_digits(unverified_cap)}টি প্রতিবেদন জমা দেওয়া যায়। "
                    "আরও প্রতিবেদন জমা দিতে গুগল দিয়ে যাচাই করুন।"
                ),
                message_en=(
                    f"Daily unverified IP submission limit ({unverified_cap}/day) reached. "
                    "Verify via Google or Email OTP for higher daily allowance."
                ),
            )

    # 3. Hard per-IP daily ceiling (blocks multi-account brigading from one IP/NAT/VPN exit)
    ip_hard_cap = limits["ip_hard_cap_per_day"]
    used_ip = int(
        conn.execute(
            "SELECT COUNT(*) FROM daily_submission_quota_log "
            "WHERE quota_date = ? AND ip_hash = ? AND is_partner = 0",
            (quota_date, ip_hash),
        ).fetchone()[0]
    )
    if ip_hard_cap > 0 and used_ip >= ip_hard_cap:
        raise DailySubmissionQuotaError(
            code="DAILY_IP_HARD_QUOTA_EXCEEDED",
            scope="ip",
            limit=ip_hard_cap,
            used=used_ip,
            retry_after_seconds=retry_after,
            message_bn=(
                "এই ইন্টারনেট সংযোগ থেকে আজকের সর্বোচ্চ প্রতিবেদন সীমা পূর্ণ হয়েছে। "
                "আগামীকাল পুনরায় চেষ্টা করুন।"
            ),
            message_en=f"Daily IP hard submission limit ({ip_hard_cap}/day) reached.",
        )

    # 4. Per-target settlement / geo-unit anti-brigading cap
    target_cap = limits["per_target_per_day"]
    if target_cap > 0 and target_key:
        used_target = int(
            conn.execute(
                "SELECT COUNT(*) FROM daily_submission_quota_log "
                "WHERE quota_date = ? AND target_key = ? AND is_partner = 0",
                (quota_date, target_key),
            ).fetchone()[0]
        )
        if used_target >= target_cap:
            raise DailySubmissionQuotaError(
                code="DAILY_TARGET_QUOTA_EXCEEDED",
                scope="target",
                limit=target_cap,
                used=used_target,
                retry_after_seconds=retry_after,
                message_bn=(
                    "এই গ্রাম বা এলাকার জন্য আজকের সর্বোচ্চ প্রতিবেদন সীমা পূর্ণ হয়েছে। "
                    "সম্পাদকীয় যাচাইয়ের পর আগামীকাল পুনরায় তথ্য যুক্ত করা যাবে।"
                ),
                message_en=(
                    f"Daily per-location submission cap ({target_cap}/day) reached for this target."
                ),
            )

    return {
        "allowed": True,
        "quota_date": quota_date,
        "scope": "account" if is_verified_citizen else "unverified_ip",
        "used_ip": used_ip,
        "limits": limits,
    }


def _ip_bucket(client_ip: str) -> str:
    """One home connection owns a whole IPv6 /64, so count that as one address."""
    raw = str(client_ip or "unknown").strip().lower() or "unknown"
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if ip.version == 6 and ip.ipv4_mapped is None:
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _resolve_daily_actor_keys(
    *,
    client_ip: str,
    verification_method: str,
    contact_hash: str,
) -> tuple[str, str, bool]:
    ip_hash = salted_sha256(_ip_bucket(client_ip), "daily_ip")
    method = str(verification_method or "unverified").strip().lower()
    is_partner = method == "partner_custodian"
    clean_ch = str(contact_hash or "").strip()
    if is_partner and clean_ch:
        actor_key = f"partner:{clean_ch}"
    elif method in ("google_oauth", "email_otp") and clean_ch:
        actor_key = f"acct:{clean_ch}"
    else:
        actor_key = f"ip:{ip_hash}"
    return actor_key, ip_hash, is_partner


def check_daily_submission_quota(
    db_path: str | Path | None,
    *,
    client_ip: str,
    verification_method: str = "unverified",
    contact_hash: str = "",
    target_key: str = "",
) -> dict[str, Any]:
    """Read-only check against UTC daily anti-brigade submission caps."""
    quota_date, retry_after, _ = _utc_quota_date_and_retry_after()
    actor_key, ip_hash, is_partner = _resolve_daily_actor_keys(
        client_ip=client_ip,
        verification_method=verification_method,
        contact_hash=contact_hash,
    )
    norm_target = _normalize_target_key(target_key)
    with _identity_db_connection(db_path) as conn:
        return _evaluate_daily_quota_conn(
            conn,
            quota_date=quota_date,
            retry_after=retry_after,
            actor_key=actor_key,
            ip_hash=ip_hash,
            target_key=norm_target,
            verification_method=str(verification_method or "unverified").strip().lower(),
            is_partner=is_partner,
        )


def record_daily_submission_quota(
    db_path: str | Path | None,
    *,
    client_ip: str,
    verification_method: str = "unverified",
    contact_hash: str = "",
    target_key: str = "",
    endpoint: str = "submit",
    enforce: bool = True,
) -> dict[str, Any]:
    """Atomically check (when enforce=True) and record a daily submission event in SQLite."""
    quota_date, retry_after, now_iso = _utc_quota_date_and_retry_after()
    actor_key, ip_hash, is_partner = _resolve_daily_actor_keys(
        client_ip=client_ip,
        verification_method=verification_method,
        contact_hash=contact_hash,
    )
    norm_target = _normalize_target_key(target_key)
    method = str(verification_method or "unverified").strip().lower()
    with _identity_db_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            summary: dict[str, Any] = {"allowed": True, "quota_date": quota_date}
            if enforce:
                summary = _evaluate_daily_quota_conn(
                    conn,
                    quota_date=quota_date,
                    retry_after=retry_after,
                    actor_key=actor_key,
                    ip_hash=ip_hash,
                    target_key=norm_target,
                    verification_method=method,
                    is_partner=is_partner,
                )
            cur = conn.execute(
                """
                INSERT INTO daily_submission_quota_log (
                    quota_date, actor_key, ip_hash, target_key,
                    verification_method, is_partner, endpoint, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    quota_date,
                    actor_key,
                    ip_hash,
                    norm_target,
                    method,
                    1 if is_partner else 0,
                    str(endpoint or "submit")[:40],
                    now_iso,
                ),
            )
            conn.commit()
            summary["recorded"] = True
            summary["quota_rowid"] = cur.lastrowid
            return summary
        except Exception:
            conn.rollback()
            raise


def release_daily_submission_quota(db_path: str | Path | None, rowid: int) -> None:
    """Give back a reserved slot when the report was refused."""
    with _identity_db_connection(db_path) as conn:
        conn.execute("DELETE FROM daily_submission_quota_log WHERE rowid = ?", (rowid,))
        conn.commit()


# ── Safe Public Configuration ────────────────────────────────────────────────


def get_public_auth_config() -> dict[str, Any]:
    """Return strictly public-safe authentication configuration metadata (zero secrets)."""
    turnstile_site_key = (
        os.getenv("RECKONING_1971_TURNSTILE_SITE_KEY")
        or os.getenv("TURNSTILE_SITE_KEY")
        or ""
    ).strip()
    turnstile_secret_set = bool(
        (
            os.getenv("RECKONING_1971_TURNSTILE_SECRET_KEY")
            or os.getenv("TURNSTILE_SECRET_KEY")
            or ""
        ).strip()
    )
    google_client_id = (
        os.getenv("RECKONING_1971_GOOGLE_CLIENT_ID")
        or os.getenv("GOOGLE_CLIENT_ID")
        or ""
    ).strip()
    desk_email = required_setting("RECKONING_1971_DESK_EMAIL")

    return {
        "turnstile_site_key": turnstile_site_key,
        "turnstile_required": turnstile_secret_set,
        "google_client_id": google_client_id,
        "google_enabled": bool(google_client_id),
        "email_otp_enabled": is_email_delivery_configured(),
        "partner_codes_enabled": True,
        "desk_email": desk_email,
        "sms_otp_enabled": False,
        "daily_submission_limits": get_daily_submission_limits(),
        "sms_otp_policy_note": (
            "সবার জন্য বিনামূল্যে ও সহজ প্রবেশাধিকার বজায় রাখতে এসএমএসের বদলে "
            "ইমেইল কোড ও সরাসরি যাচাই ব্যবস্থা চালু রাখা হয়েছে।"
        ),
    }
