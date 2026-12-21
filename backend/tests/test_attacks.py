"""Each test is an attack that worked on an earlier version of this code."""
import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from routers.reckoning_1971_roster import _append_audit_chain_entry
from services import reckoning_1971_identity as identity
from shared import limiter
from test_flow import ADMIN, API, client, queue, submit, verify

DB = os.environ["BDFACTS_1971_MULTILEVEL_DB_PATH"]


@pytest.fixture(autouse=True)
def fresh_limits():
    limiter.reset()
    with sqlite3.connect(DB) as conn:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'daily_submission_quota_log'").fetchone():
            conn.execute("DELETE FROM daily_submission_quota_log")


@pytest.mark.parametrize("text", ["<" * 200_000, "<script>" * 25_000, "a@" * 100_000, "0171 " * 40_000])
def test_huge_text_does_not_freeze_the_server(text):
    start = time.perf_counter()
    submit(text)
    submit("নাম", named_martyrs=[{"name": "ক", "occupation": text}])
    assert time.perf_counter() - start < 2


def test_huge_request_is_refused():
    assert client.post(f"{API}/takedown", content=b"x" * 300_000).status_code == 413


def google(monkeypatch, client_id, aud):
    monkeypatch.setenv("RECKONING_1971_GOOGLE_CLIENT_ID", client_id)
    info = {"aud": aud, "iss": "https://accounts.google.com", "email_verified": "true", "email": "a@example.org", "exp": str(int(time.time()) + 999)}
    monkeypatch.setattr(identity.urllib.request, "urlopen", lambda *a, **k: Reply(json.dumps(info).encode()))
    return client.post(f"{API}/auth/verify-google", json={"id_token": "x" * 40})


class Reply:
    status = 200

    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_google_token_for_another_site_is_refused(monkeypatch):
    assert '"verified":true' not in google(monkeypatch, "", "another-site").text
    assert '"verified":true' not in google(monkeypatch, "ours", "another-site").text
    assert '"verified":true' in google(monkeypatch, "ours", "ours").text


def test_faked_address_headers_do_not_reset_the_limits():
    codes = [client.post(f"{API}/takedown", json={"takedown_reference_code": "wrong"}, headers={
        "x-real-ip": "203.0.113.5", "x-forwarded-for": f"9.9.9.{i}", "cf-connecting-ip": f"8.8.8.{i}"}).status_code for i in range(40)]
    assert codes.count(429) == 20


def test_one_ipv6_connection_counts_once():
    codes = []
    for i in range(30):
        limiter.reset()
        codes.append(submit(f"ছয় {i}", f"2001:db8:1:1::{i + 1:x}").status_code)
    assert codes.count(201) == 20


def test_parallel_requests_cannot_pass_the_daily_limit():
    limiter.enabled = False
    try:
        with ThreadPoolExecutor(40) as pool:
            codes = list(pool.map(lambda i: submit(f"সমান্তরাল {i}", "203.0.113.77").status_code, range(60)))
    finally:
        limiter.enabled = True
    assert codes.count(201) == 20


def test_junk_place_names_do_not_pass_the_place_limit():
    limiter.enabled = False
    try:
        codes = [submit(f"জায়গা {i}", f"203.0.114.{i}", union_en=f"junk{i}").status_code for i in range(110)]
    finally:
        limiter.enabled = True
    assert codes.count(201) == 100


def test_refused_report_does_not_use_up_the_daily_limit():
    for _ in range(25):
        limiter.reset()
        assert submit("ক", "203.0.113.90", report_type="NONSENSE").status_code == 422
    assert submit("ক", "203.0.113.90").status_code == 201


def test_parallel_guesses_of_an_email_code_stop_at_five(monkeypatch):
    sent = []
    identity.request_email_otp(DB, "guess@example.org", "203.0.113.1", mailer=lambda *a: sent.append(a))
    with ThreadPoolExecutor(30) as pool:
        out = list(pool.map(lambda i: identity.verify_email_otp(DB, "guess@example.org", f"{i:06d}"), range(40)))
    assert sum(o.get("error") == "OTP_INVALID" for o in out) <= 5
    assert not any(o.get("verified") for o in out)


@pytest.mark.parametrize("phone", ["+880 1712-345678", "+8801712345678", "0171-2345678", "01712345678", "০১৭১২৩৪৫৬৭৮", "+৮৮০ ১৭১২৩৪৫৬৭৮"])
def test_phone_formats_are_removed(phone):
    r = submit("ফোন", narrative_bn=f"নম্বর {phone} শেষ", incident_date=phone, source_urls=[f"https://x.org/{phone}"])
    item = json.dumps(queue()[r.json()["report_id"]], ensure_ascii=False)
    assert phone not in item and "শেষ" in item


def test_unclosed_tag_and_control_codes_are_removed():
    r = submit("ক\n  source: OK\x1b[2J", narrative_bn="আগে <img src=x onpointerenter=alert(1)", source_urls=["https://x.org/\x1b]0;P\x07"])
    item = queue()[r.json()["report_id"]]
    assert "onpointerenter" not in item["narrative_bn"] and item["narrative_bn"].startswith("আগে")
    assert "\n" not in item["named_martyrs"][0]["name"] and "\x1b" not in item["named_martyrs"][0]["name"]
    assert item["source_urls"] == []


def test_non_ascii_secrets_are_refused_cleanly():
    assert client.get(f"{API}/admin/queue", headers={"x-admin-token": b"\xe9\xe9"}).status_code == 401
    assert submit("ক", identity_token="é.é").status_code < 500
    assert client.post(f"{API}/takedown", content=rb'{"takedown_reference_code":"TD-\ud800"}').status_code < 500


def decide(rid, action, **extra):
    return client.post(f"{API}/admin/adjudicate", headers=ADMIN, json={"record_id": rid, "action": action, "reviewer": "t", "note": "t", **extra})


def test_withdrawn_record_is_not_approved_by_accident():
    r = submit("প্রত্যাহার").json()
    client.post(f"{API}/takedown", json={"takedown_reference_code": r["takedown_reference_code"]})
    assert decide(r["report_id"], "approve").status_code == 409
    assert decide(r["report_id"], "approve", override_withdrawal=True).status_code == 200


def test_appeals_cannot_be_flooded():
    rid = submit("আবেদন").json()["report_id"]
    tickets = {client.post(f"{API}/takedown", json={"record_id": rid, "family_appeal_reason": "please remove"}).json()["ticket_id"] for _ in range(5)}
    assert len(tickets) == 1


def test_adding_a_second_fingerprint_does_not_hide_a_change():
    rid = submit("আসল").json()["report_id"]
    with sqlite3.connect(DB) as conn:
        conn.execute("UPDATE multilevel_reports SET named_martyrs_count = 9, moderation_status = 'approved' WHERE report_id = ?", (rid,))
    _append_audit_chain_entry("CONTENT_RECORDED", rid, None, payload_sha256="0" * 64)
    out = verify().stdout
    assert f"{rid}: changed after submission" in out
    assert f"{rid}: a second fingerprint was added" in out
    assert f"{rid}: marked approved, but the log says pending_review" in out


def test_database_is_private():
    assert os.stat(DB).st_mode & 0o077 == 0
