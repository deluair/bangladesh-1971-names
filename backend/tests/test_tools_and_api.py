"""Comprehensive tests for CLI tools, API privacy/rollup invariants, and security fixes."""

import json
import os
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import build_places
import map as map_tool
import new_env
import pytest
import review
from app import app
from fastapi.testclient import TestClient
from services import reckoning_1971_identity as identity
from services.reckoning_1971_multilevel import read_sealed_perpetrator_note_for_review
from shared import client_key, limiter

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools"

API = "/api/1971-roster"
ADMIN = {"x-admin-token": os.environ["BDFACTS_1971_ADMIN_TOKEN"]}
client = TestClient(app)


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "isolated.db"
    for var in (
        "RECKONING_1971_ROSTER_DB_PATH",
        "BDFACTS_1971_MULTILEVEL_DB_PATH",
        "BDFACTS_1971_AUDIT_DB_PATH",
        "BDFACTS_1971_DB_PATH",
    ):
        monkeypatch.setenv(var, str(db_path))
    limiter.reset()
    return db_path


def _submit(name="পরীক্ষা শহীদ", ip="198.51.100.55", **extra):
    body = {
        "geo_level": "village",
        "district_slug": "bagerhat",
        "upazila_en": "Bagerhat Sadar",
        "union_en": "Baruipara",
        "settlement_id": "VIL_01_08_142_010",
        "report_type": "INDIVIDUAL_KILLING",
        "named_martyrs": [{"name": name}],
        **extra,
    }
    return client.post(f"{API}/multilevel-submit", json=body, headers={"x-real-ip": ip})


def _adjudicate(rid, action, **extra):
    return client.post(
        f"{API}/admin/adjudicate",
        headers=ADMIN,
        json={"record_id": rid, "action": action, "reviewer": "editor", "note": "checked", **extra},
    )


def test_new_env_generates_0600_secrets_and_refuses_overwrite(tmp_path):
    (tmp_path / ".env.example").write_text((ROOT / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
    env_file = new_env.create_env(tmp_path)
    assert env_file.is_file()
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    parsed = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            parsed[k] = v

    for secret_key in (
        "BDFACTS_1971_ADMIN_TOKEN",
        "BDFACTS_1971_SEAL_SECRET",
        "RECKONING_1971_IDENTITY_HMAC_SECRET",
        "RECKONING_1971_IDENTITY_SALT",
        "ROSTER_1971_HASH_SALT",
    ):
        assert len(parsed[secret_key]) == 64
        int(parsed[secret_key], 16)
    assert parsed["RECKONING_1971_DESK_EMAIL"] == "editor@example.org"

    original = env_file.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        new_env.create_env(tmp_path)
    assert env_file.read_text(encoding="utf-8") == original


def test_build_places_builds_hierarchy_shards_and_cleans_stale(tmp_path):
    out_dir = tmp_path / "out"
    stale = out_dir / "villages-bn" / "stale-district.json"
    stale.parent.mkdir(parents=True)
    stale.write_text("{}", encoding="utf-8")

    totals = build_places.build_places(ROOT / "data" / "places.example.csv", out_dir=out_dir)
    assert totals == {"districts": 1, "upazilas": 1, "unions_and_wards": 3, "settlements": 8}
    assert not stale.exists()

    hierarchy = json.loads((out_dir / "admin_hierarchy_4level.bn.json").read_text(encoding="utf-8"))
    assert hierarchy["totals"] == totals
    assert hierarchy["districts"][0]["slug"] == "bagerhat"

    shard = json.loads((out_dir / "villages-bn" / "bagerhat.json").read_text(encoding="utf-8"))
    assert shard["columns"] == ["id", "name_bn", "name_en", "union_or_ward", "upazila"]
    assert len(shard["rows"]) == 8


@pytest.mark.parametrize(
    ("row_suffix", "expected_msg"),
    [
        ("v1,,", "invalid village_code"),
        ("BAD CODE,,", "invalid village_code"),
        ("VIL_OK_01,22.65,", "provide both lat and lon"),
        ("VIL_OK_01,95.0,89.79", "out of range"),
        ("VIL_OK_01,notanumber,89.79", "decimal numbers"),
    ],
)
def test_build_places_rejects_invalid_codes_and_coords(tmp_path, row_suffix, expected_msg):
    header = "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
    csv_file = tmp_path / "bad.csv"
    csv_file.write_text(
        header + f"Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,{row_suffix}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=expected_msg):
        build_places.build_places(csv_file, out_dir=tmp_path / "out")


def test_build_places_rejects_duplicate_village_code(tmp_path):
    header = "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
    row = "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya,অযোধ্যা,VIL_DUP_01,22.65,89.79\n"
    csv_file = tmp_path / "dup.csv"
    csv_file.write_text(header + row + row, encoding="utf-8")
    with pytest.raises(ValueError, match="used twice"):
        build_places.build_places(csv_file, out_dir=tmp_path / "out")


def test_map_exports_only_approved_villages_with_coords(tmp_path, isolated_db):
    r_ok = _submit(
        named_martyrs=[{"name": "প্রথম শহীদ"}, {"name": "দ্বিতীয় শহীদ"}],
        settlement_id="VIL_01_08_142_010",
    )
    assert r_ok.status_code == 201
    assert _adjudicate(r_ok.json()["report_id"], "approve").status_code == 200

    r_no_coord = _submit("স্থানাঙ্কহীন", settlement_id="VIL_01_08_142_010_89083")
    assert r_no_coord.status_code == 201
    assert _adjudicate(r_no_coord.json()["report_id"], "approve").status_code == 200

    r_pending = _submit("অপেক্ষমাণ", settlement_id="VIL_01_08_142_010_89084")
    assert r_pending.status_code == 201

    r_suppressed = _submit("প্রত্যাহৃত", settlement_id="VIL_01_08_142_010")
    assert r_suppressed.status_code == 201
    assert _adjudicate(r_suppressed.json()["report_id"], "approve").status_code == 200
    assert _adjudicate(r_suppressed.json()["report_id"], "suppress").status_code == 200

    csv_file = tmp_path / "places.csv"
    csv_file.write_text(
        "district_en,district_bn,upazila_en,upazila_bn,union_en,union_bn,village_en,village_bn,village_code,lat,lon\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Ajodhya, অযোধ্যা , VIL_01_08_142_010 , 22.65 , 89.79 \n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Akhainagar,আখাইনগর,VIL_01_08_142_010_89083,,\n"
        "Bagerhat,বাগেরহাট,Bagerhat Sadar,বাগেরহাট সদর,Baruipara,বারুইপাড়া,Arpara,আড়পাড়া,VIL_01_08_142_010_89084,22.66,89.80\n",
        encoding="utf-8",
    )

    fc, skipped = map_tool.export_geojson(csv_file, isolated_db)
    assert skipped == 1
    assert fc["type"] == "FeatureCollection"
    assert len(fc["features"]) == 1
    feat = fc["features"][0]
    assert feat["geometry"] == {"type": "Point", "coordinates": [89.79, 22.65]}
    assert feat["properties"] == {"village_code": "VIL_01_08_142_010", "village_bn": "অযোধ্যা", "names": 2}


def test_review_sanitizes_terminal_codes_preserves_bangla_and_age_zero(monkeypatch, capsys):
    raw = "নাম\x1b[31m\nর\u200d্যাব\u202eগোপন\u200cশব্দ"
    cleaned = review.sanitize_terminal_text(raw)
    assert "\x1b" not in cleaned
    assert "\n" not in cleaned
    assert "\u202e" not in cleaned
    assert "\u200d" in cleaned
    assert "\u200c" in cleaned

    assert review.key("অযোধ্যা য়ড়ঢ়") == review.key("অযোধ্যা \u09af\u09bc\u09a1\u09bc\u09a2\u09bc")

    pages = [
        {
            "open_appeals": [],
            "items": [
                {
                    "record_id": "MLR-1",
                    "district_slug": "bagerhat",
                    "upazila": "Bagerhat Sadar",
                    "union_or_ward": "Baruipara",
                    "settlement_name_bn": "অযোধ্যা",
                    "named_martyrs": [{"name": "শিশু শহীদ", "age_1971": 0}],
                    "named_martyrs_count": 1,
                    "estimated_killed": 1,
                },
                {
                    "record_id": "MLR-2",
                    "district_slug": "bagerhat",
                    "upazila": "Bagerhat Sadar",
                    "union_or_ward": "Baruipara",
                    "settlement_name_bn": "অযোধ্যা",
                    "named_martyrs": [{"name": "শিশু শহীদ", "age_1971": None}],
                    "named_martyrs_count": 1,
                    "estimated_killed": 1,
                },
            ],
        }
    ]
    monkeypatch.setattr(review, "_call", lambda *args, **kwargs: pages.pop(0))
    review.main(["list"])
    out = capsys.readouterr().out
    assert "| age: 0" in out
    assert "| age: -" in out
    assert "similar name in the same district: MLR-1" in out


def test_verify_cli_clean_chain_head_check_and_empty_db(tmp_path, isolated_db):
    r = _submit("যাচাই শহীদ")
    assert r.status_code == 201
    assert _adjudicate(r.json()["report_id"], "approve").status_code == 200

    ckpt = client.get(f"{API}/audit-chain/checkpoint").json()
    assert ckpt["chain_verified"] is True
    head = ckpt["head_hash"]

    env = dict(os.environ)
    env["BDFACTS_1971_AUDIT_DB_PATH"] = str(isolated_db)
    env["BDFACTS_1971_MULTILEVEL_DB_PATH"] = str(isolated_db)

    ok = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env)
    assert ok.returncode == 0
    assert "OK: 1 records" in ok.stdout
    assert f"head hash: {head}" in ok.stdout

    ok_head = subprocess.run(
        [sys.executable, str(TOOLS_DIR / "verify.py"), "--head", head],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert ok_head.returncode == 0

    bad_head = subprocess.run(
        [sys.executable, str(TOOLS_DIR / "verify.py"), "--head", "f" * 64],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert bad_head.returncode == 1
    assert "history was rewritten" in bad_head.stdout

    empty_db = tmp_path / "empty.db"
    sqlite3.connect(str(empty_db)).close()
    env_empty = {**env, "BDFACTS_1971_AUDIT_DB_PATH": str(empty_db), "BDFACTS_1971_MULTILEVEL_DB_PATH": str(empty_db)}
    res_empty = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env_empty)
    assert res_empty.returncode == 0
    assert "OK: 0 records, 0 chain entries" in res_empty.stdout

    env_missing = {**env, "BDFACTS_1971_AUDIT_DB_PATH": str(tmp_path / "missing.db"), "BDFACTS_1971_MULTILEVEL_DB_PATH": str(tmp_path / "missing.db")}
    res_missing = subprocess.run([sys.executable, str(TOOLS_DIR / "verify.py")], check=False, capture_output=True, text=True, env=env_missing)
    assert res_missing.returncode != 0
    assert "Database not found" in res_missing.stderr


def test_client_key_unwraps_ipv4_mapped_ipv6():
    req_a = SimpleNamespace(headers={"x-real-ip": "::ffff:198.51.100.1"}, client=None)
    req_b = SimpleNamespace(headers={"x-real-ip": "::ffff:198.51.100.2"}, client=None)
    req_v6_a = SimpleNamespace(headers={"x-real-ip": "2001:db8:1:1::1"}, client=None)
    req_v6_b = SimpleNamespace(headers={"x-real-ip": "2001:db8:1:1::beef"}, client=None)

    assert client_key(req_a) == "198.51.100.1"
    assert client_key(req_b) == "198.51.100.2"
    assert client_key(req_v6_a) == client_key(req_v6_b) == "2001:db8:1:1::/64"


def test_family_appeal_scrubs_bangla_phones_emails_and_unclosed_html(isolated_db):
    rid = _submit("আপিল পরীক্ষা").json()["report_id"]
    appeal = client.post(
        f"{API}/takedown",
        json={
            "record_id": rid,
            "family_appeal_reason": "যোগাযোগ +880 1712-345678 বা ০১৭১২৩৪৫৬৭৮ ও family@example.org <img src=x onerror=alert(1)",
        },
    )
    assert appeal.status_code == 202

    q = client.get(f"{API}/admin/queue", headers=ADMIN).json()
    reason = q["open_appeals"][0]["reason_text"]
    assert "1712-345678" not in reason
    assert "০১৭১২৩৪৫৬৭৮" not in reason
    assert "family@example.org" not in reason
    assert "onerror" not in reason
    assert "যোগাযোগ" in reason


def test_multilevel_summary_private_by_default_and_anti_double_count(isolated_db):
    r_dist = client.post(
        f"{API}/multilevel-submit",
        json={
            "geo_level": "district",
            "district_slug": "bagerhat",
            "report_type": "MEMORIAL_OR_PLAQUE",
            "estimated_killed": 100,
            "narrative_bn": "জেলা স্মৃতিফলক থেকে সংগৃহীত সংখ্যা।",
        },
        headers={"x-real-ip": "198.51.100.60"},
    )
    assert r_dist.status_code == 201
    r_vil = _submit("গ্রাম শহীদ", ip="198.51.100.61", estimated_killed=30)
    assert r_vil.status_code == 201

    before = client.get(f"{API}/multilevel-summary").json()
    assert before["public_tally_policy"] == "approved_only"
    assert before["total_reports"] == 0
    assert before["pending_moderation_count"] == 2
    assert before["by_level"]["district"]["report_count"] == 0
    assert before["by_level"]["village"]["report_count"] == 0

    assert _adjudicate(r_dist.json()["report_id"], "approve").status_code == 200
    assert _adjudicate(r_vil.json()["report_id"], "approve").status_code == 200

    after = client.get(f"{API}/multilevel-summary?district_slug=bagerhat").json()
    assert after["naive_cross_level_sum_forbidden"] is True
    assert after["total_reports"] == 2
    assert after["by_level"]["district"]["deduplicated_estimated_killed"] == 100.0
    assert after["by_level"]["village"]["deduplicated_estimated_killed"] == 30.0
    bounds = after["anti_double_count_bounds"]
    assert bounds["non_overlapping_lower_bound"] == 30.0
    assert bounds["hierarchical_reconciled_envelope"] == 100.0
    assert any(w["reason"] == "overlapped_by_subdistrict_children" for w in bounds["overlap_warnings"])


def test_sealed_perpetrator_note_never_leaks_and_hmac_verifies(isolated_db):
    secret_note = "CONFIDENTIAL_PERPETRATOR_STATEMENT_1971"
    r = _submit("সিলগালা পরীক্ষা", perpetrator_note=secret_note)
    assert r.status_code == 201
    rid = r.json()["report_id"]

    assert secret_note not in r.text
    assert r.json()["has_sealed_perpetrator_note"] is True
    assert secret_note not in client.get(f"{API}/admin/queue", headers=ADMIN).text
    assert secret_note not in client.get(f"{API}/multilevel-summary").text

    with sqlite3.connect(str(isolated_db)) as conn:
        audit_dump = " ".join(str(row) for row in conn.execute("SELECT * FROM audit_chain").fetchall())
    assert secret_note not in audit_dump

    unsealed = read_sealed_perpetrator_note_for_review(rid, db_path=isolated_db, authorized_reviewer="archivist")
    assert unsealed["seal_intact"] is True
    assert unsealed["perpetrator_note_sealed"] == secret_note


def test_partner_auth_honeypot_nsum_validation_and_security_headers(isolated_db):
    cfg = client.get(f"{API}/auth/config")
    assert cfg.status_code == 200
    assert cfg.headers["x-content-type-options"] == "nosniff"
    assert cfg.headers["x-frame-options"] == "DENY"
    assert cfg.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert cfg.json()["desk_email"] == "editor@example.org"
    assert os.environ["BDFACTS_1971_ADMIN_TOKEN"] not in cfg.text

    too_big = client.post(f"{API}/takedown", content=b"x" * 300_000)
    assert too_big.status_code == 413
    assert too_big.headers["x-content-type-options"] == "nosniff"

    hp = _submit("হানিপট", website="https://spam.example")
    assert hp.status_code == 422

    bad_nsum = _submit("এনএসইউএম", nsum_para_total_households_1971=10, nsum_erased_families_count=12)
    assert bad_nsum.status_code == 422

    bad_zero = _submit("শূন্য ভুল", report_type="CONFIRMED_NO_KILLINGS_1971", estimated_killed=5)
    assert bad_zero.status_code == 422
    ok_zero = _submit("শূন্য সঠিক", report_type="CONFIRMED_NO_KILLINGS_1971", estimated_killed=0)
    assert ok_zero.status_code == 201

    identity.register_partner_code(isolated_db, "BAGERHAT-LIB-2026", "Bagerhat Public Library", "library")
    auth = client.post(f"{API}/auth/verify-partner", json={"partner_code": "bagerhat-lib-2026"})
    assert auth.status_code == 200
    token = auth.json()["identity_token"]
    r_partner = _submit("অংশীদার শহীদ", identity_token=token)
    assert r_partner.status_code == 201
    assert r_partner.json()["verification_method"] == "partner_custodian"
    assert r_partner.json()["custodian_org"] == "Bagerhat Public Library"
