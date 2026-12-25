"""One report's whole life. Needs: python3 tools/build_places.py data/places.example.csv"""
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app import app
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
API = "/api/1971-roster"
ADMIN = {"x-admin-token": os.environ["BDFACTS_1971_ADMIN_TOKEN"]}
client = TestClient(app)


def submit(name, ip="198.51.100.1", **extra):
    body = {"geo_level": "village", "district_slug": "bagerhat", "upazila_en": "Bagerhat Sadar", "union_en": "Baruipara",
            "settlement_id": "VIL_01_08_142_010", "report_type": "INDIVIDUAL_KILLING", "named_martyrs": [{"name": name}], **extra}
    return client.post(f"{API}/multilevel-submit", json=body, headers={"x-real-ip": ip})


def queue():
    r = client.get(f"{API}/admin/queue?limit=200", headers=ADMIN)
    assert r.status_code == 200
    return {i.get("record_id") or i.get("report_id"): i for i in r.json()["items"]}


def verify():
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify.py")],
        check=False,
        capture_output=True,
        text=True,
    )


def test_name_is_stored_exactly_and_waits_for_an_editor():
    name = "পরীক্ষা য়ড়ঢ়ৎঁ"
    r = submit(name)
    assert r.status_code == 201
    item = queue()[r.json()["report_id"]]
    assert item["named_martyrs"][0]["name"] == name
    assert item["moderation_status"] == "pending_review"


def test_queue_is_closed_without_the_editor_password():
    assert client.get(f"{API}/admin/queue").status_code == 401


def test_phone_numbers_are_removed_from_stories():
    r = submit("ফোন পরীক্ষা", narrative_bn="কথা বলুন 01712345678 নম্বরে")
    assert "01712345678" not in r.text
    assert "01712345678" not in queue()[r.json()["report_id"]]["narrative_bn"]


def test_family_can_withdraw_with_the_code_only():
    r = submit("প্রত্যাহার পরীক্ষা").json()
    bad = client.post(f"{API}/takedown", json={"record_id": r["report_id"], "takedown_reference_code": "TD-1971-wrong"})
    assert bad.status_code == 404
    ok = client.post(f"{API}/takedown", json={"record_id": r["report_id"], "takedown_reference_code": r["takedown_reference_code"]})
    assert ok.json()["action"] == "suppressed"


def test_unknown_village_is_refused_and_place_comes_from_the_list():
    assert submit("ভুল জায়গা", settlement_id="VIL_99_99").status_code == 422
    rid = submit("জায়গা পরীক্ষা", union_en="Nowhere").json()["report_id"]
    assert queue()[rid]["union_or_ward"] == "Baruipara"


def test_many_people_at_once():
    with ThreadPoolExecutor(24) as pool:
        codes = list(pool.map(lambda i: submit(f"একসঙ্গে {i}", f"198.51.100.{i + 10}").status_code, range(24)))
    assert codes == [201] * 24


def test_changing_a_name_in_the_database_is_noticed():
    rid = submit("আসল নাম").json()["report_id"]
    assert rid not in verify().stdout
    with sqlite3.connect(os.environ["BDFACTS_1971_MULTILEVEL_DB_PATH"]) as conn:
        conn.execute("UPDATE multilevel_reports SET named_martyrs_json = replace(named_martyrs_json, 'আসল', 'নকল') WHERE report_id = ?", (rid,))
    result = verify()
    assert result.returncode == 1
    assert f"{rid}: changed after submission" in result.stdout
