"""Tests for SOAR MITRE Triage Engine."""

from fastapi.testclient import TestClient

from soar.api import app
from soar.mitre_mapper import map_alert_to_mitre
from soar.playbook_engine import execute_playbook


def test_mitre_mapping():
    m = map_alert_to_mitre("reverse_shell")
    assert m.technique_id == "T1059"
    assert m.severity == "CRITICAL"


def test_playbook_critical_actions():
    res = execute_playbook("dns_exfil", "192.168.1.50")
    assert res.mitre.technique_id == "T1048"
    assert any("Blocked source IP 192.168.1.50" in a for a in res.actions_taken)


def test_fastapi_triage_endpoint():
    client = TestClient(app)
    r = client.post("/api/triage", json={"alert_type": "brute_force", "source_ip": "1.2.3.4"})
    assert r.status_code == 200
    assert r.json()["mitre"]["technique_id"] == "T1110"
    assert client.get("/health").status_code == 200
