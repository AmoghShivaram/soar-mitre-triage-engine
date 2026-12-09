"""FastAPI SOAR Triage API."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

from soar.playbook_engine import execute_playbook

app = FastAPI(title="SOAR MITRE Triage Engine", version="0.1.0")
_INCIDENTS: list[dict[str, Any]] = []


class AlertInput(BaseModel):
    alert_type: str
    source_ip: str = "10.0.0.5"


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "soar-mitre-triage-engine"}


@app.post("/api/triage")
def triage_alert(alert: AlertInput) -> dict[str, Any]:
    res = asdict(execute_playbook(alert.alert_type, alert.source_ip))
    _INCIDENTS.append(res)
    return res


@app.get("/api/incidents")
def list_incidents() -> dict[str, Any]:
    return {"count": len(_INCIDENTS), "incidents": _INCIDENTS}
