"""Deterministic SOAR Playbook Execution Engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from soar.mitre_mapper import MitreMapping, map_alert_to_mitre


@dataclass(frozen=True)
class PlaybookResult:
    alert_type: str
    mitre: MitreMapping
    actions_taken: list[str]
    timestamp: str


def execute_playbook(alert_type: str, source_ip: str = "0.0.0.0") -> PlaybookResult:
    """Run automated containment actions based on MITRE severity."""
    mitre = map_alert_to_mitre(alert_type)
    actions: list[str] = [f"Tagged incident with {mitre.technique_id} ({mitre.tactic})"]

    if mitre.severity == "CRITICAL":
        actions.append(f"Blocked source IP {source_ip} at perimeter firewall")
        actions.append("Isolated affected host via EDR quarantine")
    elif mitre.severity == "HIGH":
        actions.append(f"Rate-limited source IP {source_ip}")
        actions.append("Created P1 SOC triage ticket")
    else:
        actions.append("Logged to SIEM for analyst review")

    return PlaybookResult(
        alert_type=alert_type,
        mitre=mitre,
        actions_taken=actions,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
