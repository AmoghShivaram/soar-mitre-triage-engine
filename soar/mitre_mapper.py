"""MITRE ATT&CK Tactic & Technique Mapper."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreMapping:
    technique_id: str
    technique_name: str
    tactic: str
    severity: str


_RULES: dict[str, MitreMapping] = {
    "brute_force": MitreMapping("T1110", "Brute Force", "Credential Access", "HIGH"),
    "reverse_shell": MitreMapping("T1059", "Command and Scripting Interpreter", "Execution", "CRITICAL"),
    "dns_exfil": MitreMapping("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", "CRITICAL"),
    "valid_accounts": MitreMapping("T1078", "Valid Accounts", "Defense Evasion", "MEDIUM"),
}


def map_alert_to_mitre(alert_type: str) -> MitreMapping:
    """Map an incoming alert type to a MITRE ATT&CK technique."""
    key = alert_type.strip().lower()
    return _RULES.get(
        key,
        MitreMapping("T1000", "Unclassified Suspicious Activity", "Discovery", "LOW"),
    )
