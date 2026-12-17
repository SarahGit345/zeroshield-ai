"""ATT&CK-linked mitigation playbook with an action allowlist (plan amendment 16). Off by default.

Everything here is SIMULATED: no network or host action is ever executed. The playbook turns the
alert's ATT&CK context and the action already chosen by the policy into
  * reference mitigations: ATT&CK's own mitigations linked to each technique (general guidance), and
  * concrete steps: only from ALLOWLIST, only for techniques in TECHNIQUE_STEPS, and only if the
    step's ATT&CK mitigation is linked to that technique in the pinned ATT&CK data (consistency gate).
The action gate then decides what each step's simulated status is. The dataset label is never read.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

PLAYBOOK_VERSION = "mitigation-playbook-v1"
DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "attack_mitigations.json"
EVIDENCE = None  # mitigation id of evidence-only steps (they implement no ATT&CK mitigation)

# Frozen in amendment 16. minutes None = no time limit (ticket or irreversible).
ALLOWLIST = {
    "RATE_LIMIT_SOURCE": {"mitigation": "M1037", "kind": "containment", "reversible": True, "minutes": 15, "auto": True,
                          "description": "Rate-limit traffic from the source of this flow."},
    "BLOCK_SOURCE_TEMPORARY": {"mitigation": "M1037", "kind": "containment", "reversible": True, "minutes": 15, "auto": False,
                               "description": "Temporarily block the source of this flow at the network edge."},
    "IPS_BLOCK_SCAN_SOURCE": {"mitigation": "M1031", "kind": "containment", "reversible": True, "minutes": 30, "auto": True,
                              "description": "Add a temporary IPS drop rule for the scanning source."},
    "QUARANTINE_DEVICE_SEGMENT": {"mitigation": "M1030", "kind": "containment", "reversible": True, "minutes": 60, "auto": False,
                                  "description": "Move the involved device to a quarantine network segment."},
    "ENABLE_ARP_DHCP_INSPECTION": {"mitigation": "M1031", "kind": "containment", "reversible": True, "minutes": 60, "auto": False,
                                   "description": "Enable ARP/DHCP inspection on the affected switch port."},
    "LOCK_TARGET_ACCOUNT_TEMPORARY": {"mitigation": "M1036", "kind": "containment", "reversible": True, "minutes": 30, "auto": False,
                                      "description": "Temporarily lock the targeted login account."},
    "FORCE_CREDENTIAL_RESET": {"mitigation": "M1027", "kind": "containment", "reversible": False, "minutes": None, "auto": False,
                               "description": "Force a password reset of the targeted account."},
    "OPEN_MFA_REVIEW_TICKET": {"mitigation": "M1032", "kind": "ticket", "reversible": None, "minutes": None, "auto": False,
                               "description": "Open a ticket to review MFA on the targeted service."},
    "WAF_VIRTUAL_PATCH_RULE": {"mitigation": "M1050", "kind": "containment", "reversible": True, "minutes": 24 * 60, "auto": False,
                               "description": "Add a temporary WAF rule in front of the targeted web service."},
    "OPEN_PATCH_TICKET": {"mitigation": "M1051", "kind": "ticket", "reversible": None, "minutes": None, "auto": False,
                          "description": "Open a ticket to patch the exposed web application."},
    "CAPTURE_PCAP_FOR_REVIEW": {"mitigation": EVIDENCE, "kind": "evidence", "reversible": True, "minutes": 15, "auto": True,
                                "description": "Capture packets of this flow for analyst review (flow features cannot show content)."},
    "ADD_SOURCE_TO_WATCHLIST": {"mitigation": EVIDENCE, "kind": "evidence", "reversible": True, "minutes": 24 * 60, "auto": True,
                                "description": "Add the source to a watchlist for closer monitoring."},
}

# Parent technique -> candidate steps (frozen in amendment 16). Other techniques get reference mitigations only.
TECHNIQUE_STEPS = {
    "T1498": ("RATE_LIMIT_SOURCE", "BLOCK_SOURCE_TEMPORARY"),
    "T1499": ("RATE_LIMIT_SOURCE", "BLOCK_SOURCE_TEMPORARY"),
    "T1046": ("IPS_BLOCK_SCAN_SOURCE", "QUARANTINE_DEVICE_SEGMENT"),
    "T1595": ("ADD_SOURCE_TO_WATCHLIST",),
    "T1590": ("ADD_SOURCE_TO_WATCHLIST",),
    "T1584": ("ADD_SOURCE_TO_WATCHLIST",),
    "T1018": ("ADD_SOURCE_TO_WATCHLIST",),
    "T1110": ("LOCK_TARGET_ACCOUNT_TEMPORARY", "FORCE_CREDENTIAL_RESET", "OPEN_MFA_REVIEW_TICKET"),
    "T1557": ("ENABLE_ARP_DHCP_INSPECTION", "QUARANTINE_DEVICE_SEGMENT"),
    "T1190": ("WAF_VIRTUAL_PATCH_RULE", "OPEN_PATCH_TICKET", "CAPTURE_PCAP_FOR_REVIEW"),
}

POLICY_ACTIONS = ("AUTO_REMEDIATE", "CONFIRM_TO_ACT", "HUMAN_REVIEW", "MONITOR_ONLY")

# Amendment 17 (exploratory): under AUTO_REMEDIATE, an automatic containment step runs only if the anomaly
# score is at least k x threshold; otherwise it waits for approval. Off unless a gate is passed.
AUTO_GATES = (1.0, 2.0, 3.0, 5.0, 10.0)
# Per context mode; set in the freeze commit after tuning on S58, S10 and S30 only. 'guarded' was not tuned
# and uses the 'default' value.
AUTO_GATE_FROZEN = {"default": 10.0, "gated": 10.0}  # frozen after tuning (experiments/mitigation_a17/tune.md)


def frozen_auto_gate(attack_mode: str = "default") -> float:
    gate = AUTO_GATE_FROZEN.get("gated" if attack_mode == "gated" else "default")
    if gate is None:
        raise RuntimeError("Amendment 17 auto gate is not frozen yet.")
    return gate


def passes_auto_gate(score, threshold, gate) -> bool:
    return gate is None or float(score) >= float(gate) * float(threshold)
SIMULATED_NOTE = "Simulated: no real network or host action is executed."
TARGET_NOTE = "Dataset flows carry no addresses or account names; targets are descriptions, not identifiers."


class AllowlistError(ValueError):
    pass


def load_attack_mitigations(path: Path = DATA_FILE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def linked_mitigations(technique_id: str, data: dict) -> tuple[list[str], str]:
    """ATT&CK mitigations for a technique: its own links, else its parent's. Returns (ids, id used)."""
    techniques = data["techniques"]
    own = techniques.get(technique_id) or []
    if own or "." not in technique_id:
        return list(own), technique_id
    parent = technique_id.split(".")[0]
    return list(techniques.get(parent) or []), parent


def validate_step(step: dict) -> dict:
    """Reject anything that is not exactly an allowlisted step within its limits."""
    entry = ALLOWLIST.get(step.get("action"))
    if entry is None:
        raise AllowlistError(f"Action {step.get('action')!r} is not on the allowlist.")
    minutes = step.get("minutes")
    if entry["minutes"] is None and minutes is not None:
        raise AllowlistError(f"{step['action']} has no time limit to set.")
    if entry["minutes"] is not None and (minutes is None or minutes <= 0 or minutes > entry["minutes"]):
        raise AllowlistError(f"{step['action']} must expire within {entry['minutes']} minutes.")
    if step.get("status") == "SIMULATED_EXECUTED" and not entry["auto"]:
        raise AllowlistError(f"{step['action']} may not run without approval.")
    if step.get("status") == "SIMULATED_EXECUTED" and entry["reversible"] is not True:
        raise AllowlistError(f"{step['action']} is not reversible and may not run without approval.")
    return step


def _status(action: str, entry: dict, score_ok: bool = True) -> str:
    if action == "HUMAN_REVIEW":
        return "RECOMMENDED_NOT_EXECUTED"
    if entry["kind"] == "evidence" and action in ("AUTO_REMEDIATE", "CONFIRM_TO_ACT"):
        return "SIMULATED_EXECUTED"
    if action == "AUTO_REMEDIATE" and entry["auto"] and entry["reversible"] is True and score_ok:
        return "SIMULATED_EXECUTED"
    return "PENDING_APPROVAL"


def candidate_steps(technique_ids, data: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Per technique: reference mitigations, kept steps and steps dropped by the consistency gate.
    No action gate here (used by the evaluation, which assumes containment is chosen)."""
    references, steps, dropped, seen = [], [], [], set()
    for tid in dict.fromkeys(str(t) for t in technique_ids):
        ids, used = linked_mitigations(tid, data)
        references.append({"technique_id": tid, "mitigations_from": used,
                           "mitigations": [{"id": m, **data["mitigations"].get(m, {"name": "unknown"})} for m in ids]})
        for action in TECHNIQUE_STEPS.get(tid.split(".")[0], ()):
            entry = ALLOWLIST[action]
            item = {"action": action, "technique_id": tid, "mitigation": entry["mitigation"], "kind": entry["kind"]}
            if entry["mitigation"] is not EVIDENCE and entry["mitigation"] not in ids:
                dropped.append({**item, "reason": f"ATT&CK {data.get('attack_version')} does not link "
                                                  f"{entry['mitigation']} to {used}."})
                continue
            if action in seen:  # the same step for two techniques is listed once, under the first
                continue
            seen.add(action)
            steps.append(item)
    return references, steps, dropped


def build_playbook(alert: dict, mitre: dict, policy: dict, data: dict, now: datetime | None = None,
                   auto_gate: float | None = None) -> dict:
    """alert: detector result (needs 'detected'; with auto_gate also 'anomaly_score' and 'threshold');
    mitre: ATT&CK context; policy: bandit/fallback record. auto_gate None keeps amendment 16 behaviour."""
    action = (policy or {}).get("selected_action")
    version = PLAYBOOK_VERSION if auto_gate is None else f"{PLAYBOOK_VERSION}+autogate-{auto_gate:g}x"
    base = {"playbook_version": version, "attack_version": data.get("attack_version"),
            "policy_action": action, "simulated": True, "note": SIMULATED_NOTE, "target_note": TARGET_NOTE}
    if auto_gate is not None:
        base["auto_gate"] = {"k": auto_gate, "minimum_score": auto_gate * float(alert["threshold"])}
    if not alert.get("detected"):
        return {**base, "status": "NO_ALERT", "reference_mitigations": [], "steps": [], "dropped_steps": [],
                "message": "No alert was raised, so no mitigation is proposed."}
    if action not in POLICY_ACTIONS:
        raise AllowlistError(f"Unknown policy action {action!r}.")
    technique_ids = [t["technique_id"] for t in (mitre or {}).get("techniques", [])]
    references, candidates, dropped = candidate_steps(technique_ids, data)
    now = now or datetime.now(timezone.utc)
    steps = []
    score_ok = auto_gate is None or passes_auto_gate(alert["anomaly_score"], alert["threshold"], auto_gate)
    if action != "MONITOR_ONLY":
        for item in candidates:
            entry = ALLOWLIST[item["action"]]
            status = _status(action, entry, score_ok)
            minutes = entry["minutes"]
            step = {**item, "description": entry["description"], "reversible": entry["reversible"],
                    "minutes": minutes, "requires_approval": not entry["auto"], "status": status,
                    "mitigation_name": data["mitigations"].get(item["mitigation"], {}).get("name") if item["mitigation"] else None,
                    "expires_at": (now + timedelta(minutes=minutes)).isoformat()
                    if status == "SIMULATED_EXECUTED" and minutes else None}
            if _status(action, entry) != status:
                step["held_by_score_gate"] = True
            steps.append(validate_step(step))
    if not technique_ids:
        status, message = "NO_ATTACK_CONTEXT", "No ATT&CK technique in this alert's context, so no mitigation can be linked."
    elif action == "MONITOR_ONLY":
        status, message = "MONITOR_ONLY", "The policy chose monitoring; no step is proposed. Reference mitigations are listed."
    elif not steps:
        status, message = "REFERENCE_ONLY", "No allowlisted network step fits these techniques; ATT&CK reference mitigations only."
    else:
        status, message = "PROPOSED", "Steps from the allowlist; status follows the policy's action."
    return {**base, "status": status, "message": message, "reference_mitigations": references,
            "steps": steps, "dropped_steps": dropped}
