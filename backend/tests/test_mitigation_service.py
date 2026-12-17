"""Amendment 16: ATT&CK-linked mitigation playbook and action allowlist (simulated, off by default)."""
import copy
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from services import mitigation_service as ms
from services.bandit_service import ACTIONS, BanditService

DATA = ms.load_attack_mitigations()
NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)
DETECTED = {"detected": True}


def ctx(*ids):
    return {"techniques": [{"technique_id": t} for t in ids]}


def play(action, *ids, data=DATA, alert=DETECTED):
    return ms.build_playbook(alert, ctx(*ids), {"selected_action": action}, data, now=NOW)


class DataTests(unittest.TestCase):
    def test_pinned_attack_version_matches_amendment_16(self):
        self.assertEqual(DATA["attack_version"], "20.1")
        self.assertEqual(DATA["bundle_sha256"], "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5")
        self.assertEqual(DATA["technique_count"], 706)

    def test_known_links(self):
        self.assertEqual(DATA["techniques"]["T1498"], ["M1037"])
        self.assertIn("M1031", DATA["techniques"]["T1046"])
        self.assertEqual(DATA["techniques"]["T1595"], ["M1056"])   # pre-compromise only
        self.assertEqual(DATA["techniques"]["T1018"], [])

    def test_every_frozen_step_is_linked_to_its_parent_technique(self):
        for tid, actions in ms.TECHNIQUE_STEPS.items():
            for action in actions:
                m = ms.ALLOWLIST[action]["mitigation"]
                if m is not ms.EVIDENCE:
                    self.assertIn(m, DATA["techniques"][tid], f"{action} for {tid}")

    def test_retrieval_techniques_all_exist_in_pinned_data(self):
        import json
        local = json.loads((Path(__file__).resolve().parents[2] / "LLM" / "data" /
                            "mitre_enterprise_techniques.json").read_text(encoding="utf-8"))
        self.assertFalse(set(local) - set(DATA["techniques"]))


class PlaybookTests(unittest.TestCase):
    def test_no_alert_proposes_nothing(self):
        p = play("MONITOR_ONLY", "T1498", alert={"detected": False})
        self.assertEqual((p["status"], p["steps"]), ("NO_ALERT", []))

    def test_monitor_only_lists_references_but_no_step(self):
        p = play("MONITOR_ONLY", "T1498")
        self.assertEqual(p["steps"], [])
        self.assertEqual(p["reference_mitigations"][0]["mitigations"][0]["id"], "M1037")

    def test_human_review_only_recommends(self):
        p = play("HUMAN_REVIEW", "T1110")
        self.assertEqual({s["status"] for s in p["steps"]}, {"RECOMMENDED_NOT_EXECUTED"})
        self.assertEqual([s["action"] for s in p["steps"]],
                         ["LOCK_TARGET_ACCOUNT_TEMPORARY", "FORCE_CREDENTIAL_RESET", "OPEN_MFA_REVIEW_TICKET"])

    def test_confirm_runs_only_evidence_steps(self):
        p = play("CONFIRM_TO_ACT", "T1190")
        status = {s["action"]: s["status"] for s in p["steps"]}
        self.assertEqual(status, {"WAF_VIRTUAL_PATCH_RULE": "PENDING_APPROVAL", "OPEN_PATCH_TICKET": "PENDING_APPROVAL",
                                  "CAPTURE_PCAP_FOR_REVIEW": "SIMULATED_EXECUTED"})

    def test_auto_remediate_runs_only_reversible_auto_steps_with_expiry(self):
        p = play("AUTO_REMEDIATE", "T1499", "T1110")
        status = {s["action"]: s for s in p["steps"]}
        self.assertEqual(status["RATE_LIMIT_SOURCE"]["status"], "SIMULATED_EXECUTED")
        self.assertEqual(status["RATE_LIMIT_SOURCE"]["expires_at"], "2026-12-16T00:15:00+00:00")
        for action in ("BLOCK_SOURCE_TEMPORARY", "LOCK_TARGET_ACCOUNT_TEMPORARY", "FORCE_CREDENTIAL_RESET"):
            self.assertEqual(status[action]["status"], "PENDING_APPROVAL")
            self.assertIsNone(status[action]["expires_at"])

    def test_irreversible_or_approval_steps_never_execute_under_any_action(self):
        for action in ACTIONS:
            p = play(action, *ms.TECHNIQUE_STEPS)
            for s in p["steps"]:
                if s["status"] == "SIMULATED_EXECUTED":
                    entry = ms.ALLOWLIST[s["action"]]
                    self.assertTrue(entry["auto"] and entry["reversible"] is True, s)

    def test_consistency_gate_drops_unlinked_step(self):
        data = copy.deepcopy(DATA)
        data["techniques"]["T1498"] = []          # pretend ATT&CK no longer links M1037
        p = play("CONFIRM_TO_ACT", "T1498", data=data)
        self.assertEqual(p["steps"], [])
        self.assertEqual({d["action"] for d in p["dropped_steps"]}, {"RATE_LIMIT_SOURCE", "BLOCK_SOURCE_TEMPORARY"})
        self.assertEqual(p["status"], "REFERENCE_ONLY")

    def test_subtechnique_uses_own_links_then_parent(self):
        self.assertEqual(ms.linked_mitigations("T1498.001", DATA)[1], "T1498.001")
        data = copy.deepcopy(DATA)
        data["techniques"]["T1498.001"] = []
        self.assertEqual(ms.linked_mitigations("T1498.001", data), (["M1037"], "T1498"))

    def test_arp_poisoning_subtechnique_drops_quarantine(self):
        # ATT&CK 20.1 links M1030 to T1557 but not to T1557.002: the gate must follow the exact technique.
        p = play("CONFIRM_TO_ACT", "T1557.002")
        self.assertEqual([s["action"] for s in p["steps"]], ["ENABLE_ARP_DHCP_INSPECTION"])
        self.assertEqual([d["action"] for d in p["dropped_steps"]], ["QUARANTINE_DEVICE_SEGMENT"])

    def test_same_step_listed_once(self):
        p = play("CONFIRM_TO_ACT", "T1498", "T1499")
        self.assertEqual([s["action"] for s in p["steps"]], ["RATE_LIMIT_SOURCE", "BLOCK_SOURCE_TEMPORARY"])

    def test_unmapped_technique_gets_reference_only_and_empty_context_is_reported(self):
        self.assertEqual(play("CONFIRM_TO_ACT", "T1059")["status"], "REFERENCE_ONLY")
        self.assertEqual(play("CONFIRM_TO_ACT")["status"], "NO_ATTACK_CONTEXT")

    def test_label_fields_do_not_change_the_playbook(self):
        a = play("AUTO_REMEDIATE", "T1498")
        b = play("AUTO_REMEDIATE", "T1498", alert={"detected": True, "_attack_label": "BenignTraffic",
                                                    "attack_family": "Benign", "ground_truth": {"is_attack": False}})
        self.assertEqual(a, b)

    def test_everything_is_marked_simulated(self):
        p = play("AUTO_REMEDIATE", "T1498")
        self.assertTrue(p["simulated"])
        self.assertIn("no real network or host action", p["note"])

    def test_unknown_policy_action_rejected(self):
        with self.assertRaises(ms.AllowlistError):
            play("DELETE_EVERYTHING", "T1498")


class AllowlistTests(unittest.TestCase):
    def test_rejects_unknown_action(self):
        with self.assertRaises(ms.AllowlistError):
            ms.validate_step({"action": "SHUTDOWN_HOST", "minutes": 5})

    def test_rejects_longer_time_limit(self):
        with self.assertRaises(ms.AllowlistError):
            ms.validate_step({"action": "RATE_LIMIT_SOURCE", "minutes": 16})
        with self.assertRaises(ms.AllowlistError):
            ms.validate_step({"action": "RATE_LIMIT_SOURCE", "minutes": None})

    def test_rejects_unapproved_execution(self):
        with self.assertRaises(ms.AllowlistError):
            ms.validate_step({"action": "BLOCK_SOURCE_TEMPORARY", "minutes": 15, "status": "SIMULATED_EXECUTED"})
        with self.assertRaises(ms.AllowlistError):
            ms.validate_step({"action": "FORCE_CREDENTIAL_RESET", "minutes": None, "status": "SIMULATED_EXECUTED"})

    def test_accepts_valid_step(self):
        ms.validate_step({"action": "RATE_LIMIT_SOURCE", "minutes": 15, "status": "SIMULATED_EXECUTED"})


class EvaluationLogicTests(unittest.TestCase):
    """Synthetic rows only; the real stream is evaluated once (evaluate_mitigation.py)."""
    def test_classification_per_family(self):
        import evaluate_mitigation as ev
        def row(fam, relevant, tfidf, gated):
            return {"family": fam, "relevant": relevant, "candidates": {ev.METHODS[0]: tfidf, ev.METHODS[1]: gated}}
        rows = [row("DDoS", ["T1498", "T1499"], ["T1498.001"], []),          # relevant step / nothing
                row("Brute Force", ["T1110"], ["T1499"], ["T1059"]),         # irrelevant only / reference only
                row("Recon", ["T1046", "T1595"], ["T1595"], ["T1046"]),      # evidence only / relevant
                row("Benign", [], ["T1498"], ["T1190"])]                     # auto containment / approval only
        out = ev.evaluate(rows, DATA)
        t, g = (out[m]["per_family"] for m in ev.METHODS)
        self.assertEqual(t["DDoS"]["relevant_step"]["count"], 1)
        self.assertEqual(g["DDoS"]["nothing"]["count"], 1)
        self.assertEqual(t["Brute Force"]["irrelevant_steps_only"]["count"], 1)
        self.assertEqual(g["Brute Force"]["reference_only"]["count"], 1)
        self.assertEqual(t["Recon"]["evidence_only"]["count"], 1)
        self.assertEqual(g["Recon"]["relevant_step"]["count"], 1)
        self.assertEqual((t["Benign"]["concrete"]["count"], t["Benign"]["auto_containment"]["count"]), (1, 1))
        self.assertEqual((g["Benign"]["concrete"]["count"], g["Benign"]["auto_containment"]["count"]), (1, 0))
        for m in ev.METHODS:
            self.assertEqual(out[m]["concrete_steps"], out[m]["concrete_steps_linked_in_attack"])
        self.assertIn("| DDoS | 1 |", ev.markdown({"stream": "s", "stream_sha256": "x", "flagged_alerts": 4,
                                                   "attack_version": "20.1", "playbook_version": "v",
                                                   "methods": out}))


class AutoGateTests(unittest.TestCase):
    """Amendment 17: score gate on automatic containment steps (off unless a gate is passed)."""
    LOW = {"detected": True, "anomaly_score": 0.15, "threshold": 0.1}    # 1.5 x threshold
    HIGH = {"detected": True, "anomaly_score": 0.60, "threshold": 0.1}   # 6 x threshold

    def gated(self, action, alert, *ids, k=3.0):
        return ms.build_playbook(alert, ctx(*ids), {"selected_action": action}, DATA, now=NOW, auto_gate=k)

    def statuses(self, pb):
        return {s["action"]: s["status"] for s in pb["steps"]}

    def test_without_gate_behaviour_and_version_are_amendment_16(self):
        pb = ms.build_playbook(self.LOW, ctx("T1498"), {"selected_action": "AUTO_REMEDIATE"}, DATA, now=NOW)
        self.assertEqual(pb["playbook_version"], ms.PLAYBOOK_VERSION)
        self.assertNotIn("auto_gate", pb)
        self.assertEqual(self.statuses(pb)["RATE_LIMIT_SOURCE"], "SIMULATED_EXECUTED")

    def test_low_score_holds_automatic_containment_but_not_evidence(self):
        pb = self.gated("AUTO_REMEDIATE", self.LOW, "T1498", "T1595")
        st = self.statuses(pb)
        self.assertEqual(st["RATE_LIMIT_SOURCE"], "PENDING_APPROVAL")
        self.assertEqual(st["ADD_SOURCE_TO_WATCHLIST"], "SIMULATED_EXECUTED")
        held = [s["action"] for s in pb["steps"] if s.get("held_by_score_gate")]
        self.assertEqual(held, ["RATE_LIMIT_SOURCE"])
        self.assertIsNone(next(s for s in pb["steps"] if s["action"] == "RATE_LIMIT_SOURCE")["expires_at"])
        self.assertEqual(pb["playbook_version"], f"{ms.PLAYBOOK_VERSION}+autogate-3x")
        self.assertAlmostEqual(pb["auto_gate"]["minimum_score"], 0.3)

    def test_high_score_runs_as_before(self):
        st = self.statuses(self.gated("AUTO_REMEDIATE", self.HIGH, "T1498", "T1046"))
        self.assertEqual(st["RATE_LIMIT_SOURCE"], "SIMULATED_EXECUTED")
        self.assertEqual(st["IPS_BLOCK_SCAN_SOURCE"], "SIMULATED_EXECUTED")
        self.assertEqual(st["BLOCK_SOURCE_TEMPORARY"], "PENDING_APPROVAL")

    def test_gate_only_changes_auto_remediate(self):
        for action in ("CONFIRM_TO_ACT", "HUMAN_REVIEW", "MONITOR_ONLY"):
            self.assertEqual(self.gated(action, self.LOW, "T1498", "T1595")["steps"],
                             [{k: v for k, v in s.items()} for s in
                              ms.build_playbook(self.LOW, ctx("T1498", "T1595"), {"selected_action": action},
                                                DATA, now=NOW)["steps"]])

    def test_gate_boundary_is_inclusive(self):
        self.assertTrue(ms.passes_auto_gate(0.3, 0.1, 3.0 - 1e-12))
        self.assertTrue(ms.passes_auto_gate(0.2, 0.1, 2.0))
        self.assertFalse(ms.passes_auto_gate(0.19, 0.1, 2.0))
        self.assertTrue(ms.passes_auto_gate(0.0, 0.1, None))

    def test_frozen_values_are_from_the_prestated_grid(self):
        for mode, k in ms.AUTO_GATE_FROZEN.items():
            if k is not None:
                self.assertIn(k, ms.AUTO_GATES)
        with patch.dict(ms.AUTO_GATE_FROZEN, {"default": 2.0, "gated": 5.0}):
            self.assertEqual(ms.frozen_auto_gate("guarded"), 2.0)   # guarded was not tuned: uses default
            self.assertEqual(ms.frozen_auto_gate("gated"), 5.0)
        with patch.dict(ms.AUTO_GATE_FROZEN, {"default": None, "gated": None}):
            with self.assertRaises(RuntimeError):
                ms.frozen_auto_gate()

    def test_evaluation_logic(self):
        import evaluate_mitigation_gate as eg
        tf = eg.MODES["default"]
        def row(fam, score, cands, relevant=()):
            return {"family": fam, "score": score, "relevant": list(relevant), "candidates": {tf: list(cands)}}
        flags = [eg.row_flags(r, tf, DATA) for r in (
            row("DDoS", 0.5, ["T1498"], ["T1498"]),        # relevant auto step, high score
            row("DDoS", 0.15, ["T1498"], ["T1498"]),       # relevant auto step, low score
            row("Brute Force", 0.5, ["T1110"], ["T1110"]), # relevant step, but none automatic
            row("Benign", 0.15, ["T1498"]),                # false alarm with automatic step, low score
            row("Benign", 0.5, ["T1499"]),                 # false alarm with automatic step, high score
            row("Benign", 0.5, ["T1595"]))]                # evidence only: not containment
        k1, k3 = eg.summarise(flags, 1.0, 0.1), eg.summarise(flags, 3.0, 0.1)
        self.assertEqual((k1["per_family"]["DDoS"]["auto"], k3["per_family"]["DDoS"]["auto"]), (2, 1))
        self.assertEqual(k1["per_family"]["Brute Force"]["auto"], 0)
        self.assertEqual(k1["per_family"]["Brute Force"]["relevant_step"], 1)
        self.assertEqual((k1["per_family"]["Benign"]["auto"], k3["per_family"]["Benign"]["auto"]), (2, 1))
        self.assertAlmostEqual(k1["J"], (1.0 + 0.0) / 2 - 2 / 3)
        self.assertAlmostEqual(k3["J"], (0.5 + 0.0) / 2 - 1 / 3)
        fake = {"streams": {"a": {m: {str(k): {"J": {1.0: 0.1, 2.0: 0.3, 3.0: 0.3}.get(k, 0.0)} for k in ms.AUTO_GATES}
                                  for m in eg.MODES}}}
        self.assertEqual(eg.select(fake)["default"]["k"], 3.0)   # tie goes to the larger k

    def test_check_refuses_before_freeze(self):
        import evaluate_mitigation_gate as eg
        with patch.dict(ms.AUTO_GATE_FROZEN, {"default": None, "gated": None}):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(SystemExit):
                eg.check(Path(tmp))


class _StubDetector:
    loaded = False
    def __init__(self, *_a, **_k): self.features = []


with patch.dict(sys.modules, {"services.model_service": types.SimpleNamespace(Detector=_StubDetector)}):
    import main  # noqa: E402


class _LoadedDetector:
    loaded = True
    features = ["f1", "f2"]

    def analyze(self, features):
        return {"anomaly_score": .5, "threshold": .1, "detected": True,
                "top_features": [{"feature": "f1", "value": 3.0, "contribution": .3}],
                "all_contributions": [{"feature": "f1"}, {"feature": "f2"}]}


class _Mitre:
    def retrieve_behavior(self, _result):
        return {"status": "retrieved", "query": "q", "techniques": [{"technique_id": "T1498", "technique_name": "x"}]}


class ApiWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        main.services.update(detector=_LoadedDetector(), mitre=_Mitre(),
                             bandit=BanditService(Path(self.tmp.name) / "l.sqlite3", seed=3))
        self.verify = patch.object(main, "verify_record", lambda *a: {"verdict": "VERIFIED", "checks": [],
                                                                      "verification_confidence": 1.0})
        self.verify.start()

    def tearDown(self):
        self.verify.stop(); main.services.clear(); self.tmp.cleanup()

    def run_analyze(self, **kw):
        return main.analyze({"f1": 3.0, "f2": 0.0}, None, reasoner=lambda *a: {"report": "r"}, **kw)

    def test_off_by_default(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ZEROSHIELD_MITIGATION_PLAYBOOK", None)
            self.assertNotIn("mitigation", self.run_analyze())

    def test_env_flag_or_argument_turns_it_on(self):
        with patch.dict(os.environ, {"ZEROSHIELD_MITIGATION_PLAYBOOK": "1"}):
            r = self.run_analyze()
            self.assertEqual(r["mitigation"]["policy_action"], r["bandit"]["selected_action"])
            self.assertEqual(r["mitigation"]["reference_mitigations"][0]["technique_id"], "T1498")
            self.assertNotIn("mitigation", self.run_analyze(mitigation=False))
        self.assertIn("mitigation", self.run_analyze(mitigation=True))

    def test_playbook_is_not_written_to_the_ledger(self):
        r = self.run_analyze(mitigation=True)
        stored = main.services["bandit"].get_alert(r["alert_id"])
        self.assertNotIn("mitigation", str(stored.keys()))

    def test_auto_gate_env_flag(self):
        # detector score 0.5, threshold 0.1: 5 x threshold
        with patch.dict(os.environ, {"ZEROSHIELD_MITIGATION_PLAYBOOK": "1"}):
            os.environ.pop("ZEROSHIELD_MITIGATION_AUTO_GATE", None)
            self.assertNotIn("auto_gate", self.run_analyze()["mitigation"])
            with patch.dict(os.environ, {"ZEROSHIELD_MITIGATION_AUTO_GATE": "1"}), \
                    patch.dict(ms.AUTO_GATE_FROZEN, {"default": 10.0, "gated": 10.0}):
                pb = self.run_analyze()["mitigation"]
                self.assertEqual(pb["auto_gate"]["k"], 10.0)
                self.assertTrue(all(s["status"] != "SIMULATED_EXECUTED" for s in pb["steps"] if s["kind"] != "evidence"))
            with patch.dict(os.environ, {"ZEROSHIELD_MITIGATION_AUTO_GATE": "1"}), \
                    patch.dict(ms.AUTO_GATE_FROZEN, {"default": None, "gated": None}):
                self.assertEqual(self.run_analyze()["mitigation"]["status"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
