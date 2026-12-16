"""Amendment 16: one-time descriptive evaluation of the mitigation playbook on fresh stream S10d.

    python evaluate_mitigation.py            # refuses to run twice (result.json already present)

ATT&CK candidates are recomputed from each flagged alert's xai_evidence exactly as amendment 15 did, for two
context modes: TF-IDF only (live default) and the frozen gated guarded mapping. The playbook is applied as if
containment were chosen (all candidate steps listed). Labels are read only after candidates and steps exist.
Nothing is selected from these numbers; the playbook stays off by default.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_mapping as em  # noqa: E402
from services import mitigation_service as ms  # noqa: E402
from services import technique_plausibility as tp  # noqa: E402
from services.mitre_service import MitreService  # noqa: E402

HERE = Path(__file__).resolve().parent
S10D_STREAM = em.STREAMS / "replay_stream_share10_seed6.jsonl"
OUT = HERE / "experiments" / "mitigation_a16"
METHODS = (em.METHOD_TFIDF, em.METHOD_GATED)
FAMILY_ORDER = ("DDoS", "DoS", "Mirai", "Recon", "Brute Force", "Spoofing", "Web-Based", "Benign")


def classify(row, steps):
    concrete = [s for s in steps if s["kind"] != "evidence"]
    if row["family"] == "Benign":
        return {"concrete": bool(concrete),
                "auto_containment": any(ms.ALLOWLIST[s["action"]]["auto"] for s in concrete),
                "any_step": bool(steps)}
    relevant = {t.split(".")[0] for t in row["relevant"]}
    if any(s["technique_id"].split(".")[0] in relevant for s in concrete):
        return "relevant_step"
    if concrete:
        return "irrelevant_steps_only"
    if steps:
        return "evidence_only"
    return "reference_only" if row["candidates_now"] else "nothing"


def evaluate(rows, data):
    out = {}
    for method in METHODS:
        per = defaultdict(Counter)
        actions = defaultdict(Counter)
        dropped = Counter()
        n_steps = linked = 0
        for row in rows:
            cands = row["candidates"][method]
            _refs, steps, drop = ms.candidate_steps(cands, data)
            for s in steps:
                if s["kind"] != "evidence":
                    n_steps += 1
                    ids, _ = ms.linked_mitigations(s["technique_id"], data)
                    linked += s["mitigation"] in ids
            dropped.update(d["action"] for d in drop)
            fam = row["family"]
            actions[fam].update(s["action"] for s in steps)
            c = classify({**row, "candidates_now": cands}, steps)  # label read here, after steps exist
            per[fam]["alerts"] += 1
            if fam == "Benign":
                per[fam]["concrete"] += c["concrete"]
                per[fam]["auto_containment"] += c["auto_containment"]
                per[fam]["no_step"] += not c["any_step"]
            else:
                per[fam][c] += 1
        fams = {}
        for fam in FAMILY_ORDER:
            if fam not in per:
                continue
            n = per[fam]["alerts"]
            keys = (("concrete", "auto_containment", "no_step") if fam == "Benign" else
                    ("relevant_step", "irrelevant_steps_only", "evidence_only", "reference_only", "nothing"))
            fams[fam] = {"alerts": n, **{k: {"count": per[fam][k], "rate": per[fam][k] / n if n else None,
                                             "wilson95": em.wilson(per[fam][k], n)} for k in keys},
                         "top_steps": actions[fam].most_common(4)}
        out[method] = {"per_family": fams, "concrete_steps": n_steps, "concrete_steps_linked_in_attack": linked,
                       "dropped_by_consistency_gate": dict(dropped)}
    return out


def pct(cell):
    lo, hi = cell["wilson95"]
    return f"{cell['count']} ({100 * cell['rate']:.1f}%, {100 * lo:.1f}-{100 * hi:.1f})" if cell["rate"] is not None else "-"


def markdown(result):
    lines = [f"# Amendment 16 mitigation playbook: one-time evaluation on S10d", "",
             f"Stream `{result['stream']}` SHA-256 `{result['stream_sha256']}`; {result['flagged_alerts']} flagged alerts. "
             f"ATT&CK {result['attack_version']}; playbook `{result['playbook_version']}`; looked at once. "
             "Playbook applied as if containment were chosen. Count (rate, Wilson 95%).", ""]
    for method, m in result["methods"].items():
        lines += [f"## {method}", "",
                  "| family | alerts | relevant step | only irrelevant steps | evidence only | reference only | nothing |",
                  "|---|---|---|---|---|---|---|"]
        for fam, f in m["per_family"].items():
            if fam == "Benign":
                continue
            lines.append(f"| {fam} | {f['alerts']} | {pct(f['relevant_step'])} | {pct(f['irrelevant_steps_only'])} | "
                         f"{pct(f['evidence_only'])} | {pct(f['reference_only'])} | {pct(f['nothing'])} |")
        b = m["per_family"].get("Benign")
        if b:
            lines += ["", "| benign flagged | alerts | any containment step (if approved) | containment allowed without approval | no step |",
                      "|---|---|---|---|---|",
                      f"| Benign | {b['alerts']} | {pct(b['concrete'])} | {pct(b['auto_containment'])} | {pct(b['no_step'])} |"]
        lines += ["", f"Concrete steps: {m['concrete_steps']}; linked in ATT&CK to their technique: "
                      f"{m['concrete_steps_linked_in_attack']}. Dropped by the consistency gate: "
                      f"{m['dropped_by_consistency_gate'] or 'none'}.", "",
                  "Most frequent steps: " + "; ".join(f"{fam}: " + ", ".join(f"{a} {n}" for a, n in f["top_steps"])
                                                      for fam, f in m["per_family"].items() if f["top_steps"]), ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stream", type=Path, default=S10D_STREAM)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    if (args.out / "result.json").exists():
        raise SystemExit(f"{args.out / 'result.json'} exists: amendment 16 is evaluated once.")
    from services.model_service import Detector
    threshold = float(Detector(em.ROOT).threshold)
    service = MitreService(em.ROOT)
    data = ms.load_attack_mitigations()
    rows = em.gated_rows(em.prepare_alerts(args.stream, service), service,
                         tp.A15_GATES[tp.A15_FROZEN_GATE], threshold)
    result = {"stream": args.stream.name, "stream_sha256": em.stream_sha256(args.stream),
              "flagged_alerts": len(rows), "attack_version": data["attack_version"],
              "playbook_version": ms.PLAYBOOK_VERSION, "gate": tp.A15_FROZEN_GATE,
              "guarded_variant": tp.A12_FROZEN_VARIANT, "threshold": threshold,
              "methods": evaluate(rows, data)}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (args.out / "summary.md").write_text(markdown(result) + "\n", encoding="utf-8")
    print(markdown(result))


if __name__ == "__main__":
    main()
