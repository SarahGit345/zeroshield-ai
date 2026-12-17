"""Amendment 17 (exploratory): score gate on automatic mitigation steps.

    python evaluate_mitigation_gate.py --tune    # S58, S10, S30 only; writes experiments/mitigation_a17/tune.*
    # freeze AUTO_GATE_FROZEN in services/mitigation_service.py and commit, then:
    python evaluate_mitigation_gate.py --check   # once: S10b, S10c, S10d with k = 1 and the frozen k

Each step refuses to run twice. Every flagged alert is treated as if AUTO_REMEDIATE were chosen. ATT&CK
candidates and playbook steps are computed before the label is read (as in amendment 16). Nothing executes.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_mapping as em  # noqa: E402
from services import mitigation_service as ms  # noqa: E402
from services import technique_plausibility as tp  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "experiments" / "mitigation_a17"
MODES = {"default": em.METHOD_TFIDF, "gated": em.METHOD_GATED}
TUNE = {"S58": em.STREAMS / "replay_stream_seed1.jsonl",
        "S10": em.STREAMS / "replay_stream_share10_seed2.jsonl",
        "S30": em.STREAMS / "replay_stream_share30_seed3.jsonl"}
CHECK = {"S10b": em.STREAMS / "replay_stream_share10_seed4.jsonl",
         "S10c": em.STREAMS / "replay_stream_share10_seed5.jsonl",
         "S10d": em.STREAMS / "replay_stream_share10_seed6.jsonl"}
FAMILY_ORDER = ("DDoS", "DoS", "Mirai", "Recon", "Brute Force", "Spoofing", "Web-Based")


def auto_containment(step) -> bool:
    entry = ms.ALLOWLIST[step["action"]]
    return step["kind"] != "evidence" and entry["auto"] and entry["reversible"] is True


def row_flags(row, method, data):
    """Label-free part first (steps), then the label decides which steps count as relevant."""
    _refs, steps, _drop = ms.candidate_steps(row["candidates"][method], data)
    auto = [s for s in steps if auto_containment(s)]
    concrete = [s for s in steps if s["kind"] != "evidence"]
    relevant = {t.split(".")[0] for t in row["relevant"]}  # label read here, after steps exist
    return {"family": row["family"], "score": row["score"],
            "auto_any": bool(auto),
            "auto_relevant": any(s["technique_id"].split(".")[0] in relevant for s in auto),
            "relevant_step": any(s["technique_id"].split(".")[0] in relevant for s in concrete)}


def summarise(flags, k, threshold):
    per = defaultdict(lambda: {"alerts": 0, "auto": 0, "relevant_step": 0})
    for f in flags:
        ok = ms.passes_auto_gate(f["score"], threshold, k)
        cell = per[f["family"]]
        cell["alerts"] += 1
        if f["family"] == "Benign":
            cell["auto"] += f["auto_any"] and ok
        else:
            cell["auto"] += f["auto_relevant"] and ok
            cell["relevant_step"] += f["relevant_step"]
    fams = {}
    for fam in (*FAMILY_ORDER, "Benign"):
        if fam in per:
            c = per[fam]
            fams[fam] = {**c, "auto_rate": c["auto"] / c["alerts"], "auto_wilson95": em.wilson(c["auto"], c["alerts"]),
                         "relevant_step_rate": c["relevant_step"] / c["alerts"]}
    attack = [v["auto_rate"] for f, v in fams.items() if f != "Benign"]
    benign = fams.get("Benign", {}).get("auto_rate", 0.0)
    return {"per_family": fams, "J": (sum(attack) / len(attack) if attack else 0.0) - benign}


def stream_flags(path, service, threshold, data):
    rows = em.gated_rows(em.prepare_alerts(path, service), service, tp.A15_GATES[tp.A15_FROZEN_GATE], threshold)
    return {mode: [row_flags(r, method, data) for r in rows] for mode, method in MODES.items()}


def setup():
    from services.model_service import Detector
    from services.mitre_service import MitreService
    return float(Detector(em.ROOT).threshold), MitreService(em.ROOT), ms.load_attack_mitigations()


def select(tune_result):
    """Highest mean J over the tuning streams; ties go to the larger k."""
    chosen = {}
    for mode in MODES:
        means = {k: sum(s[mode][str(k)]["J"] for s in tune_result["streams"].values()) / len(tune_result["streams"])
                 for k in ms.AUTO_GATES}
        best = max(means.values())
        chosen[mode] = {"k": max(k for k, v in means.items() if v == best), "mean_J": means}
    return chosen


def tune(out: Path):
    if (out / "tune.json").exists():
        raise SystemExit(f"{out / 'tune.json'} exists: tuning is run once.")
    threshold, service, data = setup()
    result = {"amendment": 17, "kind": "exploratory tuning", "threshold": threshold, "gates": list(ms.AUTO_GATES),
              "rule": "highest mean J over S58, S10, S30; J = mean attack-family auto rate - benign auto rate; ties to larger k",
              "streams": {}}
    for name, path in TUNE.items():
        flags = stream_flags(path, service, threshold, data)
        result["streams"][name] = {"stream_sha256": em.stream_sha256(path),
                                   **{mode: {str(k): summarise(flags[mode], k, threshold) for k in ms.AUTO_GATES}
                                      for mode in MODES}}
        result["streams"][name]["flagged_alerts"] = len(flags["default"])
    result["selection"] = select(result)
    write(out, "tune", result, markdown_tune(result))


def check(out: Path):
    if any(v is None for v in ms.AUTO_GATE_FROZEN.values()):
        raise SystemExit("Freeze AUTO_GATE_FROZEN in services/mitigation_service.py (and commit) first.")
    if (out / "check.json").exists():
        raise SystemExit(f"{out / 'check.json'} exists: the check is run once.")
    threshold, service, data = setup()
    result = {"amendment": 17, "kind": "exploratory check, streams not used for choosing k but used by earlier amendments",
              "threshold": threshold, "frozen": dict(ms.AUTO_GATE_FROZEN), "streams": {}}
    for name, path in CHECK.items():
        flags = stream_flags(path, service, threshold, data)
        result["streams"][name] = {"stream_sha256": em.stream_sha256(path), "flagged_alerts": len(flags["default"]),
                                   **{mode: {str(k): summarise(flags[mode], k, threshold)
                                             for k in dict.fromkeys((1.0, ms.AUTO_GATE_FROZEN[mode]))}
                                      for mode in MODES}}
    write(out, "check", result, markdown_check(result))


def write(out, stem, result, text):
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{stem}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / f"{stem}.md").write_text(text + "\n", encoding="utf-8")
    print(text)


def pct(cell):
    lo, hi = cell["auto_wilson95"]
    return f"{cell['auto']}/{cell['alerts']} ({100 * cell['auto_rate']:.1f}%, {100 * lo:.1f}-{100 * hi:.1f})"


def table(stream_mode, ks):
    fams = [f for f in (*FAMILY_ORDER, "Benign") if f in stream_mode[str(ks[0])]["per_family"]]
    lines = ["| k | " + " | ".join(f"{f} auto" for f in fams) + " | J |", "|---" * (len(fams) + 2) + "|"]
    for k in ks:
        s = stream_mode[str(k)]
        lines.append(f"| {k:g} | " + " | ".join(pct(s["per_family"][f]) for f in fams) + f" | {s['J']:+.3f} |")
    return lines


def markdown_tune(r):
    lines = ["# Amendment 17 tuning (exploratory): score gate on automatic mitigation steps", "",
             f"Tuning streams only: {', '.join(r['streams'])}. Threshold {r['threshold']:.6f}. Rule: {r['rule']}. "
             "Cells: alerts with an automatic containment step that would run (attacks: on a relevant technique; "
             "benign: any), count (rate, Wilson 95%).", ""]
    for mode in MODES:
        sel = r["selection"][mode]
        lines += [f"## Context `{mode}` ({MODES[mode]}): selected k = {sel['k']:g}", "",
                  "Mean J: " + ", ".join(f"k={k:g} {v:+.3f}" for k, v in sel["mean_J"].items()), ""]
        for name, s in r["streams"].items():
            lines += [f"### {name} ({s['flagged_alerts']} flagged)", "", *table(s[mode], r["gates"]), ""]
    return "\n".join(lines)


def markdown_check(r):
    lines = ["# Amendment 17 check (exploratory): frozen auto gate on S10b, S10c, S10d", "",
             "Streams not used for choosing k, but used by earlier amendments; read once for this amendment. "
             f"Frozen k: {r['frozen']}. k = 1 is amendment 16 behaviour.", ""]
    for mode in MODES:
        lines += [f"## Context `{mode}` ({MODES[mode]})", ""]
        for name, s in r["streams"].items():
            ks = [float(k) for k in s[mode]]
            lines += [f"### {name} ({s['flagged_alerts']} flagged)", "", *table(s[mode], ks), ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--tune", action="store_true")
    group.add_argument("--check", action="store_true")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    tune(args.out) if args.tune else check(args.out)


if __name__ == "__main__":
    main()
