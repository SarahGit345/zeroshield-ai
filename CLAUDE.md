# ZeroShield AI: project rules and facts

Final-year project: explainable zero-day network-threat detection with a response policy.
Pipeline: Deep SVDD detector -> occlusion XAI -> MITRE ATT&CK retrieval -> LLM report -> verification -> LinUCB response policy -> simulated action ledger -> dashboard.
Everything is a simulated prototype. No real network or host action is ever executed. Be honest in every claim; this is graded work.

## Start here
- Branch `stage10-evaluation` (identical to `main` as of 2026-11-15). `pip install -r backend/requirements.txt`, then `cd backend; python -m unittest discover -s tests` (242 tests, all OK).
- Read `README_STAGE10.md`, `docs/stage10-evaluation-plan.md` (amendments 1 to 9), `docs/stage10-results.md`, `docs/stage10-llm-verification.md`, `docs/mitre-retrieval-evaluation.md`, `docs/ablation-amendment9.md`, `docs/stage10-mitigation.md`.
- Task guides: `docs/teammate-guide-amendment-7.md` (ATT&CK mapping), `docs/teammate-guide-ablation.md` (LLM and ATT&CK ablations), `docs/review-guide-2026-11-14.md` (reviewing the 2026-11-14 work).

## Repo map
- `backend/main.py` FastAPI. `backend/services/`: `model_service.py` (detector + occlusion XAI), `mitre_service.py` (behaviour retrieval), `technique_plausibility.py` (rules v1/v2), `llm_service.py` (Ollama qwen3:8b if `ZEROSHIELD_LLM_PROVIDER=ollama`, OpenAI if `OPENAI_API_KEY`, else a labelled template), `verification_service.py` (11 rule checks), `bandit_service.py` (LinUCB, reward tables, SQLite ledger), `mitigation_service.py` (amendment 16 playbook + allowlist, off by default; ATT&CK v20.1 links in `backend/data/attack_mitigations.json`).
- Experiments: `build_replay_stream.py`, `run_replay_study.py`, `measure_llm_verification.py`, `evaluate_retrieval.py`, `analyze_tradeoffs.py`, `evaluate_plausibility*.py`, `ablate_policy_xai.py`, `e2e_check.py`.
- `model_training/outputs/Deep_SVDD_Tuned.pt` is the active detector (43 features, hidden [128, 64], latent 16, threshold 0.06141921002417763 = 95th percentile of benign scores).
- `LLM/` is legacy; do not use its outputs for results. `frontend/` is the React + Vite dashboard.
- Datasets (`validation_set.csv`, `zero_day_test_scaled_v2.csv`) and replay streams (`*.jsonl`) are gitignored; rebuild streams with the commands in `docs/stage10-streams.md`.

## Verified facts (quote these, do not inflate)
- Detector, validation (31,159,073 rows): recall 0.9877, precision 0.9997, F1 0.9937, FPR 0.0501. Zero-day 0.9938 overall, but always per family (Mirai about 100%; web families 12-48%).
- ATT&CK retrieval, held-out flagged: relevant technique for 19 of 53 (19 of 30 Mirai, 0 of 23 web). Rules v2 on unseen S10 keep 90.6% of relevant candidates, remove 38.4% of irrelevant ones; off by default.
- Guarded behaviour mapping (amendment 12, g1-scan-only, off by default), S10b once: Recon 0/43 -> 17/43; primary score +0.0313 [+0.0191, +0.0433] over TF-IDF + v2. Spoofing still 0/43. Amendment 7's unguarded map: no gain on either snapshot.
- LLM (qwen3:8b, 100 alerts): 98 VERIFIED, 2 UNCERTAIN; damage test 1,333 of 1,372 caught; 0 of 30 false positives removed by verification; 47 faithful-but-wrong.
- Policy (reward v2): bandit beats always-review, random and best constant action on S10, S30, S58; loses to a supervised policy and a tuned score-tier rule at 30% and 58% attacks.
- `verification_confidence` is 1.0 for every alert in every replay stream, so the policy experiments never used verification as a signal (amendment 9).
- Occlusion explanation: the top feature removes about 70% of the score; resetting several features together usually raises it (reference 0 is not a realistic normal flow). SHAP agrees poorly (top-1 10%).
- Reward tables are designed, not measured costs.
- Detector per family on all 45.8M rows (amendment 13): DDoS/DoS/Mirai 100%, Recon 56.6%, Web-Based 33.9%, Spoofing 25.7%, Brute Force 20.8%, benign false alarms 5.0%.
- Score gate (amendment 15, gate-3x on guarded mapping, off by default), S10c once: +0.2355 [+0.2208, +0.2489]; benign clean 28% -> 79%; Brute Force relevant context 9/43 -> 0.
- Benign-median occlusion (amendment 14): pre-stated rule NO; SHAP top-1 agreement 8.4% -> 15.5%.
- Blind human check (32 reports, one independent reviewer): 10 supported, 20 partly (ATT&CK not established), 2 not; verifier caught 1 of the 2 (misses value-direction claims).
- Mitigation playbook (amendment 16, off by default, S10d once, playbook applied as if containment chosen): relevant step for DDoS 67%, Mirai 51%, DoS 19%, Brute Force 28% (gated 7%), Recon 0% (gated 42%), Spoofing and Web-Based 0%. Flagged benign alerts given a containment step: 76.6% with TF-IDF, 19.1% gated. All steps ATT&CK-linked; nothing irreversible or approval-only ever runs without approval. Effectiveness not measured. S10d had only 1,860 unused flagged benign rows left (share 13.9%).
- Auto-step score gate (amendment 17, exploratory, off by default; k=10 tuned on S58/S10/S30, checked once on S10b/S10c/S10d, which earlier amendments used): flagged benign alerts auto-contained 68-70% -> 5.2-5.5% (TF-IDF), 18-20% -> 5.1-5.4% (gated); at most 1 attack alert per stream loses its automatic step. Held steps still wait for approval; analyst workload not measured.
- Live monitor (`/api/live/*`, dashboard "Live Monitor"): replays real recorded flows from `backend/data/live_demo_flows.csv` (gitignored; `python build_live_demo.py`), separate demo ledger; per-family flagged share matches full-data rates.

## Rules
- Write or amend `docs/stage10-evaluation-plan.md` and commit it before running anything new. Run each confirmatory experiment once; say how many times you looked.
- Do not tune on held-out data. S10b (both snapshots), S10c and S10d are used up; any new test needs a fresh stream (seed 7 or later, excluding all earlier streams); few flagged benign rows remain unused.
- Never put labels, outcomes or rewards in the policy context or an LLM prompt (tests enforce the policy side). Labels are read only after an action is chosen.
- New features stay off by default; `backend/main.py` behaviour changes only by a separate decision.
- Never fabricate asset criticality, analyst history or costs. If simulated, say so everywhere it appears.
- Any change to a reward table needs a new version name.
- Run the full test suite before saying anything is done; add a test for every bug fixed; report failures plainly. Run `e2e_check.py` after changes (README_STAGE10.md step 2).
- Do not edit earlier results files in `backend/experiments/` or earlier results sections in `docs/`.
- Do not commit datasets, `.jsonl` streams, `.env` or the SQLite ledger.
