# Mitigation playbook and action allowlist (amendment 16)

Everything here is simulated. No network or host action is executed, nothing was tested against real traffic, and the playbook is **off by default**. Plan: `docs/stage10-evaluation-plan.md`, amendment 16 (commit `467afdc`, written before any code). Code frozen in `a3d7054` before the test stream was built. Raw results: `backend/experiments/mitigation_a16/` (`result.json`, `summary.md`).

## What it does

The response policy still chooses one of four abstract actions (`AUTO_REMEDIATE`, `CONFIRM_TO_ACT`, `HUMAN_REVIEW`, `MONITOR_ONLY`). The playbook (`backend/services/mitigation_service.py`) adds, for that alert:

1. **Reference mitigations.** For every technique in the alert's ATT&CK context, the mitigations ATT&CK itself links to it (official Enterprise STIX bundle v20.1, extracted by `backend/build_attack_mitigations.py` into `backend/data/attack_mitigations.json`, bundle SHA-256 recorded in the file). These are general guidance, not actions.
2. **Concrete steps**, only from a fixed allowlist of 12 simulated network actions (rate limit, temporary block, IPS drop rule, quarantine segment, ARP/DHCP inspection, temporary account lock, credential reset, MFA ticket, WAF rule, patch ticket, packet capture, watchlist). Each entry names the ATT&CK mitigation it implements, whether it is reversible, its time limit and whether it may run without approval. The table is in the amendment.
3. **Consistency gate.** A step is kept only if ATT&CK v20.1 links its mitigation to that exact technique (a sub-technique without its own links falls back to its parent). Example: ATT&CK links M1030 Network Segmentation to T1557 but not to T1557.002 (ARP poisoning), so the quarantine step is dropped for T1557.002.
4. **Action gate.** No alert or `MONITOR_ONLY`: no step. `HUMAN_REVIEW` (also the safety fallback for unverified reports): steps are recommendations only. `CONFIRM_TO_ACT`: evidence steps (packet capture, watchlist) are simulated, all others wait for approval. `AUTO_REMEDIATE`: only steps that are reversible and allowed without approval are simulated, with an expiry time; the rest wait for approval. An irreversible step (credential reset) can never run without approval. Any step not on the allowlist, or with a longer time limit than its entry, is rejected (`validate_step`).

The playbook reads only the ATT&CK context and the chosen action, never the dataset label (tested). It does not change the policy, its context, the rewards or the ledger; steps are not stored in the ledger. Dataset rows carry no IP addresses or account names, so targets are descriptions ("source of this flow"), not identifiers.

**Turning it on.** `/api/analyze`: set `ZEROSHIELD_MITIGATION_PLAYBOOK=1` before starting the backend. Live monitor: tick "Mitigation playbook (amendment 16)"; the alert detail then shows section 7.

**What ATT&CK itself says about our families** (v20.1): floods (T1498, T1499) have one mitigation, M1037 Filter Network Traffic. Scanning and reconnaissance techniques T1595 and T1590 have only M1056 Pre-compromise ("cannot be easily mitigated with preventive controls"), and T1018 has none; only T1046 Network Service Discovery has network controls (M1030, M1031, M1042). So for most reconnaissance the honest step is a watchlist entry, not a block.

## Evaluation (one time, descriptive)

**Stream S10d** (new, never used before): `build_replay_stream.py --seed 6 --attack-share 0.1 --min-attacks 300 --chunk-rows 200000`, excluding S58, S10, S30, S10b and S10c, original data snapshot (45,808,251 rows read, 0 skipped, 12,783 excluded rows skipped, 0 detection mismatches). SHA-256 `950d1b958e9fb0a87d0bb742e666b6fe6516d2010a6056e5d27a1de67d6f018a`.

**Deviation from the plan.** Only 1,860 flagged benign rows were left after excluding the five earlier streams (10,989 in the whole data), so the builder sampled 1,860 instead of 2,709 and the flagged attack share is 13.9%, not 10%. Rows were not reused. The metrics below are per family, so the share does not change them; the benign rates describe this stream, not deployment traffic.

**Method.** For each of the 2,161 flagged alerts, ATT&CK candidates were recomputed from the stored explanation exactly as in amendment 15, in two modes: TF-IDF only (what the live API uses by default) and the frozen gated guarded mapping (amendments 12 and 15, off by default). The playbook was applied as if containment had been chosen, so every candidate step is counted; which steps would actually run depends on the policy's action. Labels were read only after the steps existed. Looked at once. Wilson 95% intervals in brackets; 43 alerts per attack family.

**Attack alerts with at least one concrete step for a relevant technique:**

| family | TF-IDF only (live default) | gated guarded mapping |
|---|---|---|
| DDoS | 29/43 = 67.4% [52.5, 79.5] | 29/43 = 67.4% [52.5, 79.5] |
| DoS | 8/43 = 18.6% [9.7, 32.6] | 8/43 = 18.6% [9.7, 32.6] |
| Mirai | 22/43 = 51.2% [36.8, 65.4] | 22/43 = 51.2% [36.8, 65.4] |
| Recon | 0/43 = 0% [0, 8.2] | 18/43 = 41.9% [28.4, 56.7] |
| Brute Force | 12/43 = 27.9% [16.7, 42.7] | 3/43 = 7.0% [2.4, 18.6] |
| Spoofing | 0/43 = 0% [0, 8.2] | 0/43 = 0% [0, 8.2] |
| Web-Based | 0/43 = 0% [0, 8.2] | 0/43 = 0% [0, 8.2] |

**Attack alerts whose concrete steps all target an irrelevant technique** (TF-IDF / gated): DoS 4 / 0, Mirai 1 / 0, Recon 36 / 7, Brute Force 16 / 11, Spoofing 33 / 16, Web-Based 24 / 13 (of 43 each). Example: Recon and Spoofing alerts retrieved T1110 or T1498, so the playbook proposed an account lock or a rate limit.

**Benign flagged alerts (false positives), 1,860:**

| | TF-IDF only | gated guarded mapping |
|---|---|---|
| any containment step (would act if approved) | 1,424 = 76.6% [74.6, 78.4] | 356 = 19.1% [17.4, 21.0] |
| a containment step allowed without approval (would run under `AUTO_REMEDIATE`) | 1,262 = 67.8% [65.7, 69.9] | 355 = 19.1% [17.4, 20.9] |
| no step at all | 419 = 22.5% [20.7, 24.5] | 1,504 = 80.9% [79.0, 82.6] |

The steps that would run without approval are temporary rate limits (15 min) and IPS drop rules (30 min); 698 false positives under TF-IDF would also get an account-lock and credential-reset proposal (both need approval).

**Consistency gate.** Every concrete step proposed (5,289 with TF-IDF, 1,444 gated) is linked in ATT&CK v20.1 to its technique; the gate dropped none on this stream, because the frozen technique-to-step table already uses only linked mitigations (also checked by a unit test). The gate matters only if the ATT&CK data or the table changes.

## What this shows and what it does not

- The playbook is only as good as the ATT&CK context it is given. Where retrieval finds the right technique (floods), it proposes the right control (M1037 rate limit or temporary block). Where retrieval is wrong or empty (Spoofing, Web-Based, much of Recon and Brute Force), it proposes nothing or the wrong step. Flow statistics cannot identify application-layer attacks, so for Web-Based no relevant step was proposed in either mode.
- With the live default retrieval, most false positives would receive a containment proposal. The gated mapping cuts that from 76.6% to 19.1%, but costs Brute Force (27.9% to 7.0%) and leaves more DoS and Mirai alerts without any step. These are the same trade-offs amendment 15 found for the context itself.
- The safety property that holds by construction (and is tested) is the action gate: nothing irreversible and nothing marked "needs approval" is ever simulated without approval, and nothing runs on a non-alert or under `MONITOR_ONLY`.
- **Not measured:** whether any step would stop an attack, its side effects on legitimate traffic, analyst agreement with the steps, and how often each step would actually run under the learned policy (the evaluation assumes containment was chosen). The time limits and the without-approval flags are design choices, not measured values.
- **Environment note.** This run used scikit-learn 1.6.1, while the TF-IDF index was saved with 1.7.2 (pinned in `requirements.txt`); scikit-learn printed an `InconsistentVersionWarning`. The retrieval candidates could differ slightly from a run with 1.7.2.

## Reproduce

```powershell
# from backend\ ; the bundle is about 55 MB and not committed
curl.exe -L -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
python build_attack_mitigations.py --bundle enterprise-attack.json      # check bundle_sha256 against the file in git
python evaluate_mitigation.py                                          # refuses to overwrite the one-time result
```

`enterprise-attack-20.1.json` is byte-identical to the file used here (same SHA-256). The unversioned `enterprise-attack.json` changes with each ATT&CK release.

## Checks after the run (2026-12-17)

- **scikit-learn version.** The ATT&CK candidates for all 2,161 flagged S10d alerts were recomputed with scikit-learn 1.7.2 (the pinned version, in a separate environment) and compared with 1.6.1 (used for the run): identical lists for 2,161 of 2,161 alerts in both modes. The version warning above did not change any result. Only candidate lists were compared; no label or metric was looked at again.
- **Counts add up.** Every attack family's five classes sum to 43. Benign, TF-IDF only: 1,424 with a containment step + 419 with no step + 17 with only an evidence step (packet capture or watchlist) = 1,860. Gated: 356 + 1,504 + 0 = 1,860.
- **No flagged benign rows are left unused.** S10d took the last 1,860 of the 10,989 flagged benign rows in the original snapshot. A later confirmatory test that needs false positives cannot get a fresh, unseen set from these files.

## Amendment 17 (2026-12-17, exploratory): score gate on automatic steps

**Why.** With the live default context (TF-IDF), 67.8% of flagged benign alerts on S10d got a containment step that `AUTO_REMEDIATE` would run without approval (mostly `RATE_LIMIT_SOURCE`). Plan: `docs/stage10-evaluation-plan.md`, amendment 17, committed before any code or run.

**What changes.** Only the action gate. Under `AUTO_REMEDIATE`, an automatic containment step runs (simulated) only if the anomaly score is at least k times the threshold (0.0614); otherwise it becomes `PENDING_APPROVAL` and is marked `held_by_score_gate`. The step is still shown, so an analyst can approve it. Evidence steps, the allowlist, the technique map and the consistency gate are unchanged. Off by default: `ZEROSHIELD_MITIGATION_AUTO_GATE=1` turns it on (with the playbook on); playbooks then carry version `mitigation-playbook-v1+autogate-10x`.

**Method.**
- Grid fixed in the plan: k = 1 (amendment 16), 2, 3, 5, 10.
- Rule: highest mean J over the tuning streams, where J = mean over attack families of "relevant automatic step would run" minus the share of flagged benign alerts with any automatic containment step that would run. Ties go to the larger k.
- Tuned on S58, S10 and S30 only (looked at once): k = 10 selected for both context modes ([tune.md](../backend/experiments/mitigation_a17/tune.md)). k = 10 is the edge of the grid; larger values were not tried.
- Frozen in commit `e822f34`, then checked once on S10b, S10c and S10d ([check.md](../backend/experiments/mitigation_a17/check.md)). These streams were not used to choose k, but earlier amendments used them (S10d for amendment 16 at k = 1). No fresh flagged benign data exists, so **this is exploratory, not a confirmatory test**.

**Check results** (every flagged alert treated as if `AUTO_REMEDIATE` were chosen; Wilson 95% intervals in check.md):

| stream | context | benign auto-contained, k=1 | k=10 | attack alerts losing their automatic relevant step |
|---|---|---|---|---|
| S10b | TF-IDF | 69.6% | 5.5% | 1 of 43 DDoS |
| S10c | TF-IDF | 68.6% | 5.3% | 1 of 43 DDoS |
| S10d | TF-IDF | 67.8% | 5.2% | none |
| S10b | gated | 18.3% | 5.4% | 1 of 43 DDoS |
| S10c | gated | 19.6% | 5.3% | 1 of 43 DDoS |
| S10d | gated | 19.1% | 5.1% | none |

Attack families with an automatic relevant step at k = 10 (S10d, TF-IDF): DDoS 67%, Mirai 51%, DoS 19%; Recon 42% in the gated context. Brute Force, Spoofing and Web-Based have no automatic step at any k (their steps always need approval). S10d at k = 1 reproduces amendment 16 exactly.

**What this shows and what it does not.**
- Flood-looking false alarms mostly sit between 1x and 10x the threshold, while the attack alerts that get an automatic step almost all score above 10x. A score gate removes about 92% of automatic actions on false alarms (TF-IDF) at a cost of at most one attack alert per stream.
- About 5% of flagged benign alerts still score above 10x and would still be rate-limited automatically.
- Held steps are not removed: they wait for approval. Benign alerts that would be disrupted *if approved* are unchanged (76.6% TF-IDF, 19.1% gated on S10d). The gate shifts work from automatic action to analyst review; that analyst workload is not measured here.
- k was tuned on streams that share the S10/S30/S58 sampling design; whether k = 10 transfers to other traffic is unknown. Effectiveness of the steps is still not measured, because nothing is executed.

**Reproduce.** From `backend/`: `python evaluate_mitigation_gate.py --tune`, then `--check` (each refuses to run twice; delete `experiments/mitigation_a17/` to rerun).
