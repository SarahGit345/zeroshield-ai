# Amendment 16 mitigation playbook: one-time evaluation on S10d

Stream `replay_stream_share10_seed6.jsonl` SHA-256 `950d1b958e9fb0a87d0bb742e666b6fe6516d2010a6056e5d27a1de67d6f018a`; 2161 flagged alerts. ATT&CK 20.1; playbook `mitigation-playbook-v1`; looked at once. Playbook applied as if containment were chosen. Count (rate, Wilson 95%).

## TF-IDF only

| family | alerts | relevant step | only irrelevant steps | evidence only | reference only | nothing |
|---|---|---|---|---|---|---|
| DDoS | 43 | 29 (67.4%, 52.5-79.5) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 1 (2.3%, 0.4-12.1) | 13 (30.2%, 18.6-45.1) |
| DoS | 43 | 8 (18.6%, 9.7-32.6) | 4 (9.3%, 3.7-21.6) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 31 (72.1%, 57.3-83.3) |
| Mirai | 43 | 22 (51.2%, 36.8-65.4) | 1 (2.3%, 0.4-12.1) | 0 (0.0%, 0.0-8.2) | 5 (11.6%, 5.1-24.5) | 15 (34.9%, 22.4-49.8) |
| Recon | 43 | 0 (0.0%, 0.0-8.2) | 36 (83.7%, 70.0-91.9) | 0 (0.0%, 0.0-8.2) | 1 (2.3%, 0.4-12.1) | 6 (14.0%, 6.6-27.3) |
| Brute Force | 43 | 12 (27.9%, 16.7-42.7) | 16 (37.2%, 24.4-52.1) | 0 (0.0%, 0.0-8.2) | 4 (9.3%, 3.7-21.6) | 11 (25.6%, 14.9-40.2) |
| Spoofing | 43 | 0 (0.0%, 0.0-8.2) | 33 (76.7%, 62.3-86.8) | 0 (0.0%, 0.0-8.2) | 6 (14.0%, 6.6-27.3) | 4 (9.3%, 3.7-21.6) |
| Web-Based | 43 | 0 (0.0%, 0.0-8.2) | 24 (55.8%, 41.1-69.6) | 0 (0.0%, 0.0-8.2) | 1 (2.3%, 0.4-12.1) | 18 (41.9%, 28.4-56.7) |

| benign flagged | alerts | any containment step (if approved) | containment allowed without approval | no step |
|---|---|---|---|---|
| Benign | 1860 | 1424 (76.6%, 74.6-78.4) | 1262 (67.8%, 65.7-69.9) | 419 (22.5%, 20.7-24.5) |

Concrete steps: 5289; linked in ATT&CK to their technique: 5289. Dropped by the consistency gate: none.

Most frequent steps: DDoS: RATE_LIMIT_SOURCE 29, BLOCK_SOURCE_TEMPORARY 29, LOCK_TARGET_ACCOUNT_TEMPORARY 13, FORCE_CREDENTIAL_RESET 13; DoS: RATE_LIMIT_SOURCE 8, BLOCK_SOURCE_TEMPORARY 8, LOCK_TARGET_ACCOUNT_TEMPORARY 6, FORCE_CREDENTIAL_RESET 6; Mirai: RATE_LIMIT_SOURCE 22, BLOCK_SOURCE_TEMPORARY 22, LOCK_TARGET_ACCOUNT_TEMPORARY 18, FORCE_CREDENTIAL_RESET 18; Recon: RATE_LIMIT_SOURCE 30, BLOCK_SOURCE_TEMPORARY 30, LOCK_TARGET_ACCOUNT_TEMPORARY 22, FORCE_CREDENTIAL_RESET 22; Brute Force: RATE_LIMIT_SOURCE 27, BLOCK_SOURCE_TEMPORARY 27, LOCK_TARGET_ACCOUNT_TEMPORARY 12, FORCE_CREDENTIAL_RESET 12; Spoofing: RATE_LIMIT_SOURCE 33, BLOCK_SOURCE_TEMPORARY 33, LOCK_TARGET_ACCOUNT_TEMPORARY 27, FORCE_CREDENTIAL_RESET 27; Web-Based: RATE_LIMIT_SOURCE 23, BLOCK_SOURCE_TEMPORARY 23, LOCK_TARGET_ACCOUNT_TEMPORARY 11, FORCE_CREDENTIAL_RESET 11; Benign: RATE_LIMIT_SOURCE 1262, BLOCK_SOURCE_TEMPORARY 1262, LOCK_TARGET_ACCOUNT_TEMPORARY 698, FORCE_CREDENTIAL_RESET 698

## TF-IDF + guarded mapping + v2 filter + score gate

| family | alerts | relevant step | only irrelevant steps | evidence only | reference only | nothing |
|---|---|---|---|---|---|---|
| DDoS | 43 | 29 (67.4%, 52.5-79.5) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 1 (2.3%, 0.4-12.1) | 13 (30.2%, 18.6-45.1) |
| DoS | 43 | 8 (18.6%, 9.7-32.6) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 35 (81.4%, 67.4-90.3) |
| Mirai | 43 | 22 (51.2%, 36.8-65.4) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 21 (48.8%, 34.6-63.2) |
| Recon | 43 | 18 (41.9%, 28.4-56.7) | 7 (16.3%, 8.1-30.0) | 0 (0.0%, 0.0-8.2) | 2 (4.7%, 1.3-15.5) | 16 (37.2%, 24.4-52.1) |
| Brute Force | 43 | 3 (7.0%, 2.4-18.6) | 11 (25.6%, 14.9-40.2) | 0 (0.0%, 0.0-8.2) | 3 (7.0%, 2.4-18.6) | 26 (60.5%, 45.6-73.6) |
| Spoofing | 43 | 0 (0.0%, 0.0-8.2) | 16 (37.2%, 24.4-52.1) | 0 (0.0%, 0.0-8.2) | 4 (9.3%, 3.7-21.6) | 23 (53.5%, 38.9-67.5) |
| Web-Based | 43 | 0 (0.0%, 0.0-8.2) | 13 (30.2%, 18.6-45.1) | 0 (0.0%, 0.0-8.2) | 0 (0.0%, 0.0-8.2) | 30 (69.8%, 54.9-81.4) |

| benign flagged | alerts | any containment step (if approved) | containment allowed without approval | no step |
|---|---|---|---|---|
| Benign | 1860 | 356 (19.1%, 17.4-21.0) | 355 (19.1%, 17.4-20.9) | 1504 (80.9%, 79.0-82.6) |

Concrete steps: 1444; linked in ATT&CK to their technique: 1444. Dropped by the consistency gate: none.

Most frequent steps: DDoS: RATE_LIMIT_SOURCE 29, BLOCK_SOURCE_TEMPORARY 29, IPS_BLOCK_SCAN_SOURCE 9, QUARANTINE_DEVICE_SEGMENT 9; DoS: RATE_LIMIT_SOURCE 8, BLOCK_SOURCE_TEMPORARY 8, LOCK_TARGET_ACCOUNT_TEMPORARY 1, FORCE_CREDENTIAL_RESET 1; Mirai: RATE_LIMIT_SOURCE 22, BLOCK_SOURCE_TEMPORARY 22; Recon: RATE_LIMIT_SOURCE 22, BLOCK_SOURCE_TEMPORARY 22, IPS_BLOCK_SCAN_SOURCE 18, QUARANTINE_DEVICE_SEGMENT 18; Brute Force: RATE_LIMIT_SOURCE 14, BLOCK_SOURCE_TEMPORARY 14, IPS_BLOCK_SCAN_SOURCE 12, QUARANTINE_DEVICE_SEGMENT 12; Spoofing: RATE_LIMIT_SOURCE 16, BLOCK_SOURCE_TEMPORARY 16, LOCK_TARGET_ACCOUNT_TEMPORARY 6, FORCE_CREDENTIAL_RESET 6; Web-Based: RATE_LIMIT_SOURCE 13, BLOCK_SOURCE_TEMPORARY 13, IPS_BLOCK_SCAN_SOURCE 4, QUARANTINE_DEVICE_SEGMENT 4; Benign: RATE_LIMIT_SOURCE 348, BLOCK_SOURCE_TEMPORARY 348, QUARANTINE_DEVICE_SEGMENT 118, IPS_BLOCK_SCAN_SOURCE 107

