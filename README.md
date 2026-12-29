# Sentinel — *The Cheapest Way to Stop This Attack*

Dunesday Hackathon · **Track 1: Project Doomsday (Cybersecurity)**

Sentinel helps a college lab or small organization turn scattered alerts into **one ordered incident**, see **how far the attacker can get**, and compare containment options by **reachable asset value reduced AND work disrupted** — with evidence behind every step.

> **Why Sentinel is different:** Blast-radius graphs and device isolation already exist. Sentinel's pitch is the **side-by-side cost/risk comparison** computed live from the network topology, verifying reachability from **every** compromised host (including multi-hop pivots and minimal 2-action combinations when no single action suffices).

---

## Architecture

```mermaid
flowchart LR
    R["Deterministic Replay<br/>(baseline → benign burst → attack)"] --> WS["FastAPI + WebSocket<br/>(/ws/replay)"]
    WS --> L1["Layer 1: XGBoost<br/>(81 flow features + SHAP)"]
    WS --> L2["Layer 2: Context Rules<br/>(scan, AuthEvent logins,<br/>first-time edge, outbound vol)"]
    L1 --> INC["Incident Builder<br/>(unlinked backup stays standalone)"]
    L2 --> INC
    INC --> PLAN["Containment Planner<br/>(NetworkX multi-host reachability<br/>+ disruption formulas)"]
    INC --> DB[("SQLite<br/>(alerts & decisions)")]
    PLAN --> UI["React + Vite + Tailwind + Cytoscape.js<br/>(Solid = observed, Dashed = possible)"]
    INC --> REP["Markdown / JSON Report<br/>+ LLM Summary (template fallback)"]
```

---

## Quick Start (Offline, One Command)

Requirements: **Python 3.13** (`py -3.13`), **Node.js 18+**.

```powershell
# 1. Start both backend (127.0.0.1:8000) and frontend (127.0.0.1:5173)
.\run.ps1
```

Open **http://127.0.0.1:5173** and click **Start**.

### Running Tests

```powershell
.\.venv\Scripts\pytest.exe -v backend/tests
```

All 10 tests cover:
- `Flow` excludes `label_hint`, `auth_result`, and `username` (separate `AuthEvent`).
- Rule alerts always carry `confidence: null` and raw evidence.
- Blocking `ws-03 → file-srv` does **not** protect `student-db` once `file-srv` is compromised.
- Blocking only `file-srv → student-db` misses the `file-srv → admin-pc → student-db` pivot.
- Recommended containment leaves **zero paths** to `student-db` from every compromised or reachable host.
- `lock_account` removes **only** edges whose `requires_account` matches that account.
- Nightly backup alert stays **out** of `incident.stages` and can be dismissed as a false positive.
- 3× Reset → Start determinism produces identical alerts, stages, and recommendations.
- Full end-to-end API flow (replay, FP dismissal, approve containment, summary fallback, report download).

---

## Feature Flags (P1/P2 Never Break P0)

| Variable | Default | Effect when `false` |
| :--- | :---: | :--- |
| `SENTINEL_ENABLE_ML` | `true` | Runs Layer 2 rules only |
| `SENTINEL_ENABLE_SHAP` | `true` | Omits SHAP driver bullets |
| `SENTINEL_ENABLE_LLM` | `true` | Uses deterministic offline template summary |
| `OPENAI_API_KEY` | `""` | If unset/offline, automatically falls back to template |

---

## ML Model & Evaluation (Honest, Leakage-Free)

- **Dataset**: DistriNet improved/relabelled **CIC-IDS2017** (2,099,976 raw rows across 5 days).
- **Cleaning**: All `*- Attempted` labels mapped to `BENIGN`; feature duplicates dropped; `Bwd URG Flags` (constant) dropped.
- **Excluded columns**: `id`, `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Timestamp`, `Label`, `Attempted Category`.
- **Features kept**: **81 numeric flow features**.
- **Split**: Strict **70 / 15 / 15 temporal split within each class** (sorted by `Timestamp` — never random split).
  - `train`: 279,152 rows · `val`: 59,819 rows · `test`: 59,825 rows.
- **Model**: Single `XGBClassifier` (`tree_method="hist"`, no SMOTE, no ensemble, no deep learning).
- **Row caps**: Benign flows are capped at **`60,000` rows per day** (`MAX_BENIGN_PER_DAY = 60_000`) and each attack class is capped at **`35,000` rows** (`MAX_ATTACK_ROWS_PER_CLASS = 35_000`), sampled uniformly along time.
- **Validation split note**: The validation split (`59,819` rows) was passed to `eval_set` during `fit`, **not** used for hyperparameter tuning or early stopping.
- **Overall Benign FPR**: **`0.5311%`** (`0.005311`).
- **Overall Attack Miss Rate** (attack predicted as `BENIGN`): **`1.8145%`** (`0.018145`).
- **Training time**: `194.1s`.

| Class | Support | Precision | Recall | F1 | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 45,000 | 0.9940 | 0.9947 | 0.9944 | 0.018145 |
| Botnet | 111 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| DDoS | 5,250 | 1.0000 | 0.9987 | 0.9993 | 0.000000 |
| DoS GoldenEye | 1,136 | 0.9991 | 1.0000 | 0.9996 | 0.000017 |
| DoS Hulk | 5,250 | 0.9990 | 1.0000 | 0.9995 | 0.000092 |
| DoS Slowhttptest | 261 | 0.3333 | 0.4674 | 0.3892 | 0.004096 |
| DoS Slowloris | 579 | 0.9933 | 0.5112 | 0.6750 | 0.000034 |
| FTP-Patator | 596 | 1.0000 | 0.9950 | 0.9975 | 0.000000 |
| Heartbleed | 2 | 0.0000 | 0.0000 | 0.0000 | 0.000000 |
| Infiltration | 6 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| Infiltration - Portscan | 920 | 0.9860 | 0.9967 | 0.9914 | 0.000221 |
| Portscan | 253 | 0.4416 | 0.7470 | 0.5551 | 0.004012 |
| SSH-Patator | 445 | 1.0000 | 0.9281 | 0.9627 | 0.000000 |
| Web Attack - Brute Force | 11 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| Web Attack - SQL Injection | 2 | 1.0000 | 0.5000 | 0.6667 | 0.000000 |
| Web Attack - XSS | 3 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |

### Known Misses & Limitations
- **Capping benign traffic probably makes precision optimistic**: in real lab traffic, the benign-to-attack ratio is much higher than in the capped training/test splits (`60,000` benign/day, `35,000` per attack class).
- **Validation split was not used for tuning or early stopping**: `val_df` (`59,819` rows) was only passed to `eval_set` without `early_stopping_rounds`.
- **Known misses (`recall < 0.50`)**: **`Heartbleed`** (recall `0.0000`, support=`2`) and **`DoS Slowhttptest`** (recall `0.4674`, support=`261`).
- **Additional weak results**: **`DoS Slowloris` recall** (`0.5112`, support=`579`) and **`Portscan` precision** (`0.4416`, recall `0.7470`, F1 `0.5551`, support=`253`) — showing why Layer 2 context rules (`scan_fan_out`) run alongside XGBoost.
- **Data origin transparency**: Port scan flows in the demo replay use held-out CIC-IDS2017 rows (`data_origin: "dataset_heldout"`). Brute force (`AuthEvent`), lateral movement, database attempt, nightly backup, and exfiltration are scripted (`data_origin: "scripted"`) and explicitly labelled in the UI.
- **No unverified anomaly detector**: we did not add an anomaly detector claiming to catch unseen attacks without a validated benchmark.
- **Containment is simulated**: approving an action updates the in-memory graph and SQLite audit log; it does not modify real firewalls or AD accounts.

---

## Key Files
- [contracts/topology.json](contracts/topology.json) — 15-host college lab topology, `asset_value`, `requires_account`, services & criticality
- [contracts/schemas.json](contracts/schemas.json) — Shared data contract documentation
- [CHALLENGES.md](CHALLENGES.md) — Real issues hit during development (feeds the Challenges slide)
- [docs/demo_script.md](docs/demo_script.md) — 2-minute live demo script & backup video checklist
- [ml/train_xgb.py](ml/train_xgb.py) — Temporal-split XGBoost trainer & evaluator
- [run.ps1](run.ps1) — One-command offline launcher
