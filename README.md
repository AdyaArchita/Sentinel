# Sentinel — *The Cheapest Way to Stop This Attack*

Dunesday Hackathon · **Track 1: Project Doomsday (Cybersecurity)**

Sentinel helps a college lab or small organization turn scattered alerts into **one ordered incident**, see **how far the attacker can get**, and compare containment options by **risk removed AND work disrupted** — with evidence behind every step.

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
- **Overall Benign FPR**: **`0.5311%`** (training time: 209.6s).

| Class | Support | Precision | Recall | F1 | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 45,000 | 0.994 | 0.995 | 0.994 | 0.0181 |
| Botnet | 111 | 1.000 | 1.000 | 1.000 | 0.0000 |
| DDoS | 5,250 | 1.000 | 0.999 | 0.999 | 0.0000 |
| DoS GoldenEye | 1,136 | 0.999 | 1.000 | 1.000 | 0.0000 |
| DoS Hulk | 5,250 | 0.999 | 1.000 | 1.000 | 0.0001 |
| DoS Slowhttptest | 261 | 0.333 | 0.467 | 0.389 | 0.0041 |
| DoS Slowloris | 579 | 0.993 | 0.511 | 0.675 | 0.0000 |
| FTP-Patator | 596 | 1.000 | 0.995 | 0.998 | 0.0000 |
| Heartbleed | 2 | 0.000 | 0.000 | 0.000 | 0.0000 |
| Infiltration | 6 | 1.000 | 1.000 | 1.000 | 0.0000 |
| Infiltration - Portscan | 920 | 0.986 | 0.997 | 0.991 | 0.0002 |
| Portscan | 253 | 0.442 | 0.747 | 0.555 | 0.0040 |
| SSH-Patator | 445 | 1.000 | 0.928 | 0.963 | 0.0000 |
| Web Attack - Brute Force | 11 | 1.000 | 1.000 | 1.000 | 0.0000 |
| Web Attack - SQL Injection | 2 | 1.000 | 0.500 | 0.667 | 0.0000 |
| Web Attack - XSS | 3 | 1.000 | 1.000 | 1.000 | 0.0000 |

### Known Misses & Limitations
- **`Heartbleed`** (recall `0.000`, support=2) and **`DoS Slowhttptest`** (recall `0.467`, support=261) are known misses on the temporal test split.
- **`Portscan`** precision (`0.442`) / recall (`0.747`) drops under strict temporal splitting compared to random splits — which is why Layer 2 context rules (`scan_fan_out`) run alongside XGBoost.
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
