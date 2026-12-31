# Sentinel — *The Cheapest Way to Stop This Attack*

Dunesday Hackathon · **Track 1: Project Doomsday (Cybersecurity)**

**Live Demo:** [https://sentinel-csyi.onrender.com/](https://sentinel-csyi.onrender.com/)

Sentinel helps a college lab or small organization turn scattered alerts into **one ordered incident**, see **how far the attacker can get**, and compare containment options by **reachable asset value reduced AND work disrupted** — with evidence behind every step.

> **Why Sentinel is different:** Blast-radius graphs and device isolation already exist. Sentinel's pitch is the **side-by-side cost/risk comparison** computed live from the network topology, verifying reachability from **every** compromised host (including multi-hop pivots and 1-, 2-, and 3-action combinations, plus an extended search up to 6 actions to surface lower-disruption alternatives).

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

## Quick Start (Fresh Clone, Offline)

Requirements: **Python 3.13** (`.venv` uses **Python 3.13.5**, invoked via `py -3.13`), **Node.js 18+**.

Trained model artifacts (`ml/artifacts/`) are committed in Git, so you do **not** need to download CIC-IDS2017 to run or test the app.

```powershell
# 1. Create a Python 3.13 virtual environment
py -3.13 -m venv .venv

# 2. Install pinned backend & test dependencies
#    (pandas and scikit-learn are commented out — only needed for ml/train_xgb.py)
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# 3. Install frontend dependencies
cd frontend
npm ci
cd ..

# 4. Start both backend (127.0.0.1:8000) and frontend (127.0.0.1:5173)
.\run.ps1
```

Open **http://127.0.0.1:5173** and click **Start**.

### Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q backend/tests
```

All **42 tests** cover:
- `Flow` excludes `label_hint`, `auth_result`, and `username` (separate `AuthEvent`).
- Rule alerts always carry `confidence: null` and raw evidence; brute-force counts match actual events.
- Blocking `ws-03 → file-srv` does **not** protect `student-db` once `file-srv` is compromised, and blocking only `file-srv → student-db` misses the `admin-pc` pivot.
- Containment planner searches all 1-, 2-, and 3-action combinations (plus extended search up to 6 actions), prunes redundant plans, tracks `protects_db`, `stops_exfiltration`, and `cuts_inbound`, and updates later scores after actions are applied.
- Applied containment blocks matching later replay flows and login events.
- `lock_account` removes **only** edges whose `requires_account` matches that account.
- ML `Portscan` (`T1046`) alerts join the incident only when an active `scan_fan_out` rule alert agrees for the same `(src_host, dst_host)` (order-independent).
- Nightly backup alert stays **out** of `incident.stages` and can be dismissed as a false positive.
- Special states (unconfirmed/suspicious incidents, leaf hosts, `student-db` damage-control fallback), 3× Reset → Start determinism, and full API / report / summary flow.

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
  - `train`: 276,448 rows · `val`: 59,240 rows · `test`: 59,246 rows (394,934 cleaned rows total).
- **Model**: Single `XGBClassifier` (`tree_method="hist"`, `class_weighting="none"`, `112` trees, no SMOTE, no ensemble, no deep learning).
- **Row caps**: Benign flows are capped at **`60,000` rows per day** (`MAX_BENIGN_PER_DAY = 60_000`) and each attack class is capped at **`35,000` rows** (`MAX_ATTACK_ROWS_PER_CLASS = 35_000`), sampled uniformly along time.
- **Validation split note**: The validation split (`59,240` rows) was used to compare 3 class-weighting candidates (`none`: `val_macro_f1 = 0.9857`, `sqrt_balanced`: `0.9805`, `balanced`: `0.9786`), **not** for early stopping or other hyperparameter tuning.
- **Macro-F1**: **`0.8156`** overall · **`0.8711`** for classes with `support >= 20`.
- **Overall Benign FPR**: **`0.502%`** (`0.00502`).
- **Overall Attack Miss Rate** (argmax, attack predicted as `BENIGN`): **`1.8415%`** (`0.018415`).
- **As deployed (`confidence_threshold = 0.65`)**: Benign FPR **`0.502%`** (`0.00502`) · Attack Miss Rate **`2.1788%`** (`0.021788`).
- **Training time**: `450.7s` (3 candidate models).

| Class | Support | Precision | Recall | F1 | FPR |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 44,421 | 0.9939 | 0.9950 | 0.9944 | 0.018415 |
| Botnet | 111 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| DDoS | 5,250 | 1.0000 | 0.9987 | 0.9993 | 0.000000 |
| DoS GoldenEye | 1,136 | 0.9991 | 1.0000 | 0.9996 | 0.000017 |
| DoS Hulk | 5,250 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| DoS Slowhttptest | 261 | 0.3405 | 0.4828 | 0.3994 | 0.004137 |
| DoS Slowloris | 579 | 0.9933 | 0.5095 | 0.6735 | 0.000034 |
| FTP-Patator | 596 | 1.0000 | 0.9950 | 0.9975 | 0.000000 |
| Heartbleed | 2 | 0.0000 | 0.0000 | 0.0000 | 0.000000 |
| Infiltration | 6 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| Infiltration - Portscan | 920 | 0.9850 | 0.9967 | 0.9908 | 0.000240 |
| Portscan | 253 | 0.4574 | 0.7431 | 0.5663 | 0.003780 |
| SSH-Patator | 445 | 1.0000 | 0.9258 | 0.9615 | 0.000000 |
| Web Attack - Brute Force | 11 | 1.0000 | 1.0000 | 1.0000 | 0.000000 |
| Web Attack - SQL Injection | 2 | 1.0000 | 0.5000 | 0.6667 | 0.000000 |
| Web Attack - XSS | 3 | 1.0000 | 0.6667 | 0.8000 | 0.000000 |

### Known Misses & Limitations
- **Capping benign traffic probably makes precision optimistic**: in real lab traffic, the benign-to-attack ratio is much higher than in the capped training/test splits (`60,000` benign/day, `35,000` per attack class).
- **Validation split scope**: `val_df` (`59,240` rows) selected only `class_weighting` (`none` vs `sqrt_balanced` vs `balanced`); no early stopping or hyperparameter search was run.
- **Known misses (`recall < 0.50`)**: **`Heartbleed`** (recall `0.0000`, support=`2`) and **`DoS Slowhttptest`** (recall `0.4828`, support=`261`).
- **Additional weak results**: **`DoS Slowloris` recall** (`0.5095`, support=`579`) and **`Portscan` precision** (`0.4574`, recall `0.7431`, F1 `0.5663`, support=`253`) — which is why ML `Portscan` (`T1046`) alerts join the incident only when an active Layer 2 `scan_fan_out` rule alert agrees for the same `(src_host, dst_host)`.
- **Tiny classes**: `Heartbleed`, `Infiltration`, `Web Attack - Brute Force`, `Web Attack - SQL Injection`, and `Web Attack - XSS` have only `2–11` test rows each, so their metrics are statistically noisy.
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
