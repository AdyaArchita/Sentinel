# Sentinel — 2-Minute Demo Script

**Pitch:** *"Sentinel: the cheapest way to stop this attack."*

## Setup (before judges walk up)
1. Run `.\run.ps1` (starts FastAPI backend on `:8000` and Vite UI on `:5173`).
2. Open `http://127.0.0.1:5173` full-screen (dark single-screen layout).
3. Click **Reset** once so you start cleanly from `t=0.0s`.

## Live Walkthrough (~2:00)

- **0:00–0:20 | Hook & Problem**
  - "Small labs and college IT teams get flooded with alerts, and when an attacker gets in, existing tools either show a noisy graph or say *'isolate the server'* — which knocks out legitimate work."
  - "Sentinel joins scattered alerts into one incident, shows **observed attacks (solid red)** vs **possible next steps (dashed amber)**, and compares containment options by **risk removed AND work disrupted**."

- **0:20–0:55 | Live Replay**
  - Click **Start**.
  - Baseline traffic runs first so *first-time internal connection* means something.
  - Point out each stage as it appears in the right-hand timeline:
    1. **Port scan (`T1046`)** — `gateway → ws-03` (click to expand evidence; note `dataset_heldout` or `scripted` badge + SHAP if ML loaded).
    2. **SSH brute force (`T1110.001`)** — separate `AuthEvent` log stream (`lab_admin` fails 5× then succeeds → `ws-03` compromised).
    3. **Nightly backup alert** — pops up in **Standalone Alerts** (NOT in the attack chain!). Say: *"Notice Sentinel did NOT merge the nightly backup into the attack."*
    4. **Lateral movement (`T1021.002`)** — `ws-03 → file-srv` (first-time SMB).
    5. **DB attempt & Exfiltration (`T1048`)** — `file-srv → student-db:5432`, then 120 MB outbound from `file-srv → gateway`.
  - Read the top status banner: **"Database at risk: 1 hop away from file-srv."**

- **0:55–1:20 | Dismiss False Alarm**
  - Click **FP** on the `backup-srv` nightly backup alert.
  - Show it moves to **Dismissed False Positives** and the incident chain recomputes cleanly without touching the real attack.

- **1:20–1:45 | The Core Pitch — Containment Comparison**
  - Point to the bottom drawer:
    - Show **Block `ws-03 → file-srv`** → badge says **`DB STILL AT RISK`** (because `file-srv` is already compromised!).
    - Show **Block `file-srv → student-db`** alone → still **`DB STILL AT RISK`** (because `admin-pc → student-db` is still reachable!).
    - Show **Isolate `file-srv`** alone → still leaves `ws-03 → admin-pc → student-db` open!
    - Point to **RECOMMENDED**: the lowest-disruption **2-action combination** that cuts **every** path to `student-db`:
      **`Block admin-pc → student-db (TCP/5432) + Block file-srv → student-db (TCP/5432)`**.
  - Click **Approve** → top banner flips emerald: **"Database contained: no path from compromised hosts."**

- **1:45–2:00 | Evidence, Summary & Report**
  - Click **Summary** (offline template fallback or LLM, grounded strictly in recorded evidence).
  - Click **Report** to download `sentinel-incident-report.md`.
  - Close: *"Every metric, every edge, and every recommendation is computed live from the network graph — with evidence behind every step."*

## Backup Video Checklist
- Record one clean 1080p MP4 run-through of the steps above (no mic noise, cursor steady).
- Test Reset → Start **3 times** before recording.
