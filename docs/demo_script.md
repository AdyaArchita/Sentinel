# Sentinel: 2-minute demo script

**Pitch:** "Sentinel shows what it costs to stop an attack, before you act."

## Setup
1. Run `.\run.ps1`, open `http://127.0.0.1:5173` full screen.
2. Click **Reset**. Rehearse Reset → Start three times.

## Walkthrough

**0:00–0:20 | Problem**
"College IT teams get scattered alerts, and the usual advice is 'isolate the server', which also knocks out real work. Sentinel joins the alerts into one incident and compares ways to contain it."

**0:20–0:55 | Replay** (click **Start**)
"This is a simulated lab. The port-scan flows use held-out CIC-IDS2017 feature vectors and are flagged by our XGBoost model and a rule. The later stages are scripted and detected by rules."
- Port scan: `gateway → ws-03`
- SSH brute force: `lab_admin` fails, then succeeds
- Backup alert: "A large transfer, but not linked to the attack."
- Lateral movement: `ws-03 → file-srv`
- Database attempt, then 120 MB leaving from `file-srv`

**0:55–1:10 | False alarm**
Click **Not a threat** on the `backup-srv` alert. "The analyst dismisses it, and the attack chain is unchanged."

**1:10–1:45 | Containment** (the main point)
"A good plan has to do three things: protect the database, stop the leak and lock the attacker out." Point to the top three rows:

| Plan | Actions | Disruption | Exposure cut | Say |
|---|---|---|---|---|
| Recommended | 3 | 40.6 | 75% | "Quick to carry out." |
| Isolate both hosts | 2 | 50.0 | 88% | "Cuts more exposure, breaks more." |
| Six blocks | 6 | 28.1 | 75% | "Same exposure cut, less disruption, twice the steps." |

"The analyst chooses the trade-off." Click **Approve** on the recommended plan. The banner reads **Database contained**.

**1:45–2:00 | Report**
Click **Summary**, then **Report**. "Every containment figure is computed from the network graph."

## If judges ask
- **How accurate is the model?** On our test split, 0.50% of benign flows are falsely flagged. At our deployed threshold we miss 2.18% of attacks. Portscan precision is 0.46, and slow DoS attacks are our weak spot.
- **Is the split realistic?** It is by time within each class, so scores may be higher than on new traffic.
- **Why recommend 3 actions if 6 is cheaper?** Fewer steps are faster to carry out. Both are shown.
- **Is this a live network?** No, it is a replay on a modelled topology.
