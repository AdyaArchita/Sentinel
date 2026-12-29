# Sentinel — Engineering Challenges Log

Real issues encountered during development (for the Dunesday "Challenges Faced" slide):

1. **Python 3.15 default vs ML wheel availability**
   - Default `python` on the laptop is `3.15.2`, where prebuilt wheels for `xgboost`/`shap` are unavailable.
   - Fix: explicitly use the installed `Python 3.13 (64-bit)` (`py -3.13`) for the project virtual environment.

2. **Unsorted timestamps in CIC-IDS2017 `tuesday.csv`**
   - First-to-last row timestamps in `tuesday.csv` span only `11:53 -> 12:09`, indicating out-of-order rows or narrow capture ordering.
   - Fix: always parse and sort by `Timestamp` within each attack class before performing the temporal train/validation/test split.

3. **Extreme class imbalance in DistriNet CIC-IDS2017**
   - 5 classes have fewer than 100 rows (`Heartbleed`: 11, `Web Attack - SQL Injection`: 13, `Web Attack - XSS`: 18, `Infiltration`: 36, `Web Attack - Brute Force`: 73), while `BENIGN` has 1,582,566 rows.
   - Fix: report per-class precision/recall/F1 and known misses honestly rather than hiding behind overall accuracy.

4. **Multi-hop indirect reachability to the crown jewel**
   - A naive containment plan that only blocks `file-srv -> student-db` still leaves `file-srv -> admin-pc -> student-db` open!
   - Fix: simulate every containment option (and 2-action combinations when needed) with full NetworkX reachability from ALL compromised hosts, and lock down the invariant with automated tests.

5. **Separating network flows from authentication logs & rule confidence**
   - Real NetFlow/CIC-IDS2017 records do not contain usernames or auth outcomes, and deterministic rules do not produce calibrated probabilities.
   - Fix: split `AuthEvent` into its own schema/stream and set `confidence: null` for rule alerts, surfacing raw evidence instead.
