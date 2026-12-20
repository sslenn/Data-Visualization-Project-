"""Validate the Power BI source model against the approved dashboard benchmarks."""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CSV = ROOT / "Datasets" / "cleaned_cybersecurity_attacks.csv"
df = pd.read_csv(CSV)

def approx(actual, expected, tolerance):
    return abs(actual - expected) <= tolerance

checks = []
checks.append(("Total Events", len(df) == 40000, len(df)))
blocked = (df["Action Taken"] == "Blocked").mean()
high = (df["Severity Level"] == "High").mean()
mean_anomaly = df["Anomaly Scores"].mean()
checks += [
    ("Percent Blocked", approx(blocked, 0.338, 0.003), blocked),
    ("Percent High Severity", approx(high, 0.335, 0.003), high),
    ("Mean Anomaly Score", approx(mean_anomaly, 50.1, 0.2), mean_anomaly),
]
for attack, expected in {"DDoS": 13428, "Malware": 13307, "Intrusion": 13265}.items():
    checks.append((f"{attack} events", int((df["Attack Type"] == attack).sum()) == expected, int((df["Attack Type"] == attack).sum())))

high_blocked = (df.loc[df["Severity Level"] == "High", "Action Taken"] == "Blocked").mean()
low_blocked = (df.loc[df["Severity Level"] == "Low", "Action Taken"] == "Blocked").mean()
checks += [
    ("High-severity blocked share", approx(high_blocked, 0.339, 0.003), high_blocked),
    ("Low-severity blocked share", approx(low_blocked, 0.340, 0.003), low_blocked),
    ("States", df["State"].nunique() == 28, int(df["State"].nunique())),
    ("State range", df["State"].value_counts().min() == 1373 and df["State"].value_counts().max() == 1498, (int(df["State"].value_counts().min()), int(df["State"].value_counts().max()))),
]
for col in ["IoC Detected", "Alert Triggered", "Proxy Used", "Firewall Log", "IDS/IPS Alert"]:
    rates = df.groupby("Severity Level")[col].apply(lambda s: (s == "Yes").mean())
    checks.append((f"{col} rates by severity", bool(((rates >= 0.47) & (rates <= 0.53)).all()), rates.round(4).to_dict()))

failed = [c for c in checks if not c[1]]
for name, ok, value in checks:
    print(f"{'PASS' if ok else 'FAIL':4} {name}: {value}")
if failed:
    raise SystemExit(f"{len(failed)} validation check(s) failed")
print(f"Validated {len(checks)} checks successfully.")
