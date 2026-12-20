"""Create an Excel workbook that can be loaded directly into Power BI."""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
source = ROOT / "Datasets" / "cleaned_cybersecurity_attacks.csv"
output = ROOT / "PowerBI_Cybersecurity_Dashboard" / "Cybersecurity_Dashboard_Model.xlsx"
df = pd.read_csv(source, parse_dates=["Timestamp", "Month"])
df.insert(0, "EventID", range(1, len(df) + 1))
df["DateKey"] = df["Timestamp"].dt.normalize()
df["HourKey"] = df["Timestamp"].dt.hour
df["Month Number"] = df["Timestamp"].dt.month

def keyed(values, key_name):
    values = sorted(pd.Series(values).dropna().unique().tolist())
    return pd.DataFrame({key_name: range(1, len(values) + 1), "Value": values})

attack = keyed(df["Attack Type"], "AttackKey").rename(columns={"Value": "Attack Type"})
severity = pd.DataFrame({"SeverityKey": [1, 2, 3], "Severity Level": ["Low", "Medium", "High"], "Severity Sort": [1, 2, 3]})
action = keyed(df["Action Taken"], "ActionKey").rename(columns={"Value": "Action Taken"})
segment = keyed(df["Network Segment"], "SegmentKey").rename(columns={"Value": "Network Segment"})
protocol = keyed(df["Protocol"], "ProtocolKey").rename(columns={"Value": "Protocol"})
traffic = keyed(df["Traffic Type"], "TrafficKey").rename(columns={"Value": "Traffic Type"})
location = df[["State", "City", "Geo-location Data"]].drop_duplicates().reset_index(drop=True)
location.insert(0, "LocationKey", range(1, len(location) + 1))
device = df[["Device OS", "Browser Family"]].drop_duplicates().reset_index(drop=True)
device.insert(0, "DeviceKey", range(1, len(device) + 1))
anomaly = pd.DataFrame({"BandKey": range(1, 5), "Anomaly Band": ["0-25", "25-50", "50-75", "75-100"], "Band Sort": range(1, 5)})
hours = pd.DataFrame({"HourKey": range(24), "Hour": range(24)})
hours["Hour Label"] = hours["Hour"].map(lambda x: f"{x:02d}:00")
hours["Hour Sort"] = hours["Hour"]
dates = pd.DataFrame({"Date": sorted(df["DateKey"].dropna().unique())})
dates["DateKey"] = dates["Date"]
dates["Year"] = dates["Date"].dt.year
dates["Quarter"] = "Q" + dates["Date"].dt.quarter.astype(str)
dates["Month Number"] = dates["Date"].dt.month
dates["Month"] = dates["Date"].dt.to_period("M").dt.to_timestamp()
dates["Month Name"] = dates["Date"].dt.month_name()
dates["Month Sort"] = dates["Date"].dt.year * 100 + dates["Date"].dt.month
dates["Day of Week"] = dates["Date"].dt.day_name()
dates["Day Sort"] = dates["Date"].dt.dayofweek + 1

def add_key(table, field, dimension, key):
    return table.merge(dimension[[key, field]], on=field, how="left")

df = add_key(df, "Attack Type", attack, "AttackKey")
df = add_key(df, "Severity Level", severity, "SeverityKey")
df = add_key(df, "Action Taken", action, "ActionKey")
df = add_key(df, "Network Segment", segment, "SegmentKey")
df = add_key(df, "Protocol", protocol, "ProtocolKey")
df = add_key(df, "Traffic Type", traffic, "TrafficKey")
df = df.merge(location, on=["State", "City", "Geo-location Data"], how="left")
df = df.merge(device, on=["Device OS", "Browser Family"], how="left")
df = add_key(df, "Anomaly Band", anomaly, "BandKey").rename(columns={"BandKey": "AnomalyBandKey"})

sheets = {"CleanedCybersecurity": pd.read_csv(source, parse_dates=["Timestamp", "Month"]), "FactSecurityEvents": df, "DimDate": dates, "DimHour": hours, "DimAttack": attack, "DimSeverity": severity, "DimAction": action, "DimNetworkSegment": segment, "DimProtocol": protocol, "DimTraffic": traffic, "DimLocation": location, "DimDevice": device, "DimAnomalyBand": anomaly}
with pd.ExcelWriter(output, engine="openpyxl", date_format="yyyy-mm-dd", datetime_format="yyyy-mm-dd hh:mm:ss") as writer:
    for name, table in sheets.items():
        table.to_excel(writer, sheet_name=name, index=False)
print(f"Created {output}")
