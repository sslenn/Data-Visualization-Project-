# Report page specification

Page title: **Cybersecurity Attack Overview**

Slicers: Attack Type, Severity Level, Year. Keep interactions enabled with every KPI and chart.

KPI cards: Total Events; Percent Blocked; Percent High Severity; Mean Anomaly Score.

1. Monthly Attacks by Type — line chart; `DimDate[Month]`, `DimAttack[Attack Type]`, `[Total Events]`. Subtitle: `October 2023 is partial`.
2. Attack Counts by Day and Hour — matrix; rows `DimDate[Day of Week]`, columns `DimHour[Hour Label]`, values `[Total Events]`, conditional formatting.
3. Attack Counts by Type — horizontal bar; `DimAttack[Attack Type]`, `[Total Events]`.
4. Severity Distribution by Attack Type — stacked column; attack type, severity level, `[Total Events]`.
5. Attacks by Network Segment and Attack Type — treemap; group network segment, details attack type, `[Total Events]`.
6. Attack Counts by Protocol and Traffic Type — bubble/scatter; protocol, traffic type, `[Total Events]` as size.
7. Response Action Share by Severity — 100% stacked column; severity, action, `[Action Share %]`. Annotation: `Blocking does not increase for High severity`.
8. Anomaly Score Bands by Severity — stacked column; anomaly band, severity, `[Total Events]`.
9. Detection Signal Trigger Rate by Severity — clustered column. Use a field parameter named `Detection Signal` with the five measures: IoC Detection Rate, Alert Trigger Rate, Proxy Usage Rate, Firewall Log Rate, IDS/IPS Alert Rate; legend severity.
10. Events Across Indian States — horizontal bar; `DimLocation[State]`, `[Total Events]`.

Story text: The synthetic dataset is broadly uniform across attack types, severity, protocols, segments, detection signals, and geography. High-severity events are not blocked more often than low-severity events, suggesting that the response policy should be reviewed. Do not generalize these synthetic data patterns to real-world attack prevalence.
