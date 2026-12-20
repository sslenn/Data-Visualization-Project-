# Cybersecurity Dashboard — Power BI implementation

This folder contains the approved Power BI implementation for the cybersecurity dashboard. The easiest route is to load `Cybersecurity_Dashboard_Model.xlsx` directly in Power BI Desktop; it contains the cleaned source plus the fact and dimension sheets. The Power Query definitions are also included for a refreshable query-based model.

## Load order

1. Open Power BI Desktop and choose **Get data → Excel**, then select `Cybersecurity_Dashboard_Model.xlsx`.
2. Select `FactSecurityEvents` and all `Dim*` sheets, then choose **Load**.
3. For the query-based route, choose **Get data → Blank query**, paste each `.pq` expression into Advanced Editor, and name the query exactly as the file name (without `.pq`). Keep `Source_CleanedCybersecurity` connection-only.
4. Create the relationships listed in `model-relationships.csv`.
5. Add the measures from `Measures.dax` to `FactSecurityEvents`.
6. Build the page from `report-spec.md`. The three slicers are `DimAttack[Attack Type]`, `DimSeverity[Severity Level]`, and `DimDate[Year]`.

The source is intentionally limited to `Datasets/cleaned_cybersecurity_attacks.csv`. No dropped PII fields are reintroduced. October 2023 remains in the model and is marked as a partial month.

## Validation

Run from the project root:

```text
python PowerBI_Cybersecurity_Dashboard\validate_dashboard.py
```

The validator checks the approved unfiltered benchmarks, including the 40,000-row grain, action/severity rates, attack counts, state coverage/range, and detection signal rates by severity.

## Important Power BI settings

- Set `DimDate[Month]` to sort by `DimDate[Month Sort]`.
- Set `DimDate[Day of Week]` to sort by `DimDate[Day Sort]`.
- Set `DimHour[Hour Label]` to sort by `DimHour[Hour Sort]`.
- Set `DimSeverity[Severity Level]` to sort by `DimSeverity[Severity Sort]`.
- Set `DimAnomalyBand[Anomaly Band]` to sort by `DimAnomalyBand[Band Sort]`.
- Mark `DimDate` as the date table using `DimDate[Date]`.
- Use single-direction, one-to-many relationships from every dimension to the fact table.
