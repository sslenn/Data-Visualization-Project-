let
    Source = Source_CleanedCybersecurity,
    Dates = Table.Distinct(Table.SelectColumns(Table.AddColumn(Source, "DateKey", each Date.From([Timestamp]), type date), {"DateKey"})),
    Rename = Table.RenameColumns(Dates, {{"DateKey", "Date"}}),
    Year = Table.AddColumn(Rename, "Year", each Date.Year([Date]), Int64.Type),
    Quarter = Table.AddColumn(Year, "Quarter", each "Q" & Text.From(Date.QuarterOfYear([Date])), type text),
    MonthNumber = Table.AddColumn(Quarter, "Month Number", each Date.Month([Date]), Int64.Type),
    Month = Table.AddColumn(MonthNumber, "Month", each Date.StartOfMonth([Date]), type date),
    MonthName = Table.AddColumn(Month, "Month Name", each Date.ToText([Date], "MMMM"), type text),
    MonthSort = Table.AddColumn(MonthName, "Month Sort", each Date.Year([Date]) * 100 + Date.Month([Date]), Int64.Type),
    DayName = Table.AddColumn(MonthSort, "Day of Week", each Date.DayOfWeekName([Date]), type text),
    DaySort = Table.AddColumn(DayName, "Day Sort", each Date.DayOfWeek([Date], Day.Monday) + 1, Int64.Type),
    DateKey = Table.AddColumn(DaySort, "DateKey", each [Date], type date)
in
    DateKey
