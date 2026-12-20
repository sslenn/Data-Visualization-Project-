let
    Order = {"Low", "Medium", "High"},
    T = Table.FromList(Order, Splitter.SplitByNothing(), {"Severity Level"}),
    Sort = Table.AddIndexColumn(T, "Severity Sort", 1, 1, Int64.Type),
    Key = Table.AddColumn(Sort, "SeverityKey", each [Severity Sort], Int64.Type)
in
    Key
