let
    Order = {"0-25", "25-50", "50-75", "75-100"},
    T = Table.FromList(Order, Splitter.SplitByNothing(), {"Anomaly Band"}),
    Sort = Table.AddIndexColumn(T, "Band Sort", 1, 1, Int64.Type),
    Key = Table.AddColumn(Sort, "BandKey", each [Band Sort], Int64.Type)
in
    Key
