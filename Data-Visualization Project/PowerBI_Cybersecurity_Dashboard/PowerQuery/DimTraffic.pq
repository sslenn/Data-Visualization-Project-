let
    Values = List.Sort(List.Distinct(Source_CleanedCybersecurity[Traffic Type])),
    T = Table.FromList(Values, Splitter.SplitByNothing(), {"Traffic Type"}),
    Key = Table.AddIndexColumn(T, "TrafficKey", 1, 1, Int64.Type)
in
    Key
