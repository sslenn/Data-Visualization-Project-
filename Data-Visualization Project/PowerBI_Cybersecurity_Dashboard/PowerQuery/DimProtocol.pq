let
    Values = List.Sort(List.Distinct(Source_CleanedCybersecurity[Protocol])),
    T = Table.FromList(Values, Splitter.SplitByNothing(), {"Protocol"}),
    Key = Table.AddIndexColumn(T, "ProtocolKey", 1, 1, Int64.Type)
in
    Key
