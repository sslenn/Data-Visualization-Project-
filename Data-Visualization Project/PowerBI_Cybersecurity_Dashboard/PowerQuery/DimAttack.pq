let
    Values = List.Sort(List.Distinct(Source_CleanedCybersecurity[Attack Type])),
    T = Table.FromList(Values, Splitter.SplitByNothing(), {"Attack Type"}),
    Key = Table.AddIndexColumn(T, "AttackKey", 1, 1, Int64.Type)
in
    Key
