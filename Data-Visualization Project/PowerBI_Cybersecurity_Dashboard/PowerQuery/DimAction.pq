let
    Values = List.Sort(List.Distinct(Source_CleanedCybersecurity[Action Taken])),
    T = Table.FromList(Values, Splitter.SplitByNothing(), {"Action Taken"}),
    Key = Table.AddIndexColumn(T, "ActionKey", 1, 1, Int64.Type)
in
    Key
