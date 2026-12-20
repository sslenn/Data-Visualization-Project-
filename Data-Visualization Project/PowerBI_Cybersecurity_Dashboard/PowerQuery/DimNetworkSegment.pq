let
    Values = List.Sort(List.Distinct(Source_CleanedCybersecurity[Network Segment])),
    T = Table.FromList(Values, Splitter.SplitByNothing(), {"Network Segment"}),
    Key = Table.AddIndexColumn(T, "SegmentKey", 1, 1, Int64.Type)
in
    Key
