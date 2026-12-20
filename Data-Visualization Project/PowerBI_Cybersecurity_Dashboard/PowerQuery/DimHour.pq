let
    Hours = List.Sort(List.Distinct(Source_CleanedCybersecurity[Hour])),
    T = Table.FromList(Hours, Splitter.SplitByNothing(), {"Hour"}),
    Typed = Table.TransformColumnTypes(T, {{"Hour", Int64.Type}}),
    Label = Table.AddColumn(Typed, "Hour Label", each Text.PadStart(Text.From([Hour]), 2, "0") & ":00", type text),
    Sort = Table.AddColumn(Label, "Hour Sort", each [Hour], Int64.Type),
    Key = Table.AddColumn(Sort, "HourKey", each [Hour], Int64.Type)
in
    Key
