let
    T = Table.Distinct(Table.SelectColumns(Source_CleanedCybersecurity, {"Device OS", "Browser Family"})),
    Key = Table.AddIndexColumn(T, "DeviceKey", 1, 1, Int64.Type)
in
    Key
