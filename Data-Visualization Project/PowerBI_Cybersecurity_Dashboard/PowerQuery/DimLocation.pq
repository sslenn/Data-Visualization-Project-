let
    T = Table.Distinct(Table.SelectColumns(Source_CleanedCybersecurity, {"State", "City", "Geo-location Data"})),
    Key = Table.AddIndexColumn(T, "LocationKey", 1, 1, Int64.Type)
in
    Key
