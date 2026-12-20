let
    FilePath = "D:\\DV\\Data-Visualization Project\\PowerBI_Cybersecurity_Dashboard\\Cybersecurity_Dashboard_Model.xlsx",
    Workbook = Excel.Workbook(File.Contents(FilePath), null, true),
    Source = Workbook{[Item="CleanedCybersecurity", Kind="Sheet"]}[Data],
    Headers = Table.PromoteHeaders(Source, [PromoteAllScalars=true]),
    Types = Table.TransformColumnTypes(Headers, {{"Timestamp", type datetime}, {"Source Port", Int64.Type}, {"Destination Port", Int64.Type}, {"Packet Length", Int64.Type}, {"Anomaly Scores", type number}, {"Year", Int64.Type}, {"Month", type date}, {"Hour", Int64.Type}, {"Blocked", Int64.Type}})
in
    Types
