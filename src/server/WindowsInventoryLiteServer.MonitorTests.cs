using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static string TestMonitorSchemaValidation()
        {
            string error;
            if (!ValidateInventoryShape(CreateJsonSerializer().Deserialize<Dictionary<string, object>>("{\"computerName\":\"LEGACY\"}"), out error)) return "Legacy report was rejected.";
            foreach (string json in new string[] {
                "{\"monitors\":{}}", "{\"monitors\":[null]}", "{\"monitors\":[{\"model\":[]}]}",
                "{\"monitors\":[{\"diagonalInches\":\"24\"}]}", "{\"monitors\":[{\"diagonalInches\":-1}]}",
                "{\"monitors\":[{\"active\":\"true\"}]}", "{\"monitorCollectionStatus\":\"other\"}",
                "{\"monitors\":[{\"present\":\"true\"}]}", "{\"monitorCollectionDiagnostics\":[]}" })
            {
                if (ValidateInventoryShape(CreateJsonSerializer().Deserialize<Dictionary<string, object>>(json), out error)) return "Malformed monitor report was accepted: " + json;
            }
            return null;
        }

        private static string SendMonitorFixture(InventoryServer server, string fields)
        {
            RequestContext request = new RequestContext(); request.Headers = new Dictionary<string, string>();
            request.Headers["x-inventory-token"] = "monitor-test-token";
            request.Body = "{\"computerName\":\"MONITOR-TEST\"," + fields + "}";
            using (MemoryStream response = new MemoryStream())
            {
                server.ReceiveInventory(response, request);
                return Encoding.UTF8.GetString(response.ToArray());
            }
        }

        private static string TestMonitorIngestionAndFailedScanRetention()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-monitors-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                ServerOptions options = ServerOptions.Parse(new string[] { "--data", directory, "--config", Path.Combine(directory, "none.json"), "--token", "monitor-test-token" });
                options.AdDescriptionSyncEnabled = false; options.AdSyncEnabled = false;
                InventoryServer server = new InventoryServer(options);
                string path = Path.Combine(directory, "MONITOR-TEST.json");
                if (!SendMonitorFixture(server, "\"monitors\":[{\"manufacturer\":\"Samsung\",\"model\":\"Fixture\",\"diagonalInches\":24}],\"monitorCollectionStatus\":\"ok\"").StartsWith("HTTP/1.1 200")) return "Valid observation was rejected.";
                Dictionary<string, object> initial = ReadReportSnapshot(path);
                if (((ArrayList)initial["monitors"]).Count != 1 || !initial.ContainsKey("monitorObservedAt")) return "Monitor report was not stored.";
                SendMonitorFixture(server, "\"monitors\":[],\"monitorCollectionStatus\":\"unavailable\"");
                Dictionary<string, object> failed = ReadReportSnapshot(path);
                if (((ArrayList)failed["monitors"]).Count != 1 || !Object.Equals(failed["monitorDataStale"], true) || !Object.Equals(initial["monitorObservedAt"], failed["monitorObservedAt"])) return "Failed scan erased or refreshed the last-known observation.";
                SendMonitorFixture(server, "\"software\":[]");
                Dictionary<string, object> legacy = ReadReportSnapshot(path);
                if (((ArrayList)legacy["monitors"]).Count != 1 || !Object.Equals(legacy["monitorDataStale"], true)) return "A legacy report erased known monitor data.";
                string before = File.ReadAllText(path);
                if (!SendMonitorFixture(server, "\"monitors\":[{\"diagonalInches\":\"bad\"}]").StartsWith("HTTP/1.1 400") || File.ReadAllText(path) != before) return "Invalid monitor data changed the stored report.";
                SendMonitorFixture(server, "\"monitors\":[],\"monitorCollectionStatus\":\"ok\"");
                Dictionary<string, object> empty = ReadReportSnapshot(path);
                if (((ArrayList)empty["monitors"]).Count != 0 || !Object.Equals(empty["monitorDataStale"], false)) return "Successful empty scan did not clear stale observations.";
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}
