using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static string TestWindowsOnlyAcknowledgement()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-windows-scope-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                ServerOptions settings = ServerOptions.Parse(new string[] { "--data", directory, "--config", Path.Combine(directory, "none.json"), "--token", "scope-test-token" });
                settings.WindowsDefaultIntervalHours = 9;
                settings.AdDescriptionSyncEnabled = false;
                InventoryServer server = new InventoryServer(settings);
                RequestContext request = new RequestContext();
                request.Headers = new Dictionary<string, string>(); request.Headers["x-inventory-token"] = "scope-test-token";
                request.Body = "{\"computerName\":\"WINDOWS-SCOPE\",\"software\":[{\"name\":\"Example\",\"version\":\"1.0\"}]}";
                using (MemoryStream response = new MemoryStream())
                {
                    server.ReceiveInventory(response, request);
                    string raw = Encoding.UTF8.GetString(response.ToArray());
                    Dictionary<string, object> ack = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(raw.Substring(raw.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4));
                    Dictionary<string, object> config = ack["config"] as Dictionary<string, object>;
                    if (config == null || Convert.ToInt32(config["intervalHours"]) != 9) return "Inventory interval acknowledgement changed.";
                    if (!ack.ContainsKey("licenseKeySources")) return "Authenticated license sources were omitted.";
                    foreach (string key in config.Keys)
                    {
                        if (key.IndexOf("software", StringComparison.OrdinalIgnoreCase) >= 0 || key.IndexOf("windowsUpdate", StringComparison.OrdinalIgnoreCase) >= 0)
                            return "A retired job setting was advertised: " + key;
                    }
                    Dictionary<string, object> report = ReadReportSnapshot(Path.Combine(directory, "WINDOWS-SCOPE.json"));
                    if (report == null || !report.ContainsKey("software")) return "Installed-software inventory was lost.";
                }
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }

        private static string TestWindowsActionRejectsUnsupportedMode()
        {
            return TestRejectedWindowsAction("{\"mode\":\"force-linux\",\"targets\":\"TEST-PC\"}");
        }

        private static string TestWindowsActionRejectsInvalidShape()
        {
            return TestRejectedWindowsAction("{\"mode\":\"windows\",\"targets\":[\"TEST-PC\"]}");
        }

        private static string TestRejectedWindowsAction(string body)
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-action-scope-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = new InventoryServer(ServerOptions.Parse(new string[] { "--data", directory, "--config", Path.Combine(directory, "none.json") }));
                RequestContext request = new RequestContext(); request.Body = body;
                using (MemoryStream response = new MemoryStream())
                {
                    server.StartClientAction(response, request, "install");
                    string wire = Encoding.UTF8.GetString(response.ToArray());
                    if (!wire.StartsWith("HTTP/1.1 400", StringComparison.Ordinal)) return "Invalid action was not rejected: " + wire;
                    if (server.installJobs.Count != 0) return "Invalid action queued a deployment.";
                }
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}
