using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static InventoryServer DeploymentFixtureServer(string directory)
        {
            ServerOptions options = ServerOptions.Parse(new string[] { "--data", directory, "--config", Path.Combine(directory, "none.json"), "--token", "deployment-test-token" });
            options.AdDescriptionSyncEnabled = false; options.AdSyncEnabled = false;
            return new InventoryServer(options);
        }

        private static string ReceiveDeploymentFixture(InventoryServer server, string version)
        {
            RequestContext request = new RequestContext(); request.Headers = new Dictionary<string, string>();
            request.Headers["x-inventory-token"] = "deployment-test-token";
            // Client clocks and server-owned fields from an uploaded payload cannot confirm a push.
            request.Body = "{\"computerName\":\"DEPLOY-TEST\",\"clientVersion\":\"" + version + "\",\"collectedAt\":\"1990-01-01T00:00:00Z\",\"lastInventoryReceivedAtUtc\":\"2999-01-01T00:00:00Z\",\"lastInstalledAtUtc\":\"2000-01-01T00:00:00Z\"}";
            using (MemoryStream response = new MemoryStream())
            {
                server.ReceiveInventory(response, request);
                return Encoding.UTF8.GetString(response.ToArray());
            }
        }

        private static string TestEarlyReportSurvivesDeploymentCompletion()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-early-report-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = DeploymentFixtureServer(directory);
                DateTime started = DateTime.UtcNow.AddSeconds(-1), beforeReceipt = DateTime.UtcNow;
                if (!ReceiveDeploymentFixture(server, "0.22.0").StartsWith("HTTP/1.1 200")) return "Fresh report was rejected.";
                string path = Path.Combine(directory, "DEPLOY-TEST.json");
                Dictionary<string, object> report = ReadReportSnapshot(path);
                DateTime received = ParseUtcDate(GetStringValue(report, "lastInventoryReceivedAtUtc"), DateTime.MinValue);
                if (received < beforeReceipt || received > DateTime.UtcNow || report.ContainsKey("lastInstalledAtUtc")) return "Ingestion trusted server-owned fields supplied by the client.";
                string original = File.ReadAllText(path);
                server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "0.22.0", "0.22.0", started);
                if (File.ReadAllText(path) != original) return "Deployment completion rewrote an already received report.";
                return null;
            }
            finally { RemoveTestFixtureDirectory(directory); }
        }

        private static string TestOldReportsCannotConfirmDeployment()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-old-report-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = DeploymentFixtureServer(directory);
                DateTime started = DateTime.UtcNow;
                string path = Path.Combine(directory, "DEPLOY-TEST.json");
                foreach (string version in new string[] { "0.21.0", "0.22.0" })
                {
                    Dictionary<string, object> report = new Dictionary<string, object>();
                    report["computerName"] = "DEPLOY-TEST"; report["clientVersion"] = version;
                    report["collectedAt"] = "2999-01-01T00:00:00Z";
                    report["lastInventoryReceivedAtUtc"] = started.AddHours(-1).ToString("o");
                    WriteReportAtomically(path, CreateJsonSerializer().Serialize(report));
                    server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "0.22.0", null, started);
                    if (String.IsNullOrEmpty(GetStringValue(ReadReportSnapshot(path), "lastInstalledAtUtc"))) return "A pre-deployment report or client clock confirmed installation.";
                }
                // A report from the old version during this push still cannot confirm the new version.
                ReceiveDeploymentFixture(server, "0.21.0");
                server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "0.22.0", null, started.AddSeconds(-1));
                if (String.IsNullOrEmpty(GetStringValue(ReadReportSnapshot(path), "lastInstalledAtUtc"))) return "An old-version report during deployment confirmed the new version.";
                return null;
            }
            finally { RemoveTestFixtureDirectory(directory); }
        }

        private static string TestLateReportClearsDeploymentMarker()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-late-report-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = DeploymentFixtureServer(directory);
                string path = Path.Combine(directory, "DEPLOY-TEST.json");
                ReceiveDeploymentFixture(server, "0.21.0");
                server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "0.22.0", null, DateTime.UtcNow);
                if (String.IsNullOrEmpty(GetStringValue(ReadReportSnapshot(path), "lastInstalledAtUtc"))) return "Awaiting-report state was not set before a new-version report.";
                ReceiveDeploymentFixture(server, "0.22.0");
                Dictionary<string, object> report = ReadReportSnapshot(path);
                if (report.ContainsKey("lastInstalledAtUtc") || GetStringValue(report, "clientVersion") != "0.22.0") return "A real report did not clear the pending deployment marker.";
                return null;
            }
            finally { RemoveTestFixtureDirectory(directory); }
        }

        private static string TestNoOpAndOldReportDeploymentState()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-noop-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = DeploymentFixtureServer(directory);
                string path = Path.Combine(directory, "DEPLOY-TEST.json");
                ReceiveDeploymentFixture(server, "2.4.0");
                server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "2.4.0", "2.4.0", DateTime.UtcNow, "already-current");
                Dictionary<string, object> report = ReadReportSnapshot(path);
                // Server receipt and deployment start can share a clock tick. A genuine
                // current report may be kept unchanged instead of adding no-op metadata.
                if (report.ContainsKey("lastInstalledAtUtc") || GetStringValue(report, "clientVersion") != "2.4.0") return "No-op push created pending state or changed the reported version.";
                server.PatchClientReportVersionAfterInstall("DEPLOY-TEST", "2.5.0", "2.5.0", DateTime.UtcNow, "updated");
                ReceiveDeploymentFixture(server, "2.4.0");
                report = ReadReportSnapshot(path);
                if (!report.ContainsKey("lastInstalledAtUtc") || GetStringValue(report, "clientVersion") != "2.4.0" || GetStringValue(report, "expectedClientVersion") != "2.5.0") return "Old HTTP inventory erased deployment state or faked the reported version.";
                ReceiveDeploymentFixture(server, "2.5.0");
                report = ReadReportSnapshot(path);
                if (report.ContainsKey("lastInstalledAtUtc") || GetStringValue(report, "deploymentState") != "report-confirmed") return "Matching HTTP report was not confirmed.";
                return null;
            }
            finally { RemoveTestFixtureDirectory(directory); }
        }
    }
}
