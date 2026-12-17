using System;
using System.Collections.Generic;
using System.IO;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static readonly string[] DeploymentFields = new string[] {
            "expectedClientVersion", "expectedClientVersionNet35", "expectedClientVersionNet40",
            "deploymentOutcome", "deploymentState", "lastDeploymentStartedAtUtc", "lastInstalledAtUtc"
        };

        private static string ParseDeploymentOutcome(string output)
        {
            foreach (string line in (output ?? "").Split('\n'))
            {
                string value = line.Trim();
                const string prefix = "WIL_DEPLOYMENT_OUTCOME=";
                if (!value.StartsWith(prefix, StringComparison.Ordinal)) continue;
                value = value.Substring(prefix.Length);
                if (value == "updated" || value == "already-current" || value == "service-started" || value == "token-restarted") return value;
            }
            return "completed-unverified";
        }

        private static void ApplyDeploymentReceipt(Dictionary<string, object> inventory, Dictionary<string, object> previous)
        {
            // Uploaded fields cannot create, confirm or erase a deployment.
            foreach (string field in DeploymentFields)
            {
                inventory.Remove(field);
                if (previous != null && previous.ContainsKey(field)) inventory[field] = previous[field];
            }
            string expected = GetStringValue(inventory, "expectedClientVersion");
            if (String.IsNullOrEmpty(expected))
            {
                // Legacy optimistic patches have no recoverable original version.
                // A genuine report replaces the legacy marker as before.
                inventory.Remove("lastInstalledAtUtc");
                return;
            }
            if (IsClientVersionCurrent(GetStringValue(inventory, "clientVersion"),
                GetStringValue(inventory, "expectedClientVersionNet35"), GetStringValue(inventory, "expectedClientVersionNet40")))
            {
                inventory.Remove("lastInstalledAtUtc");
                inventory["deploymentState"] = "report-confirmed";
            }
        }

        private void PatchClientReportVersionAfterInstall(string computerName, string net35, string net40, DateTime started)
        {
            PatchClientReportVersionAfterInstall(computerName, net35, net40, started, "updated");
        }

        private void PatchClientReportVersionAfterInstall(string computerName, string net35, string net40, DateTime started, string outcome)
        {
            string expected = net35 ?? net40;
            if (String.IsNullOrEmpty(expected)) return;
            string path = Path.Combine(options.DataPath, SanitizeFileName(computerName) + ".json");
            lock (reportFileLock)
            {
                Dictionary<string, object> report = ReadReportSnapshot(path);
                if (report == null) return;
                bool current = IsClientVersionCurrent(GetStringValue(report, "clientVersion"), net35, net40);
                DateTime received = ParseUtcDate(GetStringValue(report, "lastInventoryReceivedAtUtc"), DateTime.MinValue);
                // Preserve a genuine report that won the race with the installer.
                if (current && received >= started && String.IsNullOrEmpty(GetStringValue(report, "lastInstalledAtUtc"))) return;
                report["expectedClientVersion"] = expected;
                report["expectedClientVersionNet35"] = net35;
                report["expectedClientVersionNet40"] = net40;
                report["deploymentOutcome"] = outcome ?? "completed-unverified";
                report["lastDeploymentStartedAtUtc"] = started.ToString("o");
                if (current && outcome == "already-current")
                {
                    report.Remove("lastInstalledAtUtc");
                    report["deploymentState"] = "already-current";
                }
                else
                {
                    report["lastInstalledAtUtc"] = DateTime.UtcNow.ToString("o");
                    report["deploymentState"] = "awaiting-report";
                }
                WriteReportAtomically(path, CreateJsonSerializer().Serialize(report));
            }
        }

        private static bool ShouldSuppressPendingDeployment(Dictionary<string, object> report, string net35, string net40, DateTime now, int intervalHours)
        {
            DateTime installed = ParseUtcDate(GetStringValue(report, "lastInstalledAtUtc"), DateTime.MinValue);
            int hours = Math.Max(1, Math.Min(24, intervalHours)) + 1;
            return installed <= now && installed > now.AddHours(-hours)
                && IsClientVersionCurrent(GetStringValue(report, "expectedClientVersion"), net35, net40);
        }

        private static string TestDeploymentStateTransitions()
        {
            Dictionary<string, object> previous = new Dictionary<string, object>();
            previous["expectedClientVersion"] = "2.4.0";
            previous["expectedClientVersionNet40"] = "2.4.0";
            previous["lastInstalledAtUtc"] = DateTime.UtcNow.ToString("o");
            previous["deploymentState"] = "awaiting-report";
            Dictionary<string, object> incoming = new Dictionary<string, object>();
            incoming["clientVersion"] = "0.22.0";
            incoming["deploymentState"] = "report-confirmed";
            ApplyDeploymentReceipt(incoming, previous);
            if (GetStringValue(incoming, "deploymentState") != "awaiting-report" || !incoming.ContainsKey("lastInstalledAtUtc")) return "Old report erased pending state.";
            if (!ShouldSuppressPendingDeployment(incoming, null, "2.4.0", DateTime.UtcNow, 6)) return "Recent duplicate push was not suppressed.";
            if (ShouldSuppressPendingDeployment(incoming, null, "2.4.0", DateTime.UtcNow.AddDays(2), 6)) return "Pending suppression did not expire.";
            if (ShouldSuppressPendingDeployment(incoming, null, "2.5.0", DateTime.UtcNow, 6)) return "A newer package was suppressed.";
            incoming["clientVersion"] = "2.4.0";
            ApplyDeploymentReceipt(incoming, previous);
            if (incoming.ContainsKey("lastInstalledAtUtc") || GetStringValue(incoming, "deploymentState") != "report-confirmed") return "Matching report was not confirmed.";
            if (ParseDeploymentOutcome("log\r\nWIL_DEPLOYMENT_OUTCOME=already-current\r\n") != "already-current"
                || ParseDeploymentOutcome("WIL_DEPLOYMENT_OUTCOME=anything") != "completed-unverified") return "Invalid installer outcome parsing.";
            return null;
        }
    }
}
