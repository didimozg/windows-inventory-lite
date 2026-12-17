using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private Dictionary<string, string> ReadMonitorAliases(out string revision)
        {
            revision = "";
            Dictionary<string, string> aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string path = Path.Combine(options.DataPath, "monitor-manufacturer-aliases.json");
            try
            {
                FileInfo file = new FileInfo(path);
                if (!file.Exists || file.Length > 65536) return aliases;
                Dictionary<string, object> entries = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
                if (entries == null || entries.Count > 256) return aliases;
                foreach (KeyValuePair<string, object> entry in entries)
                {
                    string code = entry.Key.ToUpperInvariant();
                    string name = entry.Value as string;
                    if (code.Length != 3 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || code[2] < 'A' || code[2] > 'Z'
                        || String.IsNullOrEmpty(name) || name.Trim().Length == 0 || name.Length > 80) return new Dictionary<string, string>();
                    foreach (char character in name) if (Char.IsControl(character)) return new Dictionary<string, string>();
                    aliases[code] = name.Trim();
                }
                revision = file.LastWriteTimeUtc.Ticks + ":" + file.Length;
            }
            catch { aliases.Clear(); }
            return aliases;
        }

        private static void ApplyMonitorAliases(Dictionary<string, object> report, Dictionary<string, string> aliases, string revision)
        {
            report["monitorAliasRevision"] = revision;
            object value;
            ArrayList monitors = report.TryGetValue("monitors", out value) ? value as ArrayList : null;
            if (monitors == null) return;
            foreach (object item in monitors)
            {
                Dictionary<string, object> monitor = item as Dictionary<string, object>;
                if (monitor == null) continue;
                string code = GetStringValue(monitor, "manufacturerCode"), alias;
                string manufacturer = GetStringValue(monitor, "manufacturer");
                if (code != null && aliases.TryGetValue(code, out alias) && (String.IsNullOrEmpty(manufacturer) || String.Equals(manufacturer, code, StringComparison.OrdinalIgnoreCase)))
                {
                    monitor["reportedManufacturer"] = manufacturer;
                    monitor["manufacturer"] = alias;
                }
            }
        }

        private static string TestMonitorAliasesPreserveReportedFacts()
        {
            Dictionary<string, object> monitor = new Dictionary<string, object>();
            monitor["manufacturerCode"] = "XYZ"; monitor["manufacturer"] = "XYZ"; monitor["model"] = "Fixture"; monitor["diagonalInches"] = 23.4;
            Dictionary<string, object> report = new Dictionary<string, object>(); report["monitors"] = new ArrayList { monitor };
            Dictionary<string, string> aliases = new Dictionary<string, string> { { "XYZ", "Fixture Brand" } };
            ApplyMonitorAliases(report, aliases, "revision");
            if (GetStringValue(monitor, "manufacturer") != "Fixture Brand" || GetStringValue(monitor, "manufacturerCode") != "XYZ"
                || GetStringValue(monitor, "reportedManufacturer") != "XYZ" || Convert.ToDouble(monitor["diagonalInches"]) != 23.4) return "Alias overwrote raw facts.";
            monitor["manufacturer"] = "Reported Brand";
            ApplyMonitorAliases(report, aliases, "revision");
            if (GetStringValue(monitor, "manufacturer") != "Reported Brand") return "Alias overrode a recognized manufacturer.";
            return null;
        }

        private static string TestMonitorAliasFileValidation()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-aliases-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                InventoryServer server = DeploymentFixtureServer(directory);
                string path = Path.Combine(directory, "monitor-manufacturer-aliases.json"), revision;
                File.WriteAllText(path, "{\"xyz\":\"Fixture Brand\"}");
                Dictionary<string, string> aliases = server.ReadMonitorAliases(out revision);
                if (aliases.Count != 1 || !aliases.ContainsKey("XYZ") || revision.Length == 0) return "Valid aliases were not loaded case-insensitively.";
                foreach (string invalid in new string[] { "{broken", "{\"XY\":\"Invalid\"}", "{\"XYZ\":12}", "{\"XYZ\":\"\"}" })
                {
                    File.WriteAllText(path, invalid);
                    if (server.ReadMonitorAliases(out revision).Count != 0) return "Invalid alias file was accepted.";
                }
                File.WriteAllText(path, new String(' ', 65537));
                if (server.ReadMonitorAliases(out revision).Count != 0) return "Oversized alias file was accepted.";
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}
