using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private sealed class ClientReportSnapshot
        {
            public string FileName;
            public DateTime UpdatedAtUtc;
            public Dictionary<string, object> Report;
        }

        private List<ClientReportSnapshot> ReadClientReportSnapshots()
        {
            List<ClientReportSnapshot> snapshots = new List<ClientReportSnapshot>();
            System.Web.Script.Serialization.JavaScriptSerializer serializer = CreateJsonSerializer();
            foreach (string file in Directory.GetFiles(options.DataPath, "*.json"))
            {
                try
                {
                    Dictionary<string, object> report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                    if (report == null || String.IsNullOrEmpty(GetStringValue(report, "computerName"))) continue;
                    snapshots.Add(new ClientReportSnapshot { FileName = Path.GetFileName(file), UpdatedAtUtc = File.GetLastWriteTimeUtc(file), Report = report });
                }
                catch { /* Tolerate removed, corrupt and concurrently replaced files. */ }
            }
            // Request-local only: callers redact/mutate these dictionaries, and decrypted
            // activation keys must not be retained in a process-wide report cache.
            return snapshots;
        }
    }
}
