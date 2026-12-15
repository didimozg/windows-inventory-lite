using System;
using System.IO;
using System.Net;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static string TestIngestionLogRetentionDuringWriteFailure()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-ingestion-memory-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                ServerOptions options = ServerOptions.Parse(new string[] { "--data", directory });
                options.IngestionRejectionLogMaxEntries = 100;
                options.IngestionRejectionLogRetentionDays = 30;
                InventoryServer server = new InventoryServer(options);
                server.reverseDnsCache[IPAddress.Loopback] = "localhost";
                string blocker = Path.Combine(directory, "_logs");
                File.WriteAllText(blocker, "Test fixture blocks log-directory creation.");
                RequestContext request = new RequestContext(); request.RemoteAddress = IPAddress.Loopback;
                for (int i = 0; i < 1000; i++)
                {
                    server.RecordIngestionRejection(request, "windows-inventory", "test");
                    if (server.ingestionRejectionLog.Count > 150) return "Ingestion log grew beyond its bound.";
                }
                File.Delete(blocker);
                server.RecordIngestionRejection(request, "windows-inventory", "recovered");
                if (server.ingestionRejectionLogNeedsRewrite) return "Log did not recover after disk access returned.";
                if (File.ReadAllLines(server.GetIngestionRejectionLogPath()).Length != server.ingestionRejectionLog.Count) return "Retained snapshot was not persisted.";
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}
