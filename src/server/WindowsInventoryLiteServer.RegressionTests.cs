using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static string TestInventoryMergeUsesCurrentReport()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-report-race-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            Thread worker = null;
            try
            {
                ServerOptions settings = ServerOptions.Parse(new string[] { "--data", directory, "--token", "race-test-token" });
                settings.AdDescriptionSyncEnabled = false;
                InventoryServer server = new InventoryServer(settings);
                string path = Path.Combine(directory, "RACE-PC.json");
                WriteReportAtomically(path, "{\"computerName\":\"RACE-PC\",\"adDescription\":\"old\",\"wsusScannedCabHash\":\"old\"}");
                RequestContext request = new RequestContext();
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "race-test-token";
                request.Body = "{\"computerName\":\"RACE-PC\",\"software\":[]}";
                Exception failure = null;
                worker = new Thread(delegate()
                {
                    try { using (MemoryStream response = new MemoryStream()) server.ReceiveInventory(response, request); }
                    catch (Exception ex) { failure = ex; }
                });
                bool blocked = false;
                lock (server.reportFileLock)
                {
                    worker.Start();
                    DateTime deadline = DateTime.UtcNow.AddSeconds(5);
                    while (DateTime.UtcNow < deadline)
                    {
                        if ((worker.ThreadState & ThreadState.WaitSleepJoin) != 0) { blocked = true; break; }
                        Thread.Sleep(1);
                    }
                    WriteReportAtomically(path, "{\"computerName\":\"RACE-PC\",\"adDescription\":\"new\",\"wsusScannedCabHash\":\"new\",\"hasUsbStorage\":true}");
                }
                if (!worker.Join(5000)) return "Ingestion did not finish after releasing the report lock.";
                if (!blocked) return "Ingestion did not reach the contested report lock.";
                if (failure != null) return failure.Message;
                Dictionary<string, object> saved = ReadReportSnapshot(path);
                if (GetStringValue(saved, "adDescription") != "new" || GetStringValue(saved, "wsusScannedCabHash") != "new" || !Convert.ToBoolean(saved["hasUsbStorage"]))
                    return "A stale inventory snapshot overwrote current server-owned fields.";
                return null;
            }
            finally
            {
                if (worker != null && worker.IsAlive) worker.Join(10000);
                Directory.Delete(directory, true);
            }
        }

        private static string TestStrictHttpFraming()
        {
            string[] invalid = {
                "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n{}",
                "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                "POST / HTTP/1.1\r\nContent-Length: text\r\n\r\n",
                "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
                "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "POST / HTTP/1.1\r\nContent-Length: 16777217\r\n\r\n"
            };
            foreach (string request in invalid)
            {
                try { using (MemoryStream input = new MemoryStream(Encoding.UTF8.GetBytes(request))) ReadRequest(input); }
                catch (RequestParseException) { continue; }
                return "Accepted invalid HTTP framing: " + request;
            }
            using (MemoryStream input = new MemoryStream(Encoding.UTF8.GetBytes("POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")))
            {
                if (ReadRequest(input).Body != "{}") return "Valid body was changed.";
            }
            return null;
        }

        private static string TestCabRedirectValidation()
        {
            Uri start = new Uri("https://go.microsoft.com/fwlink/?LinkID=74689");
            string allowed = "https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab";
            if (ResolveCabRedirect(start, allowed, 0).AbsoluteUri != allowed) return "Microsoft redirect rejected.";
            foreach (string target in new string[] { "http://download.windowsupdate.com/a", "https://evil.example/a", "https://download.windowsupdate.com:444/a", "https://user@download.windowsupdate.com/a", null })
            {
                try { ResolveCabRedirect(start, target, 0); }
                catch (InvalidOperationException) { continue; }
                return "Unsafe redirect accepted.";
            }
            try { ResolveCabRedirect(start, allowed, 5); }
            catch (InvalidOperationException) { return null; }
            return "Redirect limit was ignored.";
        }

        private static string TestInventoryShapeValidation()
        {
            string error;
            Dictionary<string, object> legacy = new Dictionary<string, object>();
            legacy["computerName"] = "LEGACY-01";
            if (!ValidateInventoryShape(legacy, out error)) return "Legacy minimal report rejected: " + error;
            legacy["software"] = new Dictionary<string, object>();
            if (ValidateInventoryShape(legacy, out error)) return "Object accepted as software array.";
            legacy["software"] = new ArrayList(new object[] { null, "invalid" });
            if (ValidateInventoryShape(legacy, out error)) return "Scalar software entries accepted.";
            legacy["software"] = new ArrayList(new object[] { new Dictionary<string, object>() });
            if (!ValidateInventoryShape(legacy, out error)) return error;
            legacy["software"] = new ArrayList(new object[] { new Dictionary<string, object> { { "name", 123 } } });
            return ValidateInventoryShape(legacy, out error) ? "Numeric software name accepted." : null;
        }

        private static string TestAtomicReportReplacement()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-atomic-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                string path = Path.Combine(directory, "report.json");
                WriteReportAtomically(path, "{\"computerName\":\"OLD\"}");
                WriteReportAtomically(path, "{\"computerName\":\"NEW\"}");
                if (GetStringValue(ReadReportSnapshot(path), "computerName") != "NEW") return "Replacement was not committed.";
                if (Directory.GetFiles(directory).Length != 1) return "Temporary file leaked.";
                return null;
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}
