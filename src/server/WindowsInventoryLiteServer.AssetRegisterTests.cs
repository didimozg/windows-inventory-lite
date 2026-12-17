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
        private static bool RunAssetRegisterTests(TextWriter output)
        {
            bool passed = true;
            passed &= SelfTestCheck(output, "Asset inventory numbers are unique and invalid saves do not advance revision", delegate { return AssetFixture(TestAssetIdentityAndValidation); });
            passed &= SelfTestCheck(output, "Asset transfers close history and prevent unsafe retirement/archival", delegate { return AssetFixture(TestAssetTransfers); });
            passed &= SelfTestCheck(output, "Two identical monitor cards stay separate and survive report deletion/restart", delegate { return AssetFixture(TestAssetObservationIndependence); });
            passed &= SelfTestCheck(output, "Concurrent asset edits conflict and failed persistence leaves committed data intact", delegate { return AssetFixture(TestAssetConcurrencyAndFailure); });
            passed &= SelfTestCheck(output, "Malformed asset storage fails closed and API rejects malformed payloads", delegate { return AssetFixture(TestAssetApiAndCorruptStorage); });
            return passed;
        }

        private static string AssetFixture(Func<InventoryServer, string> test)
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-assets-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try { return test(DeploymentFixtureServer(directory)); }
            finally { RemoveTestFixtureDirectory(directory); }
        }

        private static void RemoveTestFixtureDirectory(string directory)
        {
            string full = Path.GetFullPath(directory);
            string temporary = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!full.StartsWith(temporary, StringComparison.OrdinalIgnoreCase) || !Path.GetFileName(full).StartsWith("wil-", StringComparison.Ordinal))
                throw new InvalidOperationException("Refusing to remove a non-fixture directory.");
            // Antivirus/indexing can delay a deleted child's removal on Windows.
            // Retry only fixture cleanup, never assertions or production writes.
            for (int attempt = 0; Directory.Exists(full); attempt++)
            {
                try { Directory.Delete(full, true); }
                catch (IOException) { if (attempt >= 4) throw; Thread.Sleep(50); }
            }
        }

        private static Dictionary<string, object> AssetPayload(long revision, string number)
        {
            return new Dictionary<string, object> { { "revision", revision }, { "name", "Fixture desktop" }, { "type", "desktop" }, { "inventoryNumber", number }, { "state", "active" } };
        }

        private static string ExpectAssetFailure(Action action, int expected)
        {
            try { action(); return "Operation unexpectedly succeeded."; }
            catch (AssetRegisterException ex) { return ex.Status == expected ? null : "Unexpected status: " + ex.Status + " " + ex.Message; }
        }

        private static string TestAssetIdentityAndValidation(InventoryServer server)
        {
            Dictionary<string, object> first = AssetPayload(0, " INV-001 ");
            server.MutateAssetRegister("asset", "", first, WriteReportAtomically);
            string id = GetStringValue(first, "id");
            if (id.Length != 32 || File.Exists(Path.Combine(server.options.DataPath, id + ".json"))) return "Asset identity or independent path is wrong.";
            string error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", "", AssetPayload(1, "inv-001"), WriteReportAtomically); }, 409);
            if (error != null) return error;
            Dictionary<string, object> invalid = AssetPayload(1, "");
            error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", "", invalid, WriteReportAtomically); }, 400);
            if (error != null) return error;
            invalid["state"] = "draft";
            server.MutateAssetRegister("asset", "", invalid, WriteReportAtomically);
            if (((ArrayList)server.ReadAssetRegister()["assets"]).Count != 2 || Convert.ToInt64(server.ReadAssetRegister()["revision"]) != 2) return "Rejected writes changed the register.";
            error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", id, AssetPayload(0, "INV-001"), WriteReportAtomically); }, 409);
            return error;
        }

        private static string TestAssetTransfers(InventoryServer server)
        {
            Dictionary<string, object> workplace = new Dictionary<string, object> { { "revision", 0 }, { "name", "Workplace A" }, { "room", "205" } };
            server.MutateAssetRegister("workplace", "", workplace, WriteReportAtomically);
            string workplaceId = GetStringValue(workplace, "id");
            Dictionary<string, object> card = AssetPayload(1, "INV-1"); server.MutateAssetRegister("asset", "", card, WriteReportAtomically);
            string assetId = GetStringValue(card, "id");
            Dictionary<string, object> transfer = new Dictionary<string, object> { { "revision", 2 }, { "assetId", assetId }, { "workplaceId", workplaceId }, { "responsible", "Fixture Person" }, { "reason", "Initial assignment" } };
            server.MutateAssetRegister("transfer", "", transfer, WriteReportAtomically);
            Dictionary<string, object> retired = AssetPayload(3, "INV-1"); retired["state"] = "retired";
            string error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", assetId, retired, WriteReportAtomically); }, 409);
            if (error != null) return error;
            Dictionary<string, object> archive = new Dictionary<string, object> { { "revision", 3 }, { "name", "Workplace A" }, { "archived", true } };
            error = ExpectAssetFailure(delegate { server.MutateAssetRegister("workplace", workplaceId, archive, WriteReportAtomically); }, 409);
            if (error != null) return error;
            transfer["revision"] = 3; transfer["responsible"] = "Another Person"; transfer["reason"] = "Transfer responsibility";
            server.MutateAssetRegister("transfer", "", transfer, WriteReportAtomically);
            transfer["revision"] = 4; transfer["responsible"] = ""; transfer["workplaceId"] = ""; transfer["reason"] = "Return to storage";
            server.MutateAssetRegister("transfer", "", transfer, WriteReportAtomically);
            retired["revision"] = 5; server.MutateAssetRegister("asset", assetId, retired, WriteReportAtomically);
            Dictionary<string, object> register = server.ReadAssetRegister();
            ArrayList history = (ArrayList)register["assignments"];
            if (history.Count != 2 || ActiveAssetAssignment(register, assetId) != null) return "Transfer/return history was lost.";
            foreach (Dictionary<string, object> assignment in history)
                if (String.IsNullOrEmpty(GetStringValue(assignment, "endedAtUtc")) || GetStringValue(assignment, "room") != "205") return "Historical room or end time was lost.";
            transfer["revision"] = 6; transfer["responsible"] = "Person";
            return ExpectAssetFailure(delegate { server.MutateAssetRegister("transfer", "", transfer, WriteReportAtomically); }, 409);
        }

        private static string TestAssetObservationIndependence(InventoryServer server)
        {
            string reportPath = Path.Combine(server.options.DataPath, "MONITOR-PC.json");
            File.WriteAllText(reportPath, "{\"computerName\":\"MONITOR-PC\",\"collectedAt\":\"2026-12-15T10:00:00Z\",\"monitorDataStale\":true,\"monitorObservedAt\":\"2026-12-14T09:00:00Z\",\"monitors\":[{\"manufacturer\":\"Fixture Brand\",\"model\":\"Same Panel\"},{\"manufacturer\":\"Fixture Brand\",\"model\":\"Same Panel\"}]}");
            for (int index = 0; index < 2; index++)
            {
                Dictionary<string, object> card = AssetPayload(index, "MON-" + index); card["type"] = "monitor";
                card["observedComputerName"] = "MONITOR-PC"; card["sourceMonitorIndex"] = index; card["sourceCollectedAt"] = "2026-12-15T10:00:00Z";
                server.MutateAssetRegister("asset", "", card, WriteReportAtomically);
            }
            Dictionary<string, object> stale = AssetPayload(2, "MON-2"); stale["observedComputerName"] = "MONITOR-PC"; stale["sourceMonitorIndex"] = 0; stale["sourceCollectedAt"] = "older";
            string error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", "", stale, WriteReportAtomically); }, 409);
            if (error != null) return error;
            Dictionary<string, object> receivedReport = ReadReportSnapshot(reportPath);
            receivedReport["lastInventoryReceivedAtUtc"] = "2026-12-15T10:00:00.1234567Z";
            File.WriteAllText(reportPath, CreateJsonSerializer().Serialize(receivedReport));
            stale["sourceCollectedAt"] = "2026-12-15T10:00:00Z";
            stale["sourceReceiptAtUtc"] = "2026-12-15T10:00:00.0000000Z";
            error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", "", stale, WriteReportAtomically); }, 409);
            if (error != null) return "Receipt-time changes within one client timestamp second were not detected: " + error;
            File.Delete(reportPath);
            InventoryServer restarted = DeploymentFixtureServer(server.options.DataPath);
            ArrayList assets = (ArrayList)restarted.ReadAssetRegister()["assets"];
            if (assets.Count != 2 || GetStringValue((Dictionary<string, object>)assets[0], "id") == GetStringValue((Dictionary<string, object>)assets[1], "id")) return "Identical monitors were merged or deleted with their report.";
            if (GetStringValue((Dictionary<string, object>)assets[0], "model") != "Same Panel") return "Observation seed was not copied into the starting card.";
            Dictionary<string, object> seed = (Dictionary<string, object>)((Dictionary<string, object>)assets[0])["observationSeed"];
            if (!Object.Equals(seed["lastKnown"], true) || GetStringValue(seed, "observedAtUtc") != "2026-12-14T09:00:00Z") return "Last-known monitor age was replaced by the newer failed report timestamp.";
            return null;
        }

        private static string TestAssetConcurrencyAndFailure(InventoryServer server)
        {
            int saved = 0, conflicts = 0; Exception unexpected = null;
            ManualResetEvent start = new ManualResetEvent(false);
            Thread[] workers = new Thread[2];
            for (int index = 0; index < workers.Length; index++)
            {
                int worker = index;
                workers[index] = new Thread(delegate()
                {
                    start.WaitOne();
                    try { server.MutateAssetRegister("asset", "", AssetPayload(0, "INV-" + worker), WriteReportAtomically); Interlocked.Increment(ref saved); }
                    catch (AssetRegisterException ex) { if (ex.Status == 409) Interlocked.Increment(ref conflicts); else unexpected = ex; }
                    catch (Exception ex) { unexpected = ex; }
                });
                workers[index].Start();
            }
            start.Set(); foreach (Thread worker in workers) worker.Join(); start.Close();
            if (unexpected != null) return unexpected.ToString();
            if (saved != 1 || conflicts != 1) return "Concurrent revisions overwrote each other.";
            string before = File.ReadAllText(server.AssetRegisterPath);
            try { server.MutateAssetRegister("asset", "", AssetPayload(1, "INV-NEW"), delegate(string path, string json) { throw new IOException("Fixture write failure"); }); return "Failed save unexpectedly succeeded."; }
            catch (IOException) { }
            if (File.ReadAllText(server.AssetRegisterPath) != before || ((ArrayList)server.ReadAssetRegister()["assets"]).Count != 1) return "Failed write changed committed state.";
            return null;
        }

        private static string TestAssetApiAndCorruptStorage(InventoryServer server)
        {
            foreach (string body in new string[] { "null", "[]", "{bad", "{\"revision\":0,\"unexpected\":true}" })
            {
                RequestContext request = new RequestContext(); request.Method = "POST"; request.Path = "/api/v1/assets"; request.Body = body;
                using (MemoryStream stream = new MemoryStream())
                {
                    if (!server.TryHandleAssetRegisterRoute(stream, request) || !Encoding.UTF8.GetString(stream.ToArray()).StartsWith("HTTP/1.1 400")) return "Malformed asset API payload was not rejected.";
                }
            }
            Dictionary<string, object> card = AssetPayload(0, "INV-STORED");
            server.MutateAssetRegister("asset", "", card, WriteReportAtomically);
            server.MutateAssetRegister("transfer", "", new Dictionary<string, object> { { "revision", 1 }, { "assetId", card["id"] }, { "responsible", "Fixture Person" }, { "reason", "Initial" } }, WriteReportAtomically);
            Dictionary<string, object> damaged = server.ReadAssetRegister();
            ArrayList assignments = (ArrayList)damaged["assignments"];
            Dictionary<string, object> duplicate = new Dictionary<string, object>((Dictionary<string, object>)assignments[0]); duplicate["id"] = Guid.NewGuid().ToString("N"); assignments.Add(duplicate);
            File.WriteAllText(server.AssetRegisterPath, CreateJsonSerializer().Serialize(damaged));
            string invalidHistory = ExpectAssetFailure(delegate { server.ReadAssetRegister(); }, 503);
            if (invalidHistory != null) return "Conflicting stored assignments were accepted: " + invalidHistory;
            Directory.CreateDirectory(Path.GetDirectoryName(server.AssetRegisterPath));
            File.WriteAllText(server.AssetRegisterPath, "{broken");
            string error = ExpectAssetFailure(delegate { server.MutateAssetRegister("asset", "", AssetPayload(0, "INV-1"), WriteReportAtomically); }, 503);
            if (error != null) return error;
            return File.ReadAllText(server.AssetRegisterPath) == "{broken" ? null : "Damaged register was silently replaced.";
        }
    }
}
