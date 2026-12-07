using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private static string TestConcurrentLearnedStateUpdates()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-state-race-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                ClientOptions options = new ClientOptions();
                options.OutputPath = directory;
                InventoryCollector first = new InventoryCollector(options);
                InventoryCollector second = new InventoryCollector(options);
                Exception failure = null;
                Thread worker = new Thread(delegate()
                {
                    try
                    {
                        for (int i = 0; i < 40; i++) second.UpdateLearnedState(delegate(Dictionary<string, object> state) { state["wsusScannedCabHash"] = i.ToString(); });
                    }
                    catch (Exception ex) { failure = ex; }
                });
                worker.Start();
                for (int i = 0; i < 40; i++) first.UpdateLearnedState(delegate(Dictionary<string, object> state) { state["intervalHours"] = i + 1; });
                worker.Join();
                if (failure != null) return failure.Message;
                Dictionary<string, object> saved = first.LoadLearnedState();
                if (!saved.ContainsKey("intervalHours") || !saved.ContainsKey("wsusScannedCabHash")) return "Concurrent updates lost a field.";
                if (Convert.ToInt32(saved["intervalHours"]) != 40 || Convert.ToString(saved["wsusScannedCabHash"]) != "39") return "The final update was not persisted.";
                // Check our GUID-named files, excluding ReplaceFile's transient ~RF files.
                foreach (string path in Directory.GetFiles(directory))
                {
                    if (Path.GetFileName(path).StartsWith("learned-config.json.", StringComparison.OrdinalIgnoreCase) && String.Equals(Path.GetExtension(path), ".tmp", StringComparison.OrdinalIgnoreCase)) return "Temporary cache file leaked: " + path;
                }
                return null;
            }
            finally
            {
                for (int attempt = 0; ; attempt++)
                {
                    try { Directory.Delete(directory, true); break; }
                    catch (IOException) { if (attempt >= 19) throw; Thread.Sleep(10); }
                }
            }
        }
    }
}
