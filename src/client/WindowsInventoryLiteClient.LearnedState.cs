using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        // All service timers must share the same read-modify-write boundary.
        private static readonly object learnedStateLock = new object();

        internal Dictionary<string, object> LoadLearnedState()
        {
            lock (learnedStateLock)
            {
                if (String.IsNullOrEmpty(options.OutputPath)) return new Dictionary<string, object>();
                try
                {
                    return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                        File.ReadAllText(GetLearnedStateCachePath(), Encoding.UTF8))
                        ?? new Dictionary<string, object>();
                }
                catch (IOException) { return new Dictionary<string, object>(); }
                catch (UnauthorizedAccessException) { return new Dictionary<string, object>(); }
                catch (ArgumentException) { return new Dictionary<string, object>(); }
                catch (InvalidOperationException) { return new Dictionary<string, object>(); }
            }
        }

        private void SaveLearnedState(Dictionary<string, object> state)
        {
            lock (learnedStateLock)
            {
                if (String.IsNullOrEmpty(options.OutputPath)) return;
                string path = GetLearnedStateCachePath();
                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    string directory = Path.GetDirectoryName(path);
                    if (!String.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                    File.WriteAllText(temporary, new JavaScriptSerializer().Serialize(state), new UTF8Encoding(false));
                    if (File.Exists(path)) File.Replace(temporary, path, null);
                    else File.Move(temporary, path);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                finally
                {
                    try { if (File.Exists(temporary)) File.Delete(temporary); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        internal void UpdateLearnedState(Action<Dictionary<string, object>> update)
        {
            lock (learnedStateLock)
            {
                Dictionary<string, object> current = LoadLearnedState();
                update(current);
                SaveLearnedState(current);
            }
        }
    }
}
