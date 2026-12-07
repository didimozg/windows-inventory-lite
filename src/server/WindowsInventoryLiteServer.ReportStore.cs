using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static Dictionary<string, object> ReadReportSnapshot(string path)
        {
            try
            {
                return CreateJsonSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        private static void WriteReportAtomically(string path, string json)
        {
            string tempPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tempPath, json, new UTF8Encoding(false));
                if (File.Exists(path)) File.Replace(tempPath, path, null);
                else File.Move(tempPath, path);
            }
            finally
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
            }
        }

        private static AdSyncFields CaptureStoredAdFields(Dictionary<string, object> current)
        {
            AdSyncFields fields = new AdSyncFields();
            if (current != null)
            {
                fields.Applicable = true;
                fields.Description = current.ContainsKey("adDescription") ? current["adDescription"] : null;
                fields.Status = current.ContainsKey("adSyncStatus") ? current["adSyncStatus"] : null;
                fields.SyncedAt = current.ContainsKey("adSyncedAt") ? current["adSyncedAt"] : null;
            }
            return fields;
        }

        private AdSyncFields SelectCurrentAdFields(AdSyncFields computed, Dictionary<string, object> current)
        {
            if (current == null) return computed;
            if (!options.AdDescriptionSyncEnabled || !computed.Refreshed)
            {
                return CaptureStoredAdFields(current);
            }
            DateTime? currentTime = ParseUtcOrNull(GetStringValue(current, "adSyncedAt"));
            DateTime? computedTime = ParseUtcOrNull(Convert.ToString(computed.SyncedAt));
            if (currentTime.HasValue && computedTime.HasValue && currentTime.Value > computedTime.Value)
            {
                return CaptureStoredAdFields(current);
            }
            if (String.Equals(Convert.ToString(computed.Status), "error", StringComparison.Ordinal))
            {
                AdSyncFields stored = CaptureStoredAdFields(current);
                computed.Description = stored.Description;
                computed.SyncedAt = stored.SyncedAt;
            }
            return computed;
        }

        private static bool ValidateInventoryShape(Dictionary<string, object> report, out string error)
        {
            error = null;
            string[] arraysOfObjects = { "software", "services", "ramModules", "disks", "licenses", "wsusMissingUpdates" };
            foreach (string field in arraysOfObjects)
            {
                if (!report.ContainsKey(field) || report[field] == null) continue;
                ArrayList items = report[field] as ArrayList;
                if (items == null) { error = field + " must be an array"; return false; }
                foreach (object item in items)
                {
                    Dictionary<string, object> entry = item as Dictionary<string, object>;
                    if (entry == null)
                    {
                        error = field + " must contain objects";
                        return false;
                    }
                    foreach (string textField in new string[] { "name", "version", "publisher", "model", "type", "manufacturer", "partNumber" })
                    {
                        if (entry.ContainsKey(textField) && entry[textField] != null && !(entry[textField] is string))
                        {
                            error = field + "." + textField + " must be a string";
                            return false;
                        }
                    }
                }
            }
            foreach (string field in new string[] { "os", "cpu", "office", "activation" })
            {
                if (report.ContainsKey(field) && report[field] != null && !(report[field] is Dictionary<string, object>))
                {
                    error = field + " must be an object";
                    return false;
                }
            }
            foreach (string field in new string[] { "computerName", "hostname", "clientVersion", "collectedAt", "domain" })
            {
                if (report.ContainsKey(field) && report[field] != null && !(report[field] is string))
                {
                    error = field + " must be a string";
                    return false;
                }
            }
            foreach (string field in new string[] { "hasUsbStorage", "wuServiceUnavailable" })
            {
                if (report.ContainsKey(field) && report[field] != null && !(report[field] is bool))
                {
                    error = field + " must be a boolean";
                    return false;
                }
            }
            if (report.ContainsKey("ipAddresses") && report["ipAddresses"] != null)
            {
                ArrayList addresses = report["ipAddresses"] as ArrayList;
                if (addresses == null) { error = "ipAddresses must be an array"; return false; }
                foreach (object address in addresses)
                {
                    if (!(address is string)) { error = "ipAddresses must contain strings"; return false; }
                }
            }
            return true;
        }
    }
}
