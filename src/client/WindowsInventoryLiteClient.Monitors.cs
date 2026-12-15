using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private const int MonitorLimit = 32;
        internal delegate bool MonitorQuery(string query, out ArrayList rows);

        internal static Dictionary<string, object> CollectMonitorInventory()
        {
            return CollectMonitorInventory(false);
        }

        internal static Dictionary<string, object> CollectMonitorInventory(bool inspectFallback)
        {
            string identityReason = null, sizeReason = null;
            MonitorQuery query = delegate(string text, out ArrayList rows)
            {
                string reason;
                bool ok = TryQueryMonitors(text, out rows, out reason);
                if (text.IndexOf("WmiMonitorID", StringComparison.Ordinal) >= 0) identityReason = reason;
                else sizeReason = reason;
                return ok;
            };
            Dictionary<string, object> result = CollectMonitorInventory(query, TryReadPresentMonitorEdids, inspectFallback);
            Dictionary<string, object> diagnostics = (Dictionary<string, object>)result["monitorCollectionDiagnostics"];
            ((Dictionary<string, object>)diagnostics["wmiIdentity"])["reason"] = identityReason;
            ((Dictionary<string, object>)diagnostics["wmiDimensions"])["reason"] = sizeReason;
            return result;
        }

        internal static Dictionary<string, object> CollectMonitorInventory(MonitorQuery query)
        {
            return CollectMonitorInventory(query, delegate(out ArrayList rows, out string reason) { rows = new ArrayList(); reason = null; return true; }, false);
        }

        private static Dictionary<string, object> MonitorDiagnostic(string status, int count, string reason)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["status"] = status; result["count"] = count; result["reason"] = reason;
            return result;
        }

        internal static Dictionary<string, object> CollectMonitorInventory(MonitorQuery query, MonitorEdidQuery fallback, bool inspectFallback)
        {
            ArrayList identities, dimensions;
            bool idsAvailable = query("SELECT InstanceName, Active, ManufacturerName, UserFriendlyName, ProductCodeID, SerialNumberID FROM WmiMonitorID WHERE Active = TRUE", out identities);
            bool sizesAvailable = query("SELECT InstanceName, Active, MaxHorizontalImageSize, MaxVerticalImageSize FROM WmiMonitorBasicDisplayParams WHERE Active = TRUE", out dimensions);
            Dictionary<string, object> result = new Dictionary<string, object>();
            ArrayList monitors = BuildMonitorInventory(identities, dimensions);
            string status = idsAvailable && sizesAvailable ? "ok" : idsAvailable || sizesAvailable ? "partial" : "unavailable";
            Dictionary<string, object> diagnostics = new Dictionary<string, object>();
            diagnostics["wmiIdentity"] = MonitorDiagnostic(idsAvailable ? "ok" : "unavailable", identities.Count, null);
            diagnostics["wmiDimensions"] = MonitorDiagnostic(sizesAvailable ? "ok" : "unavailable", dimensions.Count, null);
            bool needsFallback = inspectFallback || monitors.Count == 0 || !idsAvailable || !sizesAvailable;
            foreach (Dictionary<string, object> monitor in monitors)
                if (MonitorValue(monitor, "manufacturer") == null || MonitorValue(monitor, "model") == null || MonitorValue(monitor, "diagonalInches") == null) needsFallback = true;
            if (needsFallback)
            {
                ArrayList extra; string reason;
                bool available = fallback(out extra, out reason);
                diagnostics["registryEdid"] = MonitorDiagnostic(available ? "ok" : extra.Count > 0 ? "partial" : "unavailable", extra.Count, reason);
                if (available && extra.Count > 0) status = "ok";
                else if (extra.Count > 0 && status == "unavailable") status = "partial";
                else if (!available && monitors.Count == 0 && status == "ok") status = "partial";
                monitors = MergeMonitorSources(monitors, extra);
            }
            else diagnostics["registryEdid"] = MonitorDiagnostic("not-needed", 0, null);
            result["monitors"] = monitors;
            result["monitorCollectionStatus"] = status;
            result["monitorCollectionDiagnostics"] = diagnostics;
            return result;
        }

        private static bool TryQueryMonitors(string query, out ArrayList rows, out string reason)
        {
            rows = new ArrayList(); reason = null;
            try
            {
                ConnectionOptions connection = new ConnectionOptions();
                connection.Timeout = TimeSpan.FromSeconds(5);
                ManagementScope scope = new ManagementScope(@"root\wmi", connection);
                scope.Connect();
                EnumerationOptions enumeration = new EnumerationOptions();
                enumeration.Timeout = TimeSpan.FromSeconds(5);
                enumeration.BlockSize = 1;
                enumeration.ReturnImmediately = true;
                Stopwatch elapsed = Stopwatch.StartNew();
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query), enumeration))
                using (ManagementObjectCollection items = searcher.Get())
                {
                    foreach (ManagementObject item in items)
                    {
                        using (item)
                        {
                            if (rows.Count >= MonitorLimit || elapsed.Elapsed.TotalSeconds >= 5) { reason = "EnumerationSafetyLimit"; return false; }
                            Dictionary<string, object> row = new Dictionary<string, object>();
                            foreach (PropertyData property in item.Properties) row[property.Name] = property.Value;
                            rows.Add(row);
                        }
                    }
                }
                return true;
            }
            catch (ManagementException ex) { reason = ex.ErrorCode.ToString(); return false; }
            catch (UnauthorizedAccessException) { reason = "AccessDenied"; return false; }
            catch (System.Runtime.InteropServices.COMException ex) { reason = "COM error " + ex.ErrorCode.ToString("X8"); return false; }
            catch (System.Security.SecurityException) { reason = "AccessDenied"; return false; }
            catch (TimeoutException) { reason = "Timeout"; return false; }
            catch (InvalidOperationException) { reason = "InvalidOperation"; return false; }
        }

        internal static string DecodeMonitorText(object value)
        {
            Array array = value as Array;
            if (array == null) return null;
            StringBuilder text = new StringBuilder();
            foreach (object code in array)
            {
                int character;
                try { character = Convert.ToInt32(code); }
                catch (FormatException) { return null; }
                catch (InvalidCastException) { return null; }
                catch (OverflowException) { return null; }
                if (character == 0 || text.Length >= 128) break;
                if (character >= 32 && character <= 126) text.Append((char)character);
            }
            string result = text.ToString().Trim();
            return result.Length == 0 ? null : result;
        }

        private static string MonitorManufacturer(string code, string model)
        {
            // Short display labels for verified UEFI PNP vendor IDs. Keep unknown codes visible.
            switch (code)
            {
                case "SAM": return "Samsung";
                case "PHL": return "Philips";
                case "VSC": return "ViewSonic";
                case "DEL": return "Dell";
                case "ACR": return "Acer";
                case "ACI": return "ASUS";
                case "HWP": return "HP";
                case "GSM": return "LG";
                case "LEN": return "Lenovo";
                case "BNQ": return "BenQ";
                default:
                    // Some displays use a vendor code absent from the short table but name their brand explicitly.
                    foreach (string brand in new string[] { "ASUS", "Acer", "Samsung", "Philips", "ViewSonic", "Dell", "Lenovo", "BenQ", "LG", "HP" })
                        if (model != null && model.StartsWith(brand + " ", StringComparison.OrdinalIgnoreCase)) return brand;
                    return code;
            }
        }

        internal static object MonitorDiagonal(object widthValue, object heightValue)
        {
            double width, height;
            try { width = Convert.ToDouble(widthValue); height = Convert.ToDouble(heightValue); }
            catch (FormatException) { return null; }
            catch (InvalidCastException) { return null; }
            catch (OverflowException) { return null; }
            if (Double.IsNaN(width) || Double.IsNaN(height) || width <= 0 || height <= 0 || width > 255 || height > 255) return null;
            // EDID physical dimensions are rounded to whole centimeters, so this is approximate.
            return Math.Round(Math.Sqrt(width * width + height * height) / 2.54, 1);
        }

        private static object MonitorValue(Dictionary<string, object> row, string key)
        {
            object value;
            return row != null && row.TryGetValue(key, out value) ? value : null;
        }

        internal static ArrayList BuildMonitorInventory(ArrayList identities, ArrayList dimensions)
        {
            Dictionary<string, Dictionary<string, object>> sizes = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (object value in dimensions)
            {
                Dictionary<string, object> row = value as Dictionary<string, object>;
                string instance = Convert.ToString(MonitorValue(row, "InstanceName"));
                if (instance.Length > 0 && !Object.Equals(MonitorValue(row, "Active"), false)) sizes[instance] = row;
            }
            ArrayList result = new ArrayList();
            HashSet<string> observed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ArrayList candidates = new ArrayList(identities);
            candidates.AddRange(dimensions);
            foreach (object value in candidates)
            {
                Dictionary<string, object> row = value as Dictionary<string, object>;
                if (row == null || Object.Equals(MonitorValue(row, "Active"), false)) continue;
                string instance = Convert.ToString(MonitorValue(row, "InstanceName"));
                if (instance.Length > 0 && !observed.Add(instance)) continue;
                string code = DecodeMonitorText(MonitorValue(row, "ManufacturerName"));
                if (String.IsNullOrEmpty(code))
                {
                    string[] segments = instance.Split('\\');
                    if (segments.Length > 1 && segments[0].Equals("DISPLAY", StringComparison.OrdinalIgnoreCase) &&
                        System.Text.RegularExpressions.Regex.IsMatch(segments[1], @"^[A-Z]{3}[0-9A-F]{4}$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                        code = segments[1].Substring(0, 3).ToUpperInvariant();
                }
                if (code != null) code = code.ToUpperInvariant();
                Dictionary<string, object> size;
                sizes.TryGetValue(instance, out size);
                Dictionary<string, object> monitor = new Dictionary<string, object>();
                monitor["instanceName"] = instance;
                monitor["manufacturerCode"] = code;
                string model = DecodeMonitorText(MonitorValue(row, "UserFriendlyName"));
                monitor["manufacturer"] = MonitorManufacturer(code, model);
                monitor["model"] = model;
                monitor["productCode"] = DecodeMonitorText(MonitorValue(row, "ProductCodeID"));
                monitor["serialNumber"] = DecodeMonitorText(MonitorValue(row, "SerialNumberID"));
                monitor["diagonalInches"] = MonitorDiagonal(MonitorValue(size, "MaxHorizontalImageSize"), MonitorValue(size, "MaxVerticalImageSize"));
                monitor["active"] = true;
                monitor["source"] = "wmi-edid";
                result.Add(monitor);
                if (result.Count >= MonitorLimit) break;
            }
            return result;
        }
    }
}
