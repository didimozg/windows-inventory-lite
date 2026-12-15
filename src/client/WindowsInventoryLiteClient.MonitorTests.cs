using System;
using System.Collections;
using System.Collections.Generic;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private static ushort[] MonitorTextFixture(string text)
        {
            ushort[] result = new ushort[text.Length + 1];
            for (int i = 0; i < text.Length; i++) result[i] = text[i];
            return result;
        }

        private static Dictionary<string, object> MonitorIdentityFixture(string instance, string code, string model)
        {
            Dictionary<string, object> row = new Dictionary<string, object>();
            row["InstanceName"] = instance; row["Active"] = true;
            row["ManufacturerName"] = MonitorTextFixture(code); row["UserFriendlyName"] = MonitorTextFixture(model);
            return row;
        }

        private static Dictionary<string, object> MonitorSizeFixture(string instance, int width, int height)
        {
            Dictionary<string, object> row = new Dictionary<string, object>();
            row["InstanceName"] = instance; row["Active"] = true;
            row["MaxHorizontalImageSize"] = width; row["MaxVerticalImageSize"] = height;
            return row;
        }

        private static string TestMonitorTextDecoding()
        {
            if (DecodeMonitorText(new ushort[] { 32, 83, 65, 77, 32, 0, 88 }) != "SAM") return "NUL terminator or whitespace was decoded incorrectly.";
            if (DecodeMonitorText(new byte[] { 80, 72, 76, 0 }) != "PHL") return "Byte array was not supported.";
            if (DecodeMonitorText(null) != null || DecodeMonitorText(new ushort[0]) != null) return "Missing EDID became a fabricated name.";
            if (DecodeMonitorText(new object[] { "bad" }) != null) return "Malformed code units were accepted.";
            return null;
        }

        private static string TestMonitorJoinAndIdenticalModels()
        {
            ArrayList identities = new ArrayList();
            identities.Add(MonitorIdentityFixture(@"DISPLAY\SAM001\A_0", "SAM", "Same Model"));
            identities.Add(MonitorIdentityFixture(@"DISPLAY\SAM001\B_0", "SAM", "Same Model"));
            ArrayList sizes = new ArrayList();
            sizes.Add(MonitorSizeFixture(@"display\sam001\b_0", 60, 33));
            sizes.Add(MonitorSizeFixture(@"DISPLAY\SAM001\A_0", 53, 30));
            ArrayList result = BuildMonitorInventory(identities, sizes);
            if (result.Count != 2) return "Separate monitors with identical names were merged or duplicated.";
            Dictionary<string, object> a = (Dictionary<string, object>)result[0], b = (Dictionary<string, object>)result[1];
            if (Convert.ToString(a["manufacturer"]) != "Samsung" || Convert.ToDouble(a["diagonalInches"]) != 24.0 || Convert.ToDouble(b["diagonalInches"]) != 27.0)
                return "Dimensions were joined by order instead of monitor instance.";
            return null;
        }

        private static string TestMonitorMissingAndUnknownData()
        {
            if (MonitorDiagonal(0, 30) != null || MonitorDiagonal(53, 0) != null || MonitorDiagonal("bad", 30) != null || MonitorDiagonal(999, 30) != null || MonitorDiagonal(Double.NaN, 30) != null)
                return "Unknown physical sizes produced a diagonal.";
            ArrayList ids = new ArrayList();
            ids.Add(MonitorIdentityFixture(@"DISPLAY\ZZZ001\A_0", "ZZZ", "Unrecognized model"));
            ids.Add(MonitorIdentityFixture(@"DISPLAY\AUS001\B_0", "AUS", "ASUS VA24EQSB"));
            Dictionary<string, object> inactive = MonitorIdentityFixture("inactive", "PHL", "Old monitor"); inactive["Active"] = false; ids.Add(inactive);
            ArrayList result = BuildMonitorInventory(ids, new ArrayList());
            if (result.Count != 2 || Convert.ToString(((Dictionary<string, object>)result[0])["manufacturer"]) != "ZZZ") return "Unknown vendor code was guessed or an inactive record was retained.";
            if (Convert.ToString(((Dictionary<string, object>)result[1])["manufacturer"]) != "ASUS") return "Explicit brand in model name was not retained.";
            ArrayList sizes = new ArrayList(); sizes.Add(MonitorSizeFixture(@"DISPLAY\VSC0001\A_0", 53, 30));
            Dictionary<string, object> fallback = (Dictionary<string, object>)BuildMonitorInventory(new ArrayList(), sizes)[0];
            if (Convert.ToString(fallback["manufacturer"]) != "ViewSonic" || fallback["model"] != null) return "Size-only fallback fabricated a model or lost its vendor.";
            sizes = new ArrayList(); sizes.Add(MonitorSizeFixture(@"DISPLAY\Default_Monitor\A_0", 53, 30));
            if (((Dictionary<string, object>)BuildMonitorInventory(new ArrayList(), sizes)[0])["manufacturer"] != null) return "Generic device instance was treated as a PNP manufacturer code.";
            return null;
        }

        private static string TestMonitorCollectionStatesAndLimit()
        {
            Dictionary<string, object> empty = CollectMonitorInventory(delegate(string query, out ArrayList rows) { rows = new ArrayList(); return true; });
            Dictionary<string, object> failed = CollectMonitorInventory(delegate(string query, out ArrayList rows) { rows = new ArrayList(); return false; });
            Dictionary<string, object> partial = CollectMonitorInventory(delegate(string query, out ArrayList rows) { rows = new ArrayList(); return query.IndexOf("WmiMonitorID", StringComparison.Ordinal) >= 0; });
            if (Convert.ToString(empty["monitorCollectionStatus"]) != "ok" || Convert.ToString(failed["monitorCollectionStatus"]) != "unavailable" || Convert.ToString(partial["monitorCollectionStatus"]) != "partial")
                return "A failed provider was confused with a successful empty scan.";
            ArrayList ids = new ArrayList(); for (int i = 0; i < 40; i++) ids.Add(MonitorIdentityFixture("fixture-" + i, "PHL", "Fixture"));
            if (BuildMonitorInventory(ids, new ArrayList()).Count != 32) return "Monitor output was not bounded.";
            return null;
        }
    }
}
