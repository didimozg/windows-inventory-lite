using System;
using System.Collections;
using System.Collections.Generic;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private static void FixEdidFixtureChecksum(byte[] data)
        {
            data[127] = 0; int sum = 0;
            foreach (byte value in data) sum += value;
            data[127] = (byte)((256 - (sum & 255)) & 255);
        }

        private static byte[] RegistryEdidFixture()
        {
            byte[] data = new byte[128];
            for (int i = 1; i <= 6; i++) data[i] = 255;
            int manufacturer = (22 << 10) | (19 << 5) | 3; // VSC
            data[8] = (byte)(manufacturer >> 8); data[9] = (byte)(manufacturer & 255);
            data[10] = 52; data[11] = 18; data[18] = 1; data[19] = 4; data[21] = 53; data[22] = 30;
            data[57] = 252; Array.Copy(Encoding.ASCII.GetBytes("Fixture 24\n"), 0, data, 59, 11);
            data[75] = 255; Array.Copy(Encoding.ASCII.GetBytes("SERIAL-TEST\n"), 0, data, 77, 12);
            FixEdidFixtureChecksum(data);
            return data;
        }

        private static string TestRegistryEdidParsing()
        {
            Dictionary<string, object> monitor = ParseMonitorEdid(RegistryEdidFixture(), @"DISPLAY\VSC1234\FIXTURE");
            if (monitor == null || Convert.ToString(monitor["manufacturer"]) != "ViewSonic" || Convert.ToString(monitor["model"]) != "Fixture 24" || Convert.ToDouble(monitor["diagonalInches"]) != 24.0)
                return "Valid EDID manufacturer, model or diagonal was decoded incorrectly.";
            if (Convert.ToString(monitor["serialNumber"]) != "SERIAL-TEST" || Convert.ToString(monitor["productCode"]) != "1234" || monitor["active"] != null || !Object.Equals(monitor["present"], true))
                return "Registry observation metadata was decoded incorrectly.";
            byte[] bad = RegistryEdidFixture(); bad[21]++;
            if (ParseMonitorEdid(bad, "fixture") != null || ParseMonitorEdid(new byte[127], "fixture") != null || ParseMonitorEdid(null, "fixture") != null) return "Truncated or corrupt EDID was accepted.";
            bad = RegistryEdidFixture(); bad[0] = 1; FixEdidFixtureChecksum(bad);
            if (ParseMonitorEdid(bad, "fixture") != null) return "Invalid EDID header was accepted.";
            bad = RegistryEdidFixture(); bad[18] = 2; FixEdidFixtureChecksum(bad);
            if (ParseMonitorEdid(bad, "fixture") != null) return "Unsupported EDID version was accepted.";
            bad = RegistryEdidFixture(); bad[8] |= 128; FixEdidFixtureChecksum(bad);
            if (ParseMonitorEdid(bad, "fixture") != null) return "Invalid manufacturer bits were accepted.";
            bad = RegistryEdidFixture(); bad[21] = 0; FixEdidFixtureChecksum(bad);
            if (ParseMonitorEdid(bad, "fixture")["diagonalInches"] != null) return "Aspect-ratio-only EDID fabricated a physical size.";
            return null;
        }

        private static string TestRegistryEdidSourceMerge()
        {
            ArrayList primary = BuildMonitorInventory(new ArrayList(new object[] {
                MonitorIdentityFixture(@"DISPLAY\VSC1234\A_0", "VSC", "") }), new ArrayList());
            ArrayList fallback = new ArrayList();
            fallback.Add(ParseMonitorEdid(RegistryEdidFixture(), @"display\vsc1234\a"));
            fallback.Add(ParseMonitorEdid(RegistryEdidFixture(), @"DISPLAY\VSC1234\B"));
            ArrayList merged = MergeMonitorSources(primary, fallback);
            if (merged.Count != 2) return "Registry and WMI instances were duplicated or identical devices were collapsed.";
            Dictionary<string, object> first = (Dictionary<string, object>)merged[0];
            if (Convert.ToString(first["model"]) != "Fixture 24" || Convert.ToString(first["source"]) != "wmi-edid+registry-edid") return "Missing WMI fields were not enriched.";
            if (((Dictionary<string, object>)primary[0])["model"] != null) return "Source merge mutated its input.";
            primary = BuildMonitorInventory(new ArrayList(new object[] { MonitorIdentityFixture(@"DISPLAY\VSC1234\DEV_1_0", "VSC", "") }), new ArrayList());
            fallback = new ArrayList(); fallback.Add(ParseMonitorEdid(RegistryEdidFixture(), @"DISPLAY\VSC1234\DEV_1"));
            if (MergeMonitorSources(primary, fallback).Count != 1) return "A real PNP instance suffix was removed and duplicated the monitor.";
            return null;
        }

        private static string TestRegistryEdidRecoveryAndDiagnostics()
        {
            MonitorQuery failed = delegate(string query, out ArrayList rows) { rows = new ArrayList(); return false; };
            MonitorEdidQuery recovered = delegate(out ArrayList rows, out string reason)
            {
                rows = new ArrayList(); rows.Add(ParseMonitorEdid(RegistryEdidFixture(), @"DISPLAY\VSC1234\A")); reason = null; return true;
            };
            Dictionary<string, object> report = CollectMonitorInventory(failed, recovered, false);
            if (Convert.ToString(report["monitorCollectionStatus"]) != "ok" || ((ArrayList)report["monitors"]).Count != 1) return "Registry fallback did not recover unavailable WMI data.";
            Dictionary<string, object> diagnostics = (Dictionary<string, object>)report["monitorCollectionDiagnostics"];
            if (Convert.ToString(((Dictionary<string, object>)diagnostics["wmiIdentity"])["status"]) != "unavailable" || Convert.ToInt32(((Dictionary<string, object>)diagnostics["registryEdid"])["count"]) != 1) return "Provider diagnostics were lost.";
            MonitorQuery empty = delegate(string query, out ArrayList rows) { rows = new ArrayList(); return true; };
            report = CollectMonitorInventory(empty, recovered, false);
            if (((ArrayList)report["monitors"]).Count != 1) return "Successful empty WMI scan did not trigger registry fallback.";
            report = CollectMonitorInventory(empty, delegate(out ArrayList rows, out string reason) { rows = new ArrayList(); reason = "Unreadable EDID"; return false; }, false);
            if (Convert.ToString(report["monitorCollectionStatus"]) != "partial") return "Unreadable present-device EDID was treated as a complete empty scan.";
            return null;
        }
    }
}
