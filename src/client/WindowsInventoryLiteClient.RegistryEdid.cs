using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        internal delegate bool MonitorEdidQuery(out ArrayList monitors, out string reason);

        [StructLayout(LayoutKind.Sequential)]
        private struct MonitorDeviceInfo
        {
            public int Size;
            public Guid ClassGuid;
            public uint DevInst;
            public UIntPtr Reserved;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SetupDiGetClassDevs(ref Guid classGuid, string enumerator, IntPtr parent, uint flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiEnumDeviceInfo(IntPtr devices, uint index, ref MonitorDeviceInfo device);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceInstanceId(IntPtr devices, ref MonitorDeviceInfo device, StringBuilder id, uint length, out uint required);

        [DllImport("setupapi.dll")]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr devices);

        private static bool TryReadPresentMonitorEdids(out ArrayList monitors, out string reason)
        {
            monitors = new ArrayList(); reason = null;
            Guid monitorClass = new Guid("4d36e96e-e325-11ce-bfc1-08002be10318");
            // DIGCF_PRESENT excludes historical registry instances of unplugged monitors.
            IntPtr devices = SetupDiGetClassDevs(ref monitorClass, null, IntPtr.Zero, 2);
            if (devices == new IntPtr(-1)) { reason = "SetupAPI error " + Marshal.GetLastWin32Error(); return false; }
            int unreadable = 0;
            Stopwatch elapsed = Stopwatch.StartNew();
            try
            {
                for (uint index = 0; ; index++)
                {
                    MonitorDeviceInfo info = new MonitorDeviceInfo(); info.Size = Marshal.SizeOf(typeof(MonitorDeviceInfo));
                    if (!SetupDiEnumDeviceInfo(devices, index, ref info))
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error != 259) { reason = "SetupAPI enumeration error " + error; return false; }
                        reason = unreadable == 0 ? null : unreadable + " present monitor device(s) had no readable, valid EDID";
                        return unreadable == 0;
                    }
                    if (index >= MonitorLimit || elapsed.Elapsed.TotalSeconds >= 5) { reason = "Present-device enumeration reached its safety limit"; return false; }
                    StringBuilder id = new StringBuilder(512); uint required;
                    if (!SetupDiGetDeviceInstanceId(devices, ref info, id, (uint)id.Capacity, out required))
                    {
                        unreadable++; continue;
                    }
                    try
                    {
                        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + id + @"\Device Parameters", false))
                        {
                            byte[] edid = key == null ? null : key.GetValue("EDID") as byte[];
                            Dictionary<string, object> monitor = ParseMonitorEdid(edid, id.ToString());
                            if (monitor == null) unreadable++;
                            else monitors.Add(monitor);
                        }
                    }
                    catch (UnauthorizedAccessException) { unreadable++; }
                    catch (System.Security.SecurityException) { unreadable++; }
                    catch (System.IO.IOException) { unreadable++; }
                }
            }
            finally { SetupDiDestroyDeviceInfoList(devices); }
        }

        internal static Dictionary<string, object> ParseMonitorEdid(byte[] edid, string instance)
        {
            if (edid == null || edid.Length < 128 || edid.Length > 4096 || edid[18] != 1) return null;
            byte[] header = new byte[] { 0, 255, 255, 255, 255, 255, 255, 0 };
            int checksum = 0;
            for (int i = 0; i < 128; i++) checksum += edid[i];
            if ((checksum & 255) != 0) return null;
            for (int i = 0; i < header.Length; i++) if (edid[i] != header[i]) return null;
            int manufacturer = (edid[8] << 8) | edid[9];
            if ((manufacturer & 0x8000) != 0) return null;
            StringBuilder code = new StringBuilder();
            foreach (int shift in new int[] { 10, 5, 0 })
            {
                int letter = (manufacturer >> shift) & 31;
                if (letter < 1 || letter > 26) return null;
                code.Append((char)('A' + letter - 1));
            }
            string model = null, serial = null;
            for (int offset = 54; offset <= 108; offset += 18)
            {
                if (edid[offset] != 0 || edid[offset + 1] != 0 || edid[offset + 2] != 0) continue;
                byte[] text = new byte[13]; Array.Copy(edid, offset + 5, text, 0, 13);
                if (edid[offset + 3] == 252) model = DecodeMonitorText(text);
                if (edid[offset + 3] == 255) serial = DecodeMonitorText(text);
            }
            uint numericSerial = (uint)edid[12] | ((uint)edid[13] << 8) | ((uint)edid[14] << 16) | ((uint)edid[15] << 24);
            if (serial == null && numericSerial != 0 && numericSerial != UInt32.MaxValue) serial = numericSerial.ToString(CultureInfo.InvariantCulture);
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["instanceName"] = instance;
            result["manufacturerCode"] = code.ToString();
            result["manufacturer"] = MonitorManufacturer(code.ToString(), model);
            result["model"] = model;
            result["productCode"] = (edid[10] | (edid[11] << 8)).ToString("X4", CultureInfo.InvariantCulture);
            result["serialNumber"] = serial;
            result["diagonalInches"] = MonitorDiagonal(edid[21], edid[22]);
            result["active"] = null;
            result["present"] = true;
            result["source"] = "registry-edid";
            return result;
        }

        private static string MonitorConnectionKey(string instance, bool wmiInstance)
        {
            // Strip only WMI's added suffix; a real PNP instance may itself end in an underscore and digits.
            return wmiInstance ? System.Text.RegularExpressions.Regex.Replace(instance ?? "", @"_\d+$", "") : instance ?? "";
        }

        internal static ArrayList MergeMonitorSources(ArrayList primary, ArrayList fallback)
        {
            ArrayList result = new ArrayList();
            Dictionary<string, Dictionary<string, object>> byInstance = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (Dictionary<string, object> monitor in primary)
            {
                Dictionary<string, object> copy = new Dictionary<string, object>(monitor);
                result.Add(copy);
                string key = MonitorConnectionKey(Convert.ToString(MonitorValue(copy, "instanceName")), true);
                if (key.Length > 0) byInstance[key] = copy;
            }
            foreach (Dictionary<string, object> monitor in fallback)
            {
                string key = MonitorConnectionKey(Convert.ToString(MonitorValue(monitor, "instanceName")), false);
                Dictionary<string, object> existing;
                if (key.Length > 0 && byInstance.TryGetValue(key, out existing))
                {
                    bool enriched = false;
                    foreach (string field in new string[] { "manufacturer", "manufacturerCode", "model", "serialNumber", "productCode", "diagonalInches" })
                    {
                        object value = MonitorValue(monitor, field);
                        if (MonitorValue(existing, field) == null && value != null) { existing[field] = value; enriched = true; }
                    }
                    existing["present"] = true;
                    if (enriched) existing["source"] = "wmi-edid+registry-edid";
                }
                else if (result.Count < MonitorLimit)
                {
                    Dictionary<string, object> copy = new Dictionary<string, object>(monitor);
                    result.Add(copy);
                    if (key.Length > 0) byInstance[key] = copy;
                }
            }
            return result;
        }
    }
}
