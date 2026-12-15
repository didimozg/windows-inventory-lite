using System;
using System.Collections;
using System.Collections.Generic;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static bool ValidateMonitorShape(Dictionary<string, object> report, out string error)
        {
            error = null;
            object status;
            if (report.TryGetValue("monitorCollectionStatus", out status) &&
                !(Object.Equals(status, "ok") || Object.Equals(status, "partial") || Object.Equals(status, "unavailable")))
            { error = "monitorCollectionStatus must be ok, partial or unavailable"; return false; }
            object diagnostics;
            if (report.TryGetValue("monitorCollectionDiagnostics", out diagnostics) && !(diagnostics is Dictionary<string, object>))
            { error = "monitorCollectionDiagnostics must be an object"; return false; }
            object value;
            ArrayList monitors = report.TryGetValue("monitors", out value) ? value as ArrayList : null;
            if (monitors == null) return true;
            if (monitors.Count > 32) { error = "monitors must contain at most 32 entries"; return false; }
            foreach (Dictionary<string, object> monitor in monitors)
            {
                foreach (string field in new string[] { "instanceName", "manufacturerCode", "productCode", "serialNumber", "source" })
                    if (monitor.TryGetValue(field, out value) && value != null && !(value is string))
                    { error = "monitors." + field + " must be a string"; return false; }
                if (monitor.TryGetValue("active", out value) && value != null && !(value is bool))
                { error = "monitors.active must be a boolean"; return false; }
                if (monitor.TryGetValue("present", out value) && value != null && !(value is bool))
                { error = "monitors.present must be a boolean"; return false; }
                if (monitor.TryGetValue("diagonalInches", out value) && value != null)
                {
                    if (!(value is int || value is long || value is double || value is decimal))
                    { error = "monitors.diagonalInches must be a number"; return false; }
                    double diagonal = Convert.ToDouble(value);
                    if (Double.IsNaN(diagonal) || Double.IsInfinity(diagonal) || diagonal <= 0 || diagonal > 150)
                    { error = "monitors.diagonalInches must be greater than 0 and at most 150"; return false; }
                }
            }
            return true;
        }

        private static void MergeMonitorObservation(Dictionary<string, object> incoming, Dictionary<string, object> previous)
        {
            string status = GetStringValue(incoming, "monitorCollectionStatus");
            object value;
            ArrayList current = incoming.TryGetValue("monitors", out value) ? value as ArrayList : null;
            bool failed = current == null || status == "unavailable" || (status == "partial" && current.Count == 0);
            incoming.Remove("monitorObservedAt");
            incoming.Remove("monitorDataStale");
            if (failed && previous != null && previous.TryGetValue("monitors", out value) && value is ArrayList)
            {
                incoming["monitors"] = value;
                incoming["monitorObservedAt"] = GetStringValue(previous, "monitorObservedAt");
                incoming["monitorDataStale"] = true;
            }
            else if (!failed)
            {
                incoming["monitorObservedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
                incoming["monitorDataStale"] = false;
            }
        }
    }
}
