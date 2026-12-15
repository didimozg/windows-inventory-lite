using System;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private static string TestInventoryOptionsRetainUpdateAndDebugPolicy()
        {
            ClientOptions parsed = ClientOptions.Parse(new string[] {
                "--server-url", "https://inventory.example.local/api/v1/inventory",
                "--interval-hours", "11", "--debug-log-enabled", "--debug-log-path", "debug-test.log",
                "--require-https-self-update", "--allow-http-self-update-fallback", "--require-signed-self-update"
            });
            if (parsed.IntervalHours != 11) return "Reporting interval was not parsed.";
            if (!parsed.DebugLogEnabled || parsed.DebugLogPath != "debug-test.log") return "Debug settings were lost.";
            if (!parsed.RequireHttpsForSelfUpdate || !parsed.AllowHttpFallbackForSelfUpdate || !parsed.RequireSignatureForSelfUpdate)
                return "Self-update enforcement flags were lost.";
            return null;
        }
    }
}
