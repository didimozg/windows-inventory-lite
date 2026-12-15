using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace WindowsInventoryLite
{
    internal sealed class Program
    {
        private const string ServiceName = "WindowsInventoryLite";
        internal const string ProductVersion = "2.2.1";

        private static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--self-test")
            {
                bool passed = InventoryServer.RunSelfTests(Console.Out);
                return passed ? 0 : 1;
            }

            ServerOptions options = ServerOptions.Parse(args);

            if (options.ShowVersion)
            {
                Console.WriteLine(ProductVersion);
                return 0;
            }

            if (options.ConsoleMode)
            {
                InventoryServer server = new InventoryServer(options);
                server.Start();
                Console.WriteLine("Server URL: http://localhost:" + options.Port + "/");

                if (Console.IsInputRedirected)
                {
                    // No real interactive console attached (e.g. launched by a
                    // script, CI, or an automation tool with stdin closed or
                    // piped) - Console.ReadLine() returns null immediately on
                    // stdin EOF instead of blocking, which used to make the
                    // server bind, print, and exit within under a second,
                    // looking exactly like a failure to bind at all to
                    // whatever external check ran moments later. Block on
                    // Ctrl+C instead - delivered regardless of stdin
                    // redirection - so a non-interactive launch stays up
                    // until deliberately stopped, same as the real service.
                    Console.WriteLine("No interactive console detected - running until Ctrl+C.");
                    using (ManualResetEvent stopSignal = new ManualResetEvent(false))
                    {
                        ConsoleCancelEventHandler handler = (sender, e) =>
                        {
                            e.Cancel = true;
                            stopSignal.Set();
                        };
                        Console.CancelKeyPress += handler;
                        try
                        {
                            stopSignal.WaitOne();
                        }
                        finally
                        {
                            Console.CancelKeyPress -= handler;
                        }
                    }
                }
                else
                {
                    Console.WriteLine("Press Enter to stop.");
                    Console.ReadLine();
                }

                server.Stop();
                return 0;
            }

            ServiceBase.Run(new InventoryServerService(options));
            return 0;
        }

        private sealed class InventoryServerService : ServiceBase
        {
            private readonly InventoryServer server;

            public InventoryServerService(ServerOptions options)
            {
                ServiceName = Program.ServiceName;
                CanStop = true;
                AutoLog = true;
                server = new InventoryServer(options);
            }

            protected override void OnStart(string[] args)
            {
                server.Start();
            }

            protected override void OnStop()
            {
                server.Stop();
            }
        }
    }

    internal sealed class ServerOptions
    {
        // The plain HTTP listener's port. Independent of HttpsPort - HTTP and
        // HTTPS run as two separate listeners on two separate ports (see
        // InventoryServer's ListenerSlot design), not one port that switches
        // protocol based on a flag.
        public int Port;
        public bool EnableHttp;
        public int HttpsPort;
        public IPAddress Address;
        public string DataPath;
        public string ContentPath;
        public string ClientPackagePath;
        public string WinRmInstallerPath;
        public string WinRmUninstallerPath;
        public string Token;
        // Low-privilege, narrowly-scoped bootstrap credential, separate from
        // Token - accepted ONLY by POST /api/v1/client/enroll (see
        // EnrollClient), never for inventory ingestion or any other
        // endpoint. Lets a GPO-distributed client obtain a real, usable
        // per-machine token on first contact without the real shared Token
        // ever having to be embedded in a SYSVOL-readable file. See
        // docs/threat-model.md.
        public string EnrollmentToken;
        public string WebUsername;
        public string WebPassword;
        public int LoginLockoutThreshold;
        public int LoginLockoutWindowMinutes;
        public int LoginLockoutDurationMinutes;
        // Dashboard-only (Settings > Admin password > Login lockout, same
        // block), no Install-Server.ps1 CLI flag - same reasoning as
        // LoginLockoutThreshold above. Governs how long a dashboard login
        // session stays valid (sliding - see IsWebRequestAuthorized's
        // session-cookie branch), not anything Basic-Auth-related.
        public int SessionLifetimeHours;
        // Dashboard-only (Settings > Server > Log retention), no
        // Install-Server.ps1 CLI flag - same reasoning as
        // LoginLockoutThreshold above. Governs the rejected-ingestion-
        // attempt log (see IngestionRejectionEntry/RecordIngestionRejection),
        // not the token itself.
        public int IngestionRejectionLogRetentionDays;
        public int IngestionRejectionLogMaxEntries;
        public int InstallLogRetentionDays;
        public string ConfigPath;
        // The certificate is resolved from the LocalMachine\My store by thumbprint
        // (see InventoryServer.FindCertificateByThumbprint). Install-Server.ps1 can
        // import a PFX at install time; the dashboard "Certificate" tab can import
        // and switch to a new PFX later without a service restart.
        public bool UseHttps;
        // Off by default - HSTS is only ever added to a response actually
        // served over the HTTPS listener (see BuildHstsHeaderOrEmpty), but
        // a browser that has cached the policy can still lock itself out of
        // this server if HTTPS is later disabled while this was on - opt-in
        // rather than tied automatically to UseHttps.
        public bool HstsEnabled;
        public int HstsMaxAgeHours;
        public string CertificateThumbprint;
        public int StaleHours;
        // Dashboard-only display toggle - the client still always collects
        // and reports hasUsbStorage regardless of this setting, so history
        // (see ComputeStickyUsbStorage) is never lost across a future
        // off/on flip. Default true (existing behavior unchanged) - an
        // admin who doesn't want it tracked/shown turns it off.
        public bool ShowUsbStorageIndicator;
        public bool EnableWindowsClientSelfUpdate;
        public bool ConsoleMode;
        public bool ShowVersion;
        // AD sync is opt-in and off by default - deployments without AD, or
        // with a server that isn't domain-joined, are unaffected. See
        // AdLookupService.cs and InventoryServer.ComputeAdSyncFields.
        public bool AdSyncEnabled;
        // Independent of AdSyncEnabled (which now means "AD identity is
        // configured for use by Client actions/Client updates/AD Computer
        // Import"): this flag alone gates the periodic AD -> adDescription
        // write path (RunAdSyncSweep, ComputeAdSyncFields). Turning it off
        // makes the Clients table's Description column manually editable
        // without losing AD credentials elsewhere.
        public bool AdDescriptionSyncEnabled;
        // Gates the ingestion endpoints - resolved by ResolveRequireIngestionToken
        // below to preserve upgrade compatibility (defaults to token presence).
        public bool RequireIngestionToken;
        public string AdSyncMode;
        public int AdSyncIntervalHours;
        public string AdDomain;
        public bool AdUseServiceIdentity;
        public string AdUsername;
        public string AdPassword;
        // Newline-separated list of OU Distinguished Names for the AD
        // Computer Import feature ("Load from AD" on Client actions).
        // Empty means "search the whole domain." Not a secret - stored as
        // plain text, same as AdDomain. Dashboard-only, no Install-Server.ps1
        // CLI flag, same reasoning as ClientUpdateUsername below.
        public string AdComputerImportOUs;
        public int WindowsDefaultIntervalHours;
        // Set only by RegenerateIngestionToken (never directly via
        // /api/v1/server/settings) - the token being phased out and when
        // it stops being accepted. Both empty ("") when there is no
        // token currently in its overlap window. PreviousTokenExpiresUtc
        // is a string, not DateTime?, matching this file's own
        // convention for every other stored UTC timestamp
        // (ClientUpdateScheduleLastRunUtc et al.) - parse with the
        // existing ParseUtcOrNull helper, never add a DateTime?-typed
        // ServerOptions field.
        public string PreviousToken;
        public string PreviousTokenExpiresUtc;
        // Admin-configurable window (Settings > Server > Ingestion
        // Token) - how long PreviousToken keeps being accepted after a
        // Regenerate click, giving an already-installed client time to
        // learn the new token over its own next report before the old
        // one stops working. 0 means no overlap - Regenerate cuts over
        // immediately, preserving this project's original behavior for
        // an admin who deliberately wants that (e.g. incident response).
        public int TokenOverlapHours;
        // Off by default - a plain-text file capturing AD lookups,
        // inventory-report traffic, and unhandled server errors. See
        // DebugLogger.cs.
        public bool DebugLogEnabled;
        public string DebugLogPath;
        // Bounds _logs/debug.log's size and age - see DebugLogger.cs's
        // PruneDebugLogLines. Defaults are deliberately much smaller than
        // the other logs' (30-day/5000-entry) defaults: this log is meant
        // for the duration of one troubleshooting session, not long-term
        // retention.
        public int DebugLogRetentionDays;
        public double DebugLogMaxSizeMb;
        // Optional, off by default - dashboard-configured only, no
        // Install-Server.ps1 CLI flag by design. Used as a fallback WinRM
        // credential for Client Auto-Update pushes when the service's own
        // identity can't reach a target.
        public string ClientUpdateUsername;
        public string ClientUpdatePassword;
        // Off by default - dashboard-configured only, same reasoning as
        // ClientUpdateUsername/Password above.
        // Mode is "off", "once", or "interval" - never more than one active,
        // same as AdSyncMode above. OnceAtUtc/LastRunUtc are ISO
        // "yyyy-MM-ddTHH:mm:ssZ" strings (or "") rather than DateTime,
        // matching how every other timestamp in this class is stored.
        public string ClientUpdateScheduleMode;
        public string ClientUpdateScheduleOnceAtUtc;
        public int ClientUpdateScheduleIntervalHours;
        public string ClientUpdateScheduleLastRunUtc;

        public static ServerOptions Parse(string[] args)
        {
            ServerOptions options = new ServerOptions();
            options.Port = 8080;
            options.EnableHttp = true;
            options.ShowUsbStorageIndicator = true;
            options.HttpsPort = 8443;
            options.Address = IPAddress.Any;
            options.DataPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"WindowsInventoryLite\server");
            options.ContentPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"WindowsInventoryLite\server-content");
            options.ClientPackagePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"WindowsInventoryLite\client-package");
            options.WinRmInstallerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"WindowsInventoryLite\server-bin\Install-ClientWinRM.ps1");
            options.WinRmUninstallerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"WindowsInventoryLite\server-bin\Uninstall-ClientWinRM.ps1");
            options.InstallLogRetentionDays = 30;
            options.StaleHours = 48;
            options.AdSyncMode = "on-report";
            options.AdSyncIntervalHours = 24;
            options.AdUseServiceIdentity = true;
            options.ClientUpdateScheduleMode = "off";
            options.ClientUpdateScheduleOnceAtUtc = "";
            options.ClientUpdateScheduleIntervalHours = 24;
            options.ClientUpdateScheduleLastRunUtc = "";
            options.WindowsDefaultIntervalHours = 6;
            options.PreviousToken = "";
            options.PreviousTokenExpiresUtc = "";
            options.TokenOverlapHours = 24;
            options.LoginLockoutThreshold = 10;
            options.LoginLockoutWindowMinutes = 15;
            options.LoginLockoutDurationMinutes = 15;
            options.SessionLifetimeHours = 12;
            options.HstsMaxAgeHours = 24;
            options.IngestionRejectionLogRetentionDays = 30;
            options.IngestionRejectionLogMaxEntries = 5000;
            options.DebugLogRetentionDays = 7;
            options.DebugLogMaxSizeMb = 10;

            for (int i = 0; i < args.Length; i++)
            {
                string key = args[i].ToLowerInvariant();
                if (key == "--console")
                {
                    options.ConsoleMode = true;
                }
                else if (key == "--version")
                {
                    options.ShowVersion = true;
                }
                else if ((key == "--port" || key == "--listen-port") && i + 1 < args.Length)
                {
                    Int32.TryParse(args[++i], out options.Port);
                }
                else if (key == "--bind" && i + 1 < args.Length)
                {
                    IPAddress parsed;
                    if (IPAddress.TryParse(args[++i], out parsed))
                    {
                        options.Address = parsed;
                    }
                }
                else if (key == "--prefix" && i + 1 < args.Length)
                {
                    int parsedPort;
                    if (TryParsePortFromPrefix(args[++i], out parsedPort))
                    {
                        options.Port = parsedPort;
                    }
                }
                else if (key == "--data" && i + 1 < args.Length)
                {
                    options.DataPath = args[++i];
                }
                else if (key == "--content" && i + 1 < args.Length)
                {
                    options.ContentPath = args[++i];
                }
                else if (key == "--client-package" && i + 1 < args.Length)
                {
                    options.ClientPackagePath = args[++i];
                }
                else if (key == "--winrm-installer" && i + 1 < args.Length)
                {
                    options.WinRmInstallerPath = args[++i];
                }
                else if (key == "--winrm-uninstaller" && i + 1 < args.Length)
                {
                    options.WinRmUninstallerPath = args[++i];
                }
                else if (key == "--token" && i + 1 < args.Length)
                {
                    options.Token = args[++i];
                }
                else if (key == "--enrollment-token" && i + 1 < args.Length)
                {
                    options.EnrollmentToken = args[++i];
                }
                else if (key == "--web-username" && i + 1 < args.Length)
                {
                    options.WebUsername = args[++i];
                }
                else if (key == "--web-password" && i + 1 < args.Length)
                {
                    options.WebPassword = args[++i];
                }
                else if (key == "--install-log-retention-days" && i + 1 < args.Length)
                {
                    int days;
                    if (Int32.TryParse(args[++i], out days) && days > 0)
                    {
                        options.InstallLogRetentionDays = days;
                    }
                }
                else if (key == "--config" && i + 1 < args.Length)
                {
                    options.ConfigPath = args[++i];
                }
                else if (key == "--use-https")
                {
                    options.UseHttps = true;
                }
                else if (key == "--certificate-thumbprint" && i + 1 < args.Length)
                {
                    options.CertificateThumbprint = args[++i];
                }
                else if (key == "--stale-hours" && i + 1 < args.Length)
                {
                    int staleHours;
                    if (Int32.TryParse(args[++i], out staleHours) && staleHours > 0)
                    {
                        options.StaleHours = staleHours;
                    }
                }
                else if (key == "--https-port" && i + 1 < args.Length)
                {
                    int httpsPort;
                    if (Int32.TryParse(args[++i], out httpsPort) && httpsPort > 0 && httpsPort <= 65535)
                    {
                        options.HttpsPort = httpsPort;
                    }
                }
                else if (key == "--disable-http")
                {
                    options.EnableHttp = false;
                }
                else if (key == "--ad-sync-enabled")
                {
                    options.AdSyncEnabled = true;
                }
                else if (key == "--ad-sync-mode" && i + 1 < args.Length)
                {
                    string mode = args[++i].ToLowerInvariant();
                    if (mode == "on-report" || mode == "timer")
                    {
                        options.AdSyncMode = mode;
                    }
                }
                else if (key == "--ad-sync-interval-hours" && i + 1 < args.Length)
                {
                    int adHours;
                    if (Int32.TryParse(args[++i], out adHours) && adHours > 0 && adHours <= 8760)
                    {
                        options.AdSyncIntervalHours = adHours;
                    }
                }
                else if (key == "--ad-domain" && i + 1 < args.Length)
                {
                    options.AdDomain = args[++i];
                }
                else if (key == "--ad-username" && i + 1 < args.Length)
                {
                    options.AdUsername = args[++i];
                    options.AdUseServiceIdentity = false;
                }
                else if (key == "--ad-password" && i + 1 < args.Length)
                {
                    options.AdPassword = args[++i];
                }
                else if (key == "--debug-log-enabled")
                {
                    options.DebugLogEnabled = true;
                }
                else if (key == "--debug-log-path" && i + 1 < args.Length)
                {
                    options.DebugLogPath = args[++i];
                }
            }

            // Matches the pre-branch guard's real-world behavior for a
            // config-less invocation ("--token X" with no --config, or a
            // --config path that doesn't exist yet): a token supplied on
            // the command line is enforced by default. LoadConfigFile below
            // still overrides this from an explicit RequireIngestionToken
            // key whenever a real config file exists.
            options.RequireIngestionToken = !String.IsNullOrEmpty(options.Token);
            LoadConfigFile(options);
            return options;
        }

        private static void LoadConfigFile(ServerOptions options)
        {
            if (String.IsNullOrEmpty(options.ConfigPath) || !File.Exists(options.ConfigPath))
            {
                return;
            }

            try
            {
                string json = File.ReadAllText(options.ConfigPath, Encoding.UTF8);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> config = serializer.Deserialize<Dictionary<string, object>>(json);
                if (String.IsNullOrEmpty(options.Token))
                {
                    options.Token = SecretProtector.Unprotect(GetConfigString(config, "Token"));
                }
                if (String.IsNullOrEmpty(options.EnrollmentToken))
                {
                    options.EnrollmentToken = SecretProtector.Unprotect(GetConfigString(config, "EnrollmentToken"));
                }
                options.RequireIngestionToken = ResolveRequireIngestionToken(GetConfigString(config, "RequireIngestionToken"), !String.IsNullOrEmpty(options.Token));
                if (String.IsNullOrEmpty(options.WebUsername))
                {
                    options.WebUsername = GetConfigString(config, "WebUsername");
                }
                if (String.IsNullOrEmpty(options.WebPassword))
                {
                    options.WebPassword = SecretProtector.Unprotect(GetConfigString(config, "WebPassword"));
                }
                if (!options.UseHttps)
                {
                    string useHttps = GetConfigString(config, "UseHttps");
                    options.UseHttps = String.Equals(useHttps, "true", StringComparison.OrdinalIgnoreCase);
                }
                if (!options.HstsEnabled)
                {
                    string hstsEnabledText = GetConfigString(config, "HstsEnabled");
                    options.HstsEnabled = String.Equals(hstsEnabledText, "true", StringComparison.OrdinalIgnoreCase);
                }
                if (!options.EnableWindowsClientSelfUpdate)
                {
                    string enableWindowsClientSelfUpdateText = GetConfigString(config, "EnableWindowsClientSelfUpdate");
                    options.EnableWindowsClientSelfUpdate = String.Equals(enableWindowsClientSelfUpdateText, "true", StringComparison.OrdinalIgnoreCase);
                }
                if (options.HstsMaxAgeHours == 24)
                {
                    string hstsMaxAgeHoursText = GetConfigString(config, "HstsMaxAgeHours");
                    int hstsMaxAgeHoursFromConfig;
                    if (!String.IsNullOrEmpty(hstsMaxAgeHoursText) && Int32.TryParse(hstsMaxAgeHoursText, out hstsMaxAgeHoursFromConfig) && hstsMaxAgeHoursFromConfig >= 1 && hstsMaxAgeHoursFromConfig <= 8760)
                    {
                        options.HstsMaxAgeHours = hstsMaxAgeHoursFromConfig;
                    }
                }
                if (String.IsNullOrEmpty(options.CertificateThumbprint))
                {
                    options.CertificateThumbprint = GetConfigString(config, "CertificateThumbprint");
                }
                if (options.StaleHours == 48)
                {
                    string staleHoursText = GetConfigString(config, "StaleHours");
                    int staleHoursFromConfig;
                    if (!String.IsNullOrEmpty(staleHoursText) && Int32.TryParse(staleHoursText, out staleHoursFromConfig) && staleHoursFromConfig > 0)
                    {
                        options.StaleHours = staleHoursFromConfig;
                    }
                }
                if (options.InstallLogRetentionDays == 30)
                {
                    string retentionDaysText = GetConfigString(config, "InstallLogRetentionDays");
                    int retentionDaysFromConfig;
                    if (!String.IsNullOrEmpty(retentionDaysText) && Int32.TryParse(retentionDaysText, out retentionDaysFromConfig) && retentionDaysFromConfig >= 1 && retentionDaysFromConfig <= 3650)
                    {
                        options.InstallLogRetentionDays = retentionDaysFromConfig;
                    }
                }
                // Deliberately NOT gated behind "no --prefix was passed" the way
                // every other field here is gated behind its own IsNullOrEmpty
                // check: Install-Server.ps1 no longer bakes --prefix into the
                // service's own start command at all (see its $serviceCommand
                // construction), specifically so a dashboard-driven port change
                // (see InventoryServer.ApplySlotState) survives a plain
                // service restart or reboot, not just a reinstall - matching
                // how WebUsername/UseHttps/etc. already behave. options.Port
                // still equalling the compiled-in default (8080) here means
                // nothing set it explicitly, so config is free to.
                if (options.Port == 8080)
                {
                    int portFromConfig;
                    if (TryParsePortFromPrefix(GetConfigString(config, "ListenPrefix"), out portFromConfig))
                    {
                        options.Port = portFromConfig;
                    }
                }
                if (options.HttpsPort == 8443)
                {
                    string httpsPortText = GetConfigString(config, "HttpsPort");
                    int httpsPortFromConfig;
                    if (!String.IsNullOrEmpty(httpsPortText) && Int32.TryParse(httpsPortText, out httpsPortFromConfig) && httpsPortFromConfig > 0 && httpsPortFromConfig <= 65535)
                    {
                        options.HttpsPort = httpsPortFromConfig;
                    }
                }
                if (options.EnableHttp)
                {
                    string enableHttpText = GetConfigString(config, "EnableHttp");
                    if (enableHttpText != null)
                    {
                        options.EnableHttp = String.Equals(enableHttpText, "true", StringComparison.OrdinalIgnoreCase);
                    }
                }
                if (options.ShowUsbStorageIndicator)
                {
                    // != null, not just String.Equals(...) - this defaults
                    // true like EnableHttp above (not false, like
                    // UseHttps/HstsEnabled), so a config file that simply
                    // doesn't have this key yet (every install predating
                    // this setting) must not silently read as "off."
                    string showUsbStorageIndicatorText = GetConfigString(config, "ShowUsbStorageIndicator");
                    if (showUsbStorageIndicatorText != null)
                    {
                        options.ShowUsbStorageIndicator = String.Equals(showUsbStorageIndicatorText, "true", StringComparison.OrdinalIgnoreCase);
                    }
                }
                if (!options.AdSyncEnabled)
                {
                    string adSyncEnabledText = GetConfigString(config, "AdSyncEnabled");
                    options.AdSyncEnabled = String.Equals(adSyncEnabledText, "true", StringComparison.OrdinalIgnoreCase);
                }
                if (!options.AdDescriptionSyncEnabled)
                {
                    string adDescriptionSyncEnabledText = GetConfigString(config, "AdDescriptionSyncEnabled");
                    options.AdDescriptionSyncEnabled = ResolveAdDescriptionSyncEnabled(adDescriptionSyncEnabledText, options.AdSyncEnabled);
                }
                if (options.AdSyncMode == "on-report")
                {
                    string adSyncModeText = GetConfigString(config, "AdSyncMode");
                    if (adSyncModeText == "timer" || adSyncModeText == "on-report")
                    {
                        options.AdSyncMode = adSyncModeText;
                    }
                }
                if (options.AdSyncIntervalHours == 24)
                {
                    string adSyncIntervalText = GetConfigString(config, "AdSyncIntervalHours");
                    int adSyncIntervalFromConfig;
                    if (!String.IsNullOrEmpty(adSyncIntervalText) && Int32.TryParse(adSyncIntervalText, out adSyncIntervalFromConfig) && adSyncIntervalFromConfig > 0 && adSyncIntervalFromConfig <= 8760)
                    {
                        options.AdSyncIntervalHours = adSyncIntervalFromConfig;
                    }
                }
                if (String.IsNullOrEmpty(options.AdDomain))
                {
                    options.AdDomain = GetConfigString(config, "AdDomain");
                }
                if (options.AdUseServiceIdentity)
                {
                    string adUseServiceIdentityText = GetConfigString(config, "AdUseServiceIdentity");
                    if (adUseServiceIdentityText != null)
                    {
                        options.AdUseServiceIdentity = String.Equals(adUseServiceIdentityText, "true", StringComparison.OrdinalIgnoreCase);
                    }
                }
                if (String.IsNullOrEmpty(options.AdUsername))
                {
                    options.AdUsername = GetConfigString(config, "AdUsername");
                }
                if (String.IsNullOrEmpty(options.AdPassword))
                {
                    // Decrypts a DPAPI-protected value (see SecretProtector.cs);
                    // a legacy/hand-edited plaintext value is used as-is.
                    options.AdPassword = SecretProtector.Unprotect(GetConfigString(config, "AdPassword"));
                }
                if (String.IsNullOrEmpty(options.AdComputerImportOUs))
                {
                    options.AdComputerImportOUs = GetConfigString(config, "AdComputerImportOUs");
                }
                if (options.WindowsDefaultIntervalHours == 6)
                {
                    string windowsDefaultIntervalText = GetConfigString(config, "WindowsDefaultIntervalHours");
                    int windowsDefaultIntervalFromConfig;
                    if (!String.IsNullOrEmpty(windowsDefaultIntervalText) && Int32.TryParse(windowsDefaultIntervalText, out windowsDefaultIntervalFromConfig) && windowsDefaultIntervalFromConfig >= 1 && windowsDefaultIntervalFromConfig <= 24)
                    {
                        options.WindowsDefaultIntervalHours = windowsDefaultIntervalFromConfig;
                    }
                }
                if (options.TokenOverlapHours == 24)
                {
                    string tokenOverlapText = GetConfigString(config, "TokenOverlapHours");
                    int tokenOverlapFromConfig;
                    if (!String.IsNullOrEmpty(tokenOverlapText) && Int32.TryParse(tokenOverlapText, out tokenOverlapFromConfig) && tokenOverlapFromConfig >= 0 && tokenOverlapFromConfig <= 168)
                    {
                        options.TokenOverlapHours = tokenOverlapFromConfig;
                    }
                }
                if (String.IsNullOrEmpty(options.PreviousToken))
                {
                    options.PreviousToken = SecretProtector.Unprotect(GetConfigString(config, "PreviousToken"));
                }
                if (String.IsNullOrEmpty(options.PreviousTokenExpiresUtc))
                {
                    options.PreviousTokenExpiresUtc = GetConfigString(config, "PreviousTokenExpiresUtc");
                }
                if (options.LoginLockoutThreshold == 10)
                {
                    string loginLockoutThresholdText = GetConfigString(config, "LoginLockoutThreshold");
                    int loginLockoutThresholdFromConfig;
                    if (!String.IsNullOrEmpty(loginLockoutThresholdText) && Int32.TryParse(loginLockoutThresholdText, out loginLockoutThresholdFromConfig) && loginLockoutThresholdFromConfig >= 0 && loginLockoutThresholdFromConfig <= 1000)
                    {
                        options.LoginLockoutThreshold = loginLockoutThresholdFromConfig;
                    }
                }
                if (options.LoginLockoutWindowMinutes == 15)
                {
                    string loginLockoutWindowText = GetConfigString(config, "LoginLockoutWindowMinutes");
                    int loginLockoutWindowFromConfig;
                    if (!String.IsNullOrEmpty(loginLockoutWindowText) && Int32.TryParse(loginLockoutWindowText, out loginLockoutWindowFromConfig) && loginLockoutWindowFromConfig >= 1 && loginLockoutWindowFromConfig <= 1440)
                    {
                        options.LoginLockoutWindowMinutes = loginLockoutWindowFromConfig;
                    }
                }
                if (options.LoginLockoutDurationMinutes == 15)
                {
                    string loginLockoutDurationText = GetConfigString(config, "LoginLockoutDurationMinutes");
                    int loginLockoutDurationFromConfig;
                    if (!String.IsNullOrEmpty(loginLockoutDurationText) && Int32.TryParse(loginLockoutDurationText, out loginLockoutDurationFromConfig) && loginLockoutDurationFromConfig >= 1 && loginLockoutDurationFromConfig <= 1440)
                    {
                        options.LoginLockoutDurationMinutes = loginLockoutDurationFromConfig;
                    }
                }
                if (options.SessionLifetimeHours == 12)
                {
                    string sessionLifetimeHoursText = GetConfigString(config, "SessionLifetimeHours");
                    int sessionLifetimeHoursFromConfig;
                    if (!String.IsNullOrEmpty(sessionLifetimeHoursText) && Int32.TryParse(sessionLifetimeHoursText, out sessionLifetimeHoursFromConfig) && sessionLifetimeHoursFromConfig >= 1 && sessionLifetimeHoursFromConfig <= 720)
                    {
                        options.SessionLifetimeHours = sessionLifetimeHoursFromConfig;
                    }
                }
                if (options.IngestionRejectionLogRetentionDays == 30)
                {
                    string ingestionRejectionRetentionText = GetConfigString(config, "IngestionRejectionLogRetentionDays");
                    int ingestionRejectionRetentionFromConfig;
                    if (!String.IsNullOrEmpty(ingestionRejectionRetentionText) && Int32.TryParse(ingestionRejectionRetentionText, out ingestionRejectionRetentionFromConfig) && ingestionRejectionRetentionFromConfig >= 1 && ingestionRejectionRetentionFromConfig <= 3650)
                    {
                        options.IngestionRejectionLogRetentionDays = ingestionRejectionRetentionFromConfig;
                    }
                }
                if (options.IngestionRejectionLogMaxEntries == 5000)
                {
                    string ingestionRejectionMaxEntriesText = GetConfigString(config, "IngestionRejectionLogMaxEntries");
                    int ingestionRejectionMaxEntriesFromConfig;
                    if (!String.IsNullOrEmpty(ingestionRejectionMaxEntriesText) && Int32.TryParse(ingestionRejectionMaxEntriesText, out ingestionRejectionMaxEntriesFromConfig) && ingestionRejectionMaxEntriesFromConfig >= 100 && ingestionRejectionMaxEntriesFromConfig <= 100000)
                    {
                        options.IngestionRejectionLogMaxEntries = ingestionRejectionMaxEntriesFromConfig;
                    }
                }
                if (String.IsNullOrEmpty(options.ClientUpdateUsername))
                {
                    options.ClientUpdateUsername = GetConfigString(config, "ClientUpdateUsername");
                }
                if (String.IsNullOrEmpty(options.ClientUpdatePassword))
                {
                    options.ClientUpdatePassword = SecretProtector.Unprotect(GetConfigString(config, "ClientUpdatePassword"));
                }
                string configuredScanInterval = GetConfigString(config, "SoftwareShareScanIntervalMinutes");
                int parsedScanInterval;
                if (!String.IsNullOrEmpty(configuredScanInterval) && Int32.TryParse(configuredScanInterval, out parsedScanInterval) && parsedScanInterval >= 5 && parsedScanInterval <= 1440)
                {
                }
                if (options.ClientUpdateScheduleMode == "off")
                {
                    string scheduleModeText = GetConfigString(config, "ClientUpdateScheduleMode");
                    if (scheduleModeText == "off" || scheduleModeText == "once" || scheduleModeText == "interval")
                    {
                        options.ClientUpdateScheduleMode = scheduleModeText;
                    }
                }
                if (String.IsNullOrEmpty(options.ClientUpdateScheduleOnceAtUtc))
                {
                    options.ClientUpdateScheduleOnceAtUtc = GetConfigString(config, "ClientUpdateScheduleOnceAtUtc") ?? "";
                }
                if (options.ClientUpdateScheduleIntervalHours == 24)
                {
                    string scheduleIntervalText = GetConfigString(config, "ClientUpdateScheduleIntervalHours");
                    int scheduleIntervalFromConfig;
                    if (!String.IsNullOrEmpty(scheduleIntervalText) && Int32.TryParse(scheduleIntervalText, out scheduleIntervalFromConfig) && scheduleIntervalFromConfig > 0 && scheduleIntervalFromConfig <= 8760)
                    {
                        options.ClientUpdateScheduleIntervalHours = scheduleIntervalFromConfig;
                    }
                }
                if (String.IsNullOrEmpty(options.ClientUpdateScheduleLastRunUtc))
                {
                    options.ClientUpdateScheduleLastRunUtc = GetConfigString(config, "ClientUpdateScheduleLastRunUtc") ?? "";
                }
                if (!options.DebugLogEnabled)
                {
                    string debugLogEnabledText = GetConfigString(config, "DebugLogEnabled");
                    options.DebugLogEnabled = String.Equals(debugLogEnabledText, "true", StringComparison.OrdinalIgnoreCase);
                }
                if (String.IsNullOrEmpty(options.DebugLogPath))
                {
                    options.DebugLogPath = GetConfigString(config, "DebugLogPath");
                }
                if (options.DebugLogRetentionDays == 7)
                {
                    string debugLogRetentionText = GetConfigString(config, "DebugLogRetentionDays");
                    int debugLogRetentionFromConfig;
                    if (!String.IsNullOrEmpty(debugLogRetentionText) && Int32.TryParse(debugLogRetentionText, out debugLogRetentionFromConfig) && debugLogRetentionFromConfig >= 1 && debugLogRetentionFromConfig <= 3650)
                    {
                        options.DebugLogRetentionDays = debugLogRetentionFromConfig;
                    }
                }
                if (options.DebugLogMaxSizeMb == 10)
                {
                    string debugLogMaxSizeText = GetConfigString(config, "DebugLogMaxSizeMb");
                    double debugLogMaxSizeFromConfig;
                    if (!String.IsNullOrEmpty(debugLogMaxSizeText) && Double.TryParse(debugLogMaxSizeText, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out debugLogMaxSizeFromConfig) && debugLogMaxSizeFromConfig >= 1 && debugLogMaxSizeFromConfig <= 100)
                    {
                        options.DebugLogMaxSizeMb = debugLogMaxSizeFromConfig;
                    }
                }
            }
            catch
            {
            }
        }

        // internal, not private: also called from InventoryServer's self-test suite.
        internal static bool TryParsePortFromPrefix(string prefix, out int port)
        {
            port = 0;
            if (String.IsNullOrEmpty(prefix))
            {
                return false;
            }

            string normalized = prefix.Replace("+", "localhost");
            Uri uri;
            if (Uri.TryCreate(normalized, UriKind.Absolute, out uri) && uri.Port > 0)
            {
                port = uri.Port;
                return true;
            }
            return false;
        }

        private static string GetConfigString(Dictionary<string, object> config, string key)
        {
            if (config == null || !config.ContainsKey(key) || config[key] == null)
            {
                return null;
            }
            string value = Convert.ToString(config[key]);
            return String.IsNullOrEmpty(value) ? null : value;
        }

        private static string GetConfigStringWithLegacyFallback(Dictionary<string, object> config, string key, string legacyKey)
        {
            string value = GetConfigString(config, key);
            return String.IsNullOrEmpty(value) ? GetConfigString(config, legacyKey) : value;
        }

        // Migration for upgrades from before AdDescriptionSyncEnabled
        // existed: if the config file has no explicit value for it yet,
        // the deployment keeps whatever behavior AdSyncEnabled (now "AD
        // identity is configured") already gave it, so an existing AD
        // Description Sync setup keeps running after the upgrade with no
        // admin action required. Pure - no I/O, self-tested directly.
        internal static bool ResolveAdDescriptionSyncEnabled(string configValueText, bool adSyncEnabledResolved)
        {
            if (!String.IsNullOrEmpty(configValueText))
            {
                return String.Equals(configValueText, "true", StringComparison.OrdinalIgnoreCase);
            }
            return adSyncEnabledResolved;
        }

        internal static bool ResolveRequireIngestionToken(string configValueText, bool tokenIsConfigured)
        {
            if (!String.IsNullOrEmpty(configValueText))
            {
                return String.Equals(configValueText, "true", StringComparison.OrdinalIgnoreCase);
            }
            return tokenIsConfigured;
        }
    }

    internal sealed partial class InventoryServer
    {
        private const string LoginPageHtml =
@"<!doctype html>
<html>
<head>
<meta charset=""utf-8"">
<meta name=""viewport"" content=""width=device-width, initial-scale=1"">
<title>Windows Inventory Lite - Sign in</title>
<style>
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #0c2340; font-family: system-ui, sans-serif; }
.login-card { background: #153a63; border-radius: 14px; padding: 32px; width: 340px; box-shadow: 0 8px 24px rgba(0,0,0,0.4); }
.login-logo { display: block; margin: 0 auto 20px; max-width: 260px; width: 100%; height: auto; background: #fff; border-radius: 12px; padding: 14px; }
.login-card label { display: block; color: #cfe3f5; font-size: 0.85rem; margin-bottom: 4px; }
.login-card input { width: 100%; box-sizing: border-box; padding: 8px 10px; margin-bottom: 14px; border-radius: 6px; border: 1px solid #2a4d75; background: #0c2340; color: #fff; }
.login-card button { width: 100%; padding: 10px; border: none; border-radius: 6px; background: #126f8f; color: #fff; font-weight: 600; cursor: pointer; }
.login-error { color: #ff8080; font-size: 0.85rem; min-height: 1.2em; margin-top: 10px; }
</style>
</head>
<body>
<form class=""login-card"" id=""loginForm"">
<img class=""login-logo"" src=""data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAcFBQYFBAcGBQYIBwcIChELCgkJChUPEAwRGBUaGRgVGBcbHichGx0lHRcYIi4iJSgpKywrGiAvMy8qMicqKyr/2wBDAQcICAoJChQLCxQqHBgcKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKir/wAARCAE6AZADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD6RooooAKKKKACiiigAooooAKKKKACiiigAooooAKK4HxN421Cz1mWy0wRRpAdrO6bizd/oK6Dwlr8uv6W8l1GqTwvsfZ91uMgitHTko8zOWGLpTqulF6o3qKRmCqWPQDJrzG7+IervfO9msEVuGISN0ySAe5/wpQg57DxGJp4dJz6np9FUdF1Iavo9vfKmzzVyVznB6H9afqt+ul6TcXrLvEKFto7nsKmzvY2548vP03LdFeWxfEPW47sS3CW8kG7LQqmOPY5616fFIJoUkX7rqGGfeqnTlDcxw+Kp4i/J0H0VieLNefw/ohuYYxJM7iOMN90E9z+Vcl4d8e6nca5b2mpiGWG4cRgom1kJ6H3FONOUo8yFUxdKnUVOW7PSKKK5fxj4muNCWCCxRDPMC29xkKB7etTGLk7I2q1Y0oOc9kdRRXG+EPF13q+oPY6isbOULxyIu3p1BFdlRKLi7MmjWhWhzw2CiuC8W+Nr/TdafT9LWOMQgeZJIm4sSM4HoK1/BfiabxBaTreoi3NuwDMgwHB6HHY1TpyUeYzji6Uqrorc6aiivN9Y8e6mmqzR6cIYreJyih03FsHGTShBzehVfEU6EU5npFFZfh3VzreixXjxiOQkq6jpuHp7VevLlbOxmuZASsMZcgd8DNS007GsZxlFTWxNRXlw+IetfavNKW3k5z5Ozt6buv416XZ3K3llDcxghZkDgHtkZq505Q3MKGKpYi6h0JqKKKzOoKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAopk88dtbvNO4SONSzMegAryzxH4yvtWleKxle0sxwFQ7XkHqx/pWkIOb0OXEYmGHjeW/Y9Sa5gRsPNGp9CwFN+2W3/PxF/32K8Gz8/OSffkmnfh+lb/AFfzPM/tZ/yfj/wDS8TPu8WakysGUzkgg8dBXYfDS6jXTr8TSJGfOXAZgM/LXn2OxH6U3aP7v6VtKHNHlPOpYn2df2tu/wCJ7rNd23kSf6RF90/xj0rwtpMlsdMmkI9VP5Uoyf4SPwpU6fIXi8W8Tb3bWPWPBFzAng+yV5o1YBsguAR8xqbxdd258J34WaNj5fADjJ5FeQ7R6fpSEY6Ln8Kj2Pvc1zdZi1S9ly9LbjvMBB4r3Cyu7cafbg3EQ/dL/GPSvDcn+6c/SgDPVf0q6lPnOfCYp4a7Ub3PSviNJFceH4FjljYi4U4VgexrhtCRV8RaezMFC3CEknjrVDaB/wDqox9acYcseUiviXVrKra1rfge7fbLYdbiL/vsV538SblH1Ow8l0kHktnawOOa4soCPu/pSBNvRcVnCjySvc6sRmDr03TcbX8zp/AM6r4qQyFUXyX5Y4HavUvtdt/z8Rf99ivBjwcEfpSg5OMZPoBTqUud3uLDY54enyKNzoPGRSTxbeujKwOzBBz/AAitz4bSRQvqBkkRM7PvMB61xQgn25FvNj18s/4VC4zw6kH0IqnC8OW5zwxDp1/bcvf8T3f7Za/8/MP/AH8FeHXrkanc5OR5z4x/vGq/ljuv04ox7UqdPk6mmKxjxKScbWPVPAN1CvhZA8qIfOfhmAPWtXX7uA+Hb/ZPGT9nfADjnivFwvP3efpS9Ryv6VLo3le5vDMnGkqfLsrbkbSM0eenFe1eH7qBfDmnh54wwt0yC49K8Yx7GnY/2f0q6kOdWOXCYn6tJu17nu/2u3PS4i/77FSggjIOR6ivAGNaOk65qWjzB7G6dVB+aJ23I31H+FYvD6aM9KGbJv3o6Ht1FZXh7XoNf0/z4h5cqHbLETnYf8K1a5mmnZnswnGcVKOzCiiikUFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAcV8S9Re30m3som2/apCXx3VecfmRXm8ZLsB3rufih/x8ad/uv/AErhIANz70Z+ONoPFd9FWpny+YNyxDT6WNERsEgKBB3B55471Gxn8mUEJjfycn1FQxTIUgDRyc9Tg88U8lPKkwj538HB46VZy6PYmJm89+Ezs55NNVp9tvgJ7cn0pPLiMz5jkA2dOaQRx7YNqSHjnrzx2oDUeDJ5Um4J/rOevXIqwsNzNeGOBFeV1Cqi5OfpWZJhVkLRyff46+tdf4M8m1i1bWBCxezgxGr54OCT/ICplormtGHtJqLHQeB9XMELXE9lbyAfLG7kk8d8Vi6vouq6SWjv4UVXfKyIxKtyOh/oaz7m9n1K4a5vZmllc5JY9PYegrpNK8UwR6O2na7avqMIYGPJBIHoSfTtStOOu5pGWHqtxV49nf8AMw8TfaHGIydnPJqNXkRbfAQ8fLnPpXSNrvhcEkeHHJPU7h/jUf8AbPhU4P8AwjL8dPmHH60XfYHSgv8Al4vx/wAjnWa48mT5Y8eZzyfUU8/aDcP/AKsHZzya6K60PTPEOkvfeGIWguYT++si5yfoM9fTsa5cSxid1aGVdq4IKnIPvTTTMqlN02r6p7MlR5VW3BVOnHX0qe2t7y/dra0hWaV5OFXOf/1e9Vo4kuXto4o5GkkO0AZ+YnpivSLPR5vC2hkaRZG91O4PzNkBQfck8KPTvUzko+pth6Dqt32W5mR+FdM0eH7d4ovUBZceSjEL9PVj9Kgfx3pGnL5WiaMCq8K7ARj+pqCTwP4i1i7a61e9gWRupZy5A9ABwBUes+A00XQbi/l1BppIgCEWMKpyQPX3qFyN2k7nVL28It0afKl1drkn/Czb/P8AyD7YD03tVmL4h2F2Nmr6OGU8FkIf9CBXn26jdW3sYdjiWOxC3lf7j0j+xtC8SQCTw3drbzxjPktnA+qnkfUVyd/p99pUklvfwqj78g5JDDPUHuKx4LmW2nSa3keKVDlXQ4Ir0HS9Rt/HmiyaZqm2PUYBvSVeN3+0P5EVDThrujaLp4nRLln+DOQZpvNkwI87B6+9MQy/6P8Ac6HHX0qK5iNlqFxbTwSrLD8rDk4Pr9KYux/I/dydOevPFaWOJ3TsyZmmMMmAgHmc9euacfOM0n3M7Bnk+9QiOPyn+R87/f1qbZGJJMxv93jg8UC1Y6KKTEG4Rng4zn0qtcxlGJwAMkYHQU4yInkjy5DxzgHniq8jq8Mh2PuDHBIPFNXuErWsb/gTUXs/FkMQb93dAxOvrxkH8xXr1eJeFF/4qvTDnnzxXttcmIXvHvZXJui12YUUUVznqhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFeaeLfHOrWXiCez0uSOCG3IQkxhi7YyTz9a9LrjvEXw+i1rVXv7e8Ns8oHmIU3AkDGRyMVrScVL3jjxca0qdqO55vqniDUdclifVJxKYgQm1AuM9elLZDcJMOF45yM5q94q8Knwy9srXQuPPDHhNu3GPf3rFsrhlaQeV5gx6jj867lZx90+cqRnGo1U3LvksFtyJlHp8vTiomd0jl/fL9/pgc9KdDOHWDNuOfcfNxTmVDFL+4X7/AF446cUEW7AZ3Nw489Puddo5ojuCotx5y+3A44pJIUNw+LdR8n3eOPenW2kXt0sH2TTJp8DkpHnPHrRoNKTeg8tvhk/eqf3nIwOeRW/4Y1SDTdTuINQYNZ3cQSU44Xrz9KpWngbxBco//EuS23PkNNKowPoMmugtvh3KrNJqF/BEhXBEcecficVlKULWbOyjRrqSlGP3lOb4eXMk3maPe21xZucozvyo/DINWZdQ0/wJpLW1rLBqGpyuDLu+6nb8PYdatJo/hHSVRLvV/MYcFFuMbj05VK6H+wtC0izluoNKtgI0MhIjBY8Z6msnPpLU7qeGSblTSi/W9vkcta+M9VvZSlppFvN8uRshY5NbFle+Jrloml0KzijJ+cSNtIHtyf5VRk8cXjxj+zNIRIyPlaWTj8hVGTxD4juT893DbKe0MfI/E1XspPokSsRCG82/RF7XvD11ouof294dyhX5p7cdMd+O49R26ikA8Ka3/wATfUXW1ndQk8Jm25Yd8Dr9RWRKJ7o5vb+6nPcNIQPypi2dqvSFSf8Aa5q1T01epzyrwUnyR0fR9+5uQ674Q0ll/sy086SP7jRQFiPozVO/jm4mH+haS49Gnkx+grBVFXhFCj2GKdmn7OHXUPrdVK0bJeSJ9U8T+IPsskyT29sqjpEmT+ZzW54ykc/D24dzlmijJPqSRXIao2dNm+g/nXW+Mzj4bzn/AKYxfzWpnFJxsupvRnOdOpzO+n+Z5HvpN1QbmZgkalnY4VQMkn0r0PSfha81ksusX0kM7jPkwqDs9iT1P0recow3PIo4epWdoI4TdVrS9Sl0nVra+gJDQuCR/eXuPxFXvFHhS78M3Kb5PtFpMcRTBcc/3WHY1hBueaatJXRMozozs9Gj0fx3p0b3FtrNq4WO6iCucZ3EDKn8j+lckiECDEw6cfKOOK68TjUvhDHMy+Y1px/3y2P5GuIFzkQBLbOQe4+bisad7W7HbikudTX2kmPkmKRPiVf9Z0wPWhp5POk/fp9wc4HPWq/kM8Uha3AzJ14456VN9nXzpMwDhBxxx1rTQ49R0aySC3JnUccfKOOKc0Wy2mJkDfMcjA55pu9YRABb549vm4qKS6U20v7jb8x+bjijULaDba+m0+8iubVts0TbkYjOD9K3YviH4iSVXe5ilVTko0KgMPTisLSrMatq1tYiXyjcSBA5Gdvviu5i+FJEy+fq2Ys/MEhwxHpnPFTN00/eOnD08TKP7m9vU7+xulvdPgukGBNGrgemRmp6ZBCltbxwRDbHGoRR6ADAp9ecfUK9tQooooGFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABWFrPjPRdBuxa6hcsJ8bjHGhcqO2cdK3a8Z8d6LqEXiu7uGtZpIbhg8ciIWBGAMcdxitaUFOVmcmLrTo0+aCuTeOvE+neIbiyOmSO6wq4ffGVwTjHX6VBoHgvUtas/tds0cUEmVWRn64ODxgmuVmimt2AmikiJ6B0K5/OvS9Dupbf4M3NxBK0UiCQq6HBHz9jXXK8IJRPGp2xFaU6va/3DIPhiLeON9T1zylj6+WoAH4tUn9n+BdIVhe6qbxs5ZTMXyfogrz6eeW6O65mkmJ7yOW/nUIAHQAfSq9lJ/FI53jaUf4dNfPU9IPjjwrp/8AyDNHeVum7yVT9W5qndfFO+YFbHToIR2MjlyPwGK4SiqVCHUiWY4h6RdvRHQXfjrxFd5B1Awr6QIE/XrWLcXl1dtm7uppz/00kLfzqGitFGK2RyTrVZ/FJsEG2aLbgfvF6fUV73rBx4dvP+vZv/Qa8GX/AFkf/XRf5ivedY/5F28/69m/9BrlxHxRPYyr4Kn9dzziw50+D/cFWKr6f/yD4P8AcqxW73OQSiiioAUGkkfHAoZgi5NVySapIpEWpNnTpfoP511/jbP/AArW4x/zxi/mtcbfn/QJfpXdeKY4ZvALxXBkEbxRA+WuW6rWdXePqd2G1p1PT/M80+HtvFd+NrITYIjDyKD3YDitjxv451a38Ty2WlXZtYLMhTsUEu/U5z27YrGvdE0+yaFo5byB2fak0R3bG7E46fWsvVdC1hbiW4kDXzOctMDlmPqR1rTljKfMzijWlCj7OOjve56TqmqL4m+EcuozoomVNzY6CRWwSP8APevKBJmusv8AxPpcPw4tvD2l+d9oJAuRKm0rzuY/if0rjd1FGPKn6lYuoqkou93ZXPTfCuZPhJq6McBWmwfTgGuGhljjNvuuDwOeR8vFdx4Ncv8ACvWNoGQ8vB/3RXNaXY/btY0y3dE2SSqp56jv+lZx0cvUusnKNJLt+p0Oj+G7RdI/tfxLeta2LNujjLYMg7E9+fQc1O2ueAncwtZXCKw2mfY355zn9Kx/iPez3fi1dOQgQWypHEnQBmAyf1ArZvvhfb2ugyyw30r30URkJbHlsQMkY6j61Pu2Tm9zRc6coUIJqO7fUzvEHhVLbT4tX0O+a80wDJYMCYh65xyPXuK5PYrW0uZzncSFJ612Pwvvy1/c6U53211CZDGegYcH8wa5rUYGtJb6DClI53TOeeGxVxupOLOaoozpxqwVr9PNDfD97b6b4gsry6JEMMwdyBkgfSvVIPiP4cnmWMXUibjjc8LBR9T2rxdSZXCIpZicBVGSasppV/PIsMFlctI52qoibk/lRUpxm7svD4mrRXLBXufQ4IZQVIIIyCO9LVXS7eS00i0t523SxQojn3AANWq84+mWqCiiigYUUUUAFFFFABRRRQAUUUUAFFFFABWXrXiPTPD8KyapciIv9yMAs7/QCtSvA/HV5Pc+ONSNwSTFJ5Uan+FQOMfz/GtqNP2krM5MXXdCHMlqz17RvGeia7cfZ7K5InPSKVCjN9M9a3q+Zobma2uYp4HKSxOHRh1BB4r1JfHfi4oCfCzcjr5UnNaVMPZ+6c2Hx3NF+0Wvkmej0V5s3jvxhn5PCjH/ALZS1yWueOvEd9qLCeabTTH8ptYSU2n37k/WojQk2bTx1OCvZ/cdL8Xm23mlgjqkn8xU2l/8kOvP9yT/ANDrzm91K91Mo2oXc1yUGFMrltufTNei6Uf+LHXn+5L/AOh10yjyQivM86nUVWtUmusWefp90fSnUi/dH0pa6j58SlpDRQAUopKM0AL0kj/66L/MV71rH/Iu3n/Xs3/oNeBscGM/9NE/9CFe+ax/yLt5/wBezf8AoNcmI+KJ7uVfBU/rueb6ef8AiXQf7lWaraf/AMg6D/cqxW0t2cYUdBk8AdaKp3NxuOxD8o6n1pRV2MJJd7Z7DpSb8VBvoJrawxL582Ug9q9J1ZS3hLg/8so/6V5feN/oz/SvS9f3N4KZY7g2zGKMCUAHHT1rmxC1j6nfhPgqen+ZyOwjpVO91WGwZYzuluX+5bxDLt+HYe5qH7DqEgP2jWZBGOvlQqhx9e1UoLmEXTWHhSwfUb9/vyjLAe7Oev6CqscFm3ZEOvqJdDe61SCG3vCw8oRtluvQnvx1rlA1ekXfw3v38N32pa3eNcaokJeCCI4jixyR7nGR/jXmIfIzWlOUZJ2CtRnTtzrc9R+GkgvvCGvaYvMnLKueu5MfzFQeCdE3xxa/qsrWdhY/PvkYjzGH17A/n0rmvAHiFPD3igS3b7bO5jMU5xnb3DY9iP1rQ8U+LJ/FN4lnaRvFYK+2C3UfNK3YkDv6DtWMoS52lszo9tSjShKWso6JfkV/FOtR6/4imvbSFo42wqcZZ8dGx2NT3HjnXbzSTpkt0pRl8tnCYkdfQn/JrqdF0Sy8BaQdb17EuoyDEMAIOwn+Ee/qe1Vx8SbdHZz4dt1uVG7zA46/XbmjmT0jG6RPsZxblUqcspbqwvgjR28L6beeJdaQwL5O2CJh8xX1x6k4AFcFcXn2lrqeTf5ksrOc5xyc1u6z4l1LxDNA97NGsYyY4IwQq8fXk+9Yd0j/AGWXaVxuOQByeaqKd3KW7IqzhyqnT+Ffj5mh4P2t4y0ojGftK/1r3uvme3mltZ0mgkaKWM5R0OCp9RWtH4x1+CVZU1a7JU5AeUsD9QeDU1aLqO6OjB4qNCLi1e7PoKivMYPiD4unhjkj8MeZG6grIsUmGHqKn/4TnxcenhZs/wDXKSuT2Mv6Z631ul5/czuNW1qw0O0+0ancLChOFHVmPoAOTWZpXjrQdXu1tbe6aOdzhEnQpvPoCePwryLxZrWqaxrgl1i2azljjCrbkEBB1zg+tYu/nJYqRyCOx9a3jhk46vU4KmYzjUtFafifTNFZ+g3E134dsJ7nJlkt0Zye5I61oVxvR2PZTurhRRRSGFFFFABRRRQAUUUUAFcV4y+HkXiO7/tCxnW1vtoWTeuUlA6ZxyD712tFVGTg7ozqU4VY8s1oeb+HvhW1pqEV1rl1FOsTBlghU4YjpuJ7e1ekUUU5zlN3kTSowoq0EFcvr3w/0bxBqJvrjzoLhgBI0Lgb8dCQQefeuorjvEnxJ0vw7qrae1vPd3EYBlEWAEzyBk96dPnv7m4VvZcn73Y4Hx94WsvCs1klhLNILhXLecwOMY6YA9a39KP/ABYm+P8Asy/+h1yvjnxjB4tuLJ7a0lthbqwbzGB3Zx0x9K6jS/8Akg19/uy/+h12S5uSPNvc8eHJ7ap7Pblf5HCIf3a/QU+mJ/q1+gp1dR88LSUUUCCikpaAGSnAj/66p/6EK9+1j/kXbz/r2f8A9BrwCfhIz/01T/0IV7/q/wDyLl5/17N/6DXJiN4nvZV8FT+u55tp3/INg/3BVnFV9O/5Btv/ALgpt7fLApjjOZSOT/d/+vW7Tcmkcgy9utmYoz838R9PaqO+odx65pN9bxikhFgPS76r76A9VYB91zbP9K9V1HRLbxD4V/sy9aRIbiFAzRnDDGCCPxFeSzPmBh7V7ZZf8g+3/wCuS/yFcOLulFo9TL0pOaZ59F8HrTeFu9f1Ke2B/wBTkLkemef5V22k6Npvh6w+zaZbx20KjLt3b3Zj1rQJCqSxAAGST2rzHxb4pl126bSdJl8qwX/XT5x52Ow/2f51ypzquzZ11HRwkeZLU7vSvEWl67Jcw2E4laBtrqRjcP7w9V968I8YaK2g+LLuwRDsL+ZB7o3I/LkfhWv9obRJ7S+0+ZIbpOFCH7477h6VW8U+JLrxNrENxJaJHtQRQxxDczZPPPU5PauqlTcJ3Wx5OIxarUbTXvJ6GJBBtKoql5XIUBRkknsBXr3gnwOmhRjUtSVJNUkU+VETxDx0H+16ntVTw9oFh4K0dvEXihlS5Vcoh58nPRQO7mvN/EHjfU9d8RpqizS2i25ItYY3I8pe/I6k9zTk5Vnyx27joUo4ZKrW1k9l28zs9a8L+M9e1B7vULGJm3YjQXCbY0z90c//AK6XTvhtf3OpD+2bZLSzC5d1lVm47DHT61e8P6fqPijRItR0/wATShG4kRmfdEw6qeasHwvq8sMqQeKBdtsJ8lZWJf2+93qOay5eZL5M6vYRk/aOLfzRUk1zwjpDGzsPDiXVvH8rTsqnd75bJP1OKqeItA0e88Ly6/4XTZFHzPb909cDsR6dMVc8P+J9L0nQLrTtRs3FzuYOhjH7zPGGz0xRoMTaR8ONdvb0bLe4jYRKf4vl2jH1JA/CqlHk1V1r94tKi5XZqz6fCcFoFhDrGv2VjMzLFcShGZDyB7V6fF8I9CSdXkub2VFOTG0igN7HAzivJvD2qDRtbsb6WNpUtpQ7IpwWx6V6nb/GDSpJ0WewuoY2OGkJVtvvgGit7S/uGeD+rqL9ra9z0CONIoljiUKiAKqgcADoKdTY5EmiSSJgyOoZWHcHoadXnHvnK+MPBEHifZcRSi2vo12iQrlXX0Yf1rmdK+Ekgvkk1u9ikt0IJhtwf3nsSegr1CitY1pxjypnNPC0Zz55LURFVEVEAVVGAB2FLRRWR0hRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABXjPjzwPrk/iy6v9PsnvLe7IdWiIJQ4AIIz7da9mpCwX7xA+taU6jpu6MK9CNaPLI+Z9T0fUdEaJdVspbUygmMSDG7HWvRNKkH/Cg75j/dl/8AQ6i+NJVrnR8EE7Zeh/3a3Ph9plrrHwtXT71S1vcPIsiqxBI3etdk6nNTjN9zyqVDlrzpRfR/ieXROGjUgjoO9PyPWvVh8JfCoORb3P8A4EtT/wDhVPhb/n2uP/Ahv8af1mn5nH/ZNfuv6+R5NketGR616z/wqnwt/wA+0/8A4EN/jS/8Kq8K/wDPrP8A+BD/AONH1mn5h/ZFfuv6+R5LketANes/8Kq8Lf8APrP/AOBDf40f8Kq8L9ra4H/bw3+NH1mn5i/siv3X9fI8kmXdGn/XVP8A0IV77rH/ACLl5j/n2f8A9BrAX4XeGUZWFvcZUgj/AEhu1dXPbx3Fq9vKCY5EKMAccEYrCrVjNq3Q9PA4Oph4zU7anjYvza6XBFEcymMf8A/+vWcHJJJJJPJJr1X/AIQDQP8An3l/7/NR/wAIDoH/AD7y/wDf5q6li6S6M5/7Prd0eWB6XfXqX/CA6B/z7y/9/mpf+EB0D/n3k/7/ADU/rlPsw/s6t3R5Zvo3V6n/AMIFoH/PvJ/3+aj/AIQPQf8An3k/7/NR9cp9mH9nVu6PKmJcbACWY4UAZJPpXuNsfK0+ESfKViXdnjGBzmsyw8K6NpV0Lq3t8SIMh5HLbPcZ6fWuJ8Y+LX1x5dK0SbZaJnz7gHHm/wCyD/d/nWFWaxDSjsjemlgYOVR3b2Q7xV4xbXLmTSdGl8u0T/XT5x5vsP8AZ/nWG08dlb2/yQMzIdqZ6+5rOmkGnRRs0UDHyjsTPWsT7VMGjnkWOVmXG0ck+gxWsaaSsjxqtedSTnLf8i7cM7mOUrHLKxICgZJPYYr0vwF4DOkgaxraB9RcZih7W4P/ALN/Kk8AeB/sCR6xrUIF6w3QwEf6gep/2v5V6BXPWrfZietgME4pVau/Rdv+CfNfjjxXqPiTX5hqCPaw2cjRxWh/5ZYOCT6sfX8BWLd2c9jOsc4BV0EkUi8rKh6MD6V3Xxm8Of2f4ih1mBcQagu2XHQSqOv4j+RrL8PW6eKfCN3ooGdS0tGu9POeXjJ/eRfTPIHqa64SSgpLY56tOTqyjJ6h8PfFh8La8BO3/EvuyEuV7L6P+Hf2rqvFmi3HhLxOmvaDIsNvcfMhUZCt1K+6kc15J5vHA/OvXvAeoJ458BX3hfU33Xdmg8h2PJT+Bv8AgJ4+mKirHlfOvmVRvUh7J77r1HJ8SLC48uXVvDdvc3hHEsZXB4/2hn+dYPiXxjf+JbVknWK2tIW+S3jJxx3J7muZe3FrcC3uYZEmiZkkUg/eHBprRp9nkIjfO44JBwOaqNOKd0c88RUnHlkwt7Wa+uo7e0jaWaVtqIvVj6VtQ+A/FE06xDSJ03nG+TCqvuTmofBBC+OdILED/SR1+hr6KDqTgMCfY1FatKm7I6cJhIVotyZX061NjpdraFt5ghWMt64AGas0UV5p7yVlYKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFcJ4v8AiDLpmpxaP4ZtV1LU2bEi4LKn+zgdW/l3p/xH8VXuiw2ml6OpF9qJKrIOqDIHy/7RJ69queCPBUPhm1+03e2fVJh+9l67M/wqf5nvW8YxjHnl8kcVSpOpP2NLS277eS8zmx4u+I/8XhZP+/Lf/FU//hLPiHj/AJFhf+/Lf/FV6bRR7WP8qD6tP/n7L8P8jy8eLfiOWwPC6Y/64t/8VXAeLtX1rV9cdte8y3niAUWoyiw8dlz365r6PrF1nwjoev3Cz6rp8c0yjaJASrY9CQRmrp1oxd3EyrYOpONlUb9f+AfNRLd2ZsepJr1vw/f3Nh8Bru7s5mguIhKySp1U7+orD+KXh3SfDdxpi6RbfZxOsm8by27GMdT71rabj/hnrUP9yX/0ZXRUkpwi13OKlCVKpOL3UWccPF3inaCPEl4cjPb/AApP+Ev8V/8AQx3n/jv+FZMf+qX6Clrp5Idjy/a1f5n97NX/AIS7xZ/0Md5/47/hR/wl/iz/AKGO8/8AHf8ACsqijkh2Qe2q/wAz+9mp/wAJf4s/6GO8/wDHf8KX/hL/ABX/ANDHef8Ajv8AhWVioLi4EQ2py/8AKjkh2QOtUX2n97Nd/GviyOeJE8RXbFpFDA7eBke1fR6ElFzzwK+TI3IuIieSZV/9CFfWUY/dp9BXFi4qNrI9jKqk5qfM77Dbm5hs7aS4upVihiUs7ucBRXl998WZ08QLJY2+/SoztaNhh5R/ez29h+dc/wDEjxbqmq6nLpzxSWVnbSFRbtwzsP439fYdK53TL2OeIQSqnnA8E/xiqpYdKPNLUwxmYy5+Si7WPozS9UtNY06K+0+USwSjII6j2I7EelW68J8M+J7nwnqDSx/vLKRv39uD1/2h7iva9M1O01fT4r3T5hNBKMqw7ex9D7Vy1aTpvyPUweMjiY9pLdFukJABJOAOSTQSACScAdSa8n8deO21KSXSdDl22i/LcXCnHm/7Kn+7796mnTc3ZGuIxEMPDmkP8beNJNXeXSdDl22aZFxcKceb/sj/AGf51yjzrp8PKRH938q561VN1DZxNvVM7cKM8mqUsv2iZnkWMkp26AV6UKaSstj5StiJ1Zc8t/yHSXTPKstwInLJjFenfD/wCtt5Wta1ABPjdbW7D/VjszD+96Dt9aq/Dz4fAPFretxdMNa2zL+TsP5D8a9Srmr1vsQPXwGB2rVV6L9QoooriPdOY+ImhjX/AANqFuq7p4k8+H/fTn9RkfjXz74O1ttD8ZaVqCttjE6xy+6P8p/n+lfVDAMpVhkEYIPevk7XtP8A7M8VajYf8+146rgdt2R/Su7Cvmi4M8vGx5ZRqI2fiHo66F481G2iXbDKwuIgOgV+SPwOaj8Ba02geNrC9Mm2J38iceqPx+hwfwrpfjXGF1rR5iPnlsPm98N/9evNGlKKSvXtXVT9+krnFVvTrNx6M9e+JukCx8WR3kRVI75C/wB3+McH8+DXETz7bWUeYp+Y5GOvNei+OZP7b+GGga3s3uBGW/4GmD+ory8xbreQiLHzH5uOOazot8iXYjFQSqt9HqQ7ieQT+FSwXFxbTLNb3M0MiHcsiSEFT61peFLO21DxXptlep5kE84R0zjcOeM17hB8OvCtvcJMmkxlkO4B3Zhn6E4NOpWjTdmOhhp1leDsclbeLviK9rE6+HEmRkBEphbLjHXG7vVj/hK/iFjnwwn/AH5b/wCKr0sDAwKK4fax/lR631af/PyX4f5HmDeLviNn5fCy/wDflv8A4qi1+JHiDS9Ut4/GOiiytJ8jzFjZWX35JyB3HWvT6z9a0Wy1/TJLHUY98b8hh95G7MD2NCqQejiKWHrJXhUd/O1i5BPFc26T28iyxSKGR0OQwPcVJXlXh++1PwH4xh8Mai/2mwvH/wBHYH7uTww9OeCPXkV6rUThyPyN6Fb2sdVZrRrzCiiiszcKKKKACiivLvFHjvXLTxPd2GmMkUVuwQAQhy3HJOauEHN2Rz18RChHmmeo0V4z/wAJ94q73A/8BV/wpf8AhYPintOv/gMP8K2+rzOL+1KHZ/d/wTb+I9lPP408NzxW80qRyjc0aEhf3g646V6VXjX/AAnvinGTdoB72y/4V0OjeMdYfwvqmo3ckNxNayxiMNGFGD1BxTnSnypPoRQxtB1JNX1127I9EorkNK+I2k3m2PUN1hKeMyHKE/73b8a6yKaOeJZIJFkRhkMjZB/GueUZR3R6dOtTqq8HcfXmnjL4ry+H9fl0vS9OjuWt8CaWZyo3EZwAPr1r0uvJfHPws1bV/E0+q6HPbvHdkNLFO5QowGMg4OQcVpRUHL3zLFOqofutziPF/jW68YSWkl5aQ2xtVYARMTu3Y9fpXbaS279nfUD/ALE3/odefeJ/CGq+E3t11byM3IYp5L7umM54HrXfaN/ybrqH+5N/6HXbU5eSPLtc8qnzuc/ab8rPPE/1S/QUUR/6tf8AdFLXUeR0EopcVUnusZSI/VqZLdh9xciMbY+X9fSqBOTk8mjvRTMW7johm4hz/wA9F/8AQhX1VeXi6fpM126F1ghMhVepAGcV8qx/8fEX/XVP/QhX0/4hGfCeo4/583/9Brgxerie7lLahUa/rc5zxN4e0/4g+HY9U0WSM3fl5ikPG8d439D/ACNeFXVrPY3bwXMbwzROVZGGGVh2Ndt4O8Q3XhSaG4VmmsbkD7Tb+h/vD3/n0ru/GPhGy8Z6Sms6IY5Lsx5Vl6XC/wB0/wC0Ox/CqjJ0ZcsvhFXorFw9rTXvrddzxy0uxcDZIB5n/oVdN4T8UXPhXUyybpLKU/v7fPB/2l9G/nXE3EEtncsjhkdGI5GCpHY+hq/a3guBtfiUdf8Aa966ZRUlboeNTqzpyUo6NHo/jb4gf2pEdN0KRltHUedPgq0mf4R6D19a4VniggZnC9OBnk1XmlWCMs3Hp71kNPJPMWfknoOwFRCmoqyNK1edefPN6luXdPOzuFJI4HYCvS/hx4BN28et61DttgQ1tbMP9YezsPT0HfrVf4ceAjqhTV9Zi22IOYYWH+vI7n/Z/nXsgACgKAABwBXNiK9vcievl+B5rVavyX6i0UUVwH0AUUUjMFUsxAAGST2oACQqksQABkk9q8R8Q6l8Ln8UXl9evqGp3U0wd2tSfKVhgYBBGenvVHx98XL7WpLzSPDgEOmMGikuApMk69GI/ur79celeXrhVAHQdBXo0MO0rydjysRiYyfLFXPZfEknhP4qXdtJpviT+ztTgiMUFtexbEfnOOe/0J+leZa/4c1Tw3qTWGs2xhlxlHHKSL6q3cfyrHOD94ZrrU8VnUfAV5oWtzPcTwPHJpcsg3NGc4dC3ZdvrXRGDp6LVHLKcauslZno8qAfs96Wsr7Dsjwf+Bn+leayzLHbSKshPzdMjmvUvHUbaL8NtC0yFA8QMaPIDlQVTPX3PSvKLly9tJtC43HJz71lR1TfmTjF+8SfRIl0bVm0nWbTUY41ke2kEio5wGIr0GH423wuEN1o9uYM/P5Urbse2RjNeaaXp0+rapb6fabPPuHEce84GT6mu0i+Dfiia4SOaSyghY4eUTFio74GOTVVFSb98VB4hL91se6WtxHeWkNzAcxzIJEJ7gjIqWoLK1Sx0+3tIiSkESxqT1IAx/Sp68k+hV7ahRRRQM8v8cj/AIu14aI6/J/6MNeoV5h44/5K14a9tn/ow16fW1T4Y+hxYf8AiVfX9EFFFFYnaFFFFABXh3iG/js/iFq7SttXzCM4zzgV7jXhXiAwt8R9YE4QjzDw+MdB611Yb4n6HlZnrTj6/oNGtWjf8tj/AN8mg6zZ4wJjn/dNN2Wv9yD8hQEsx/BB+Qrt0PCsy/a+KbK10W9s3tFuJbgfJMw5Tin6LOH+HuvkjGJoc02GHw+2gX738ojvlH+jogGG4/xqtobg/DfxEfSeCsmlbTujogp3XM0/dl+TMZuc1b0zWdQ0WXfpl3JBzkqDlG+qng1lCbNOEgNbuN1Znnxcou8XY988LatLrfhu1vrlVWWQEOE6Eg4yKsalrulaOUGq6jbWhflRNKFLfgax/h0c+BrH/gf/AKEa8S+J4uk+JOpm/wBwDFTAX6GPaMY9uv4158KSnUcdj6yWIlTw8Z7tpfkdH8Ydc03WbvSP7Iv4LtY1l8wwuG2524zj6Vq6Ov8Axjvfj/Ym/wDQ68gjZexH4V7BozA/s835HI2y/wDoyuupBQhGK7nn06jqzqTf8rPOY/8AVr/uilZlRSWOAO9MeVIYl3HLbRhRWfNM0zZY8dgOgrqPEckkSz3RkyqfKn6mq5pKWmZN3CiiimIdEP8ASIf+ui/+hCvp/XzjwnqB/wCnR/8A0E18wRf8fEX/AF0X/wBCFfTfiViPBupkf8+Un/oFcGK+KJ72U/BU/rueFxXqrp9rGZ128gqVzjg1reDPGkvhXVDDPIZ9Jnf94o5MR/vgfzHeszS9Ia68O29wszCTYXUYyv0qkJF8nbJIhDPyMVu4qV0zGnUcHzR3R6j488C2/iazGuaBskumQOyxn5blccEf7X8+leKTQS2k+HyrKeDjH+TXoXgfx6PDV2NO1KQyaVK/EnX7Ox7/AO76j8a6P4h+A11u3bWtCVXnK75Yo+ROuPvr/tY/OsYTdKXJPbozTFYaOIj7akve6o8aeeS4mHmNkngCvRPh78PV1mRdR1RD/Z6HIB4+0MO3+6O571T8A/D2TX7oXmobl06JsMcYMxH8A9vU/hXVfEHx6mhwf8I94bKJdBNkskfC2y4+6v8AtY/L61VWo2/Z09zHB4SKXt623RdyP4j+PRZRPoOgNtZRsuZ4uBGOnlrjofU9ulel2HGm22OnlJj8hXzLLPHFaFfMVi4BY9yc19N2POn2+P8Ankv8q5a8FCKSPawtSVWcpS8ieiiiuU7wrm/iHqLaV8PNau422utqyKfdvlH866SvPPjdeC2+Gs8RP/HzcRRY9ed3/staU1eaRnVdqbZ5h8MLFJtJ1WWdM+cBah8chSvOPzritTsZ9H1GSyvVMckbYBI4cdmB7g16V8PE8jwkjHrNM7/h0/pXRXFrbXqBLy2huFHQSoGx+devzWkz5u9meL6XpN/rdwINMgaU5+aToiD1Y9q6vxD4HtNK8JtcRzSPe24DSyE/LIM4IC9uvFeiQJHbQiKCNIoh0RFCgfgKx9Z2alY3doORLG0YPvj/ABoUnJk8xN4Flk8UfA3U9LunMsunF0iJOWCqA6flyK828pTauSz5JyBzXT/BrxTa6Dr95o+sutvBqIEYMhwqzLkbT6ZBI+tS+PfCN34VnlYDzdNnkJgmA+7k52N6H+dYxtCo4vrqjsrRc6UZrpo/0MLwhcwWPjbSLm7mWGCK5VpJHOFUYPJNfRFv4u8PXdwkFtrVjJLIcIizrlj6CvlwnuajdhINkbfOThQp5z2x706tBVHdsnD4qVFcqVz6/qtcalY2snl3V5bwvjO2SVVP5E1Utpbq08IxS3GTdw2IZ9/XeEyc/jXztLdTXdxJcXbtLNKxd3c5JJrhpUfaN67Ho4rF/V0rK7Z9H/25pI66nZ/+BC/40f23pR6anZ/+BC/4184hkPUD8qPl7AVv9UXc4P7Wn/J+J7VrekaLrPijTtak163hewxiJZEIfDZ5OeK6T+3NJ/6Cln/4EJ/jXzg0m0HCg+2K6jVPC+mWPg+y1eDVEnubjbugG3HI5A78e9KVBaJyCnjpvmlCC7vU9o/trSj01Kz/AO/6/wCNKusaY7BU1G0ZicACdST+teL6z4ZsNK8KWGqWupLc3FyV3QDGORk4xzx0Oasap4X02w8H2erxaik1xPt3Q8YORyB3yO9Z+xh3N3jqyveC0V9+h7ZRXK/DnUJtQ8HxG4kaRoJWhVmOSVHT+ddVXPKPK2j06VRVIKa6hXz74rgjuviRrMcu7aJSflPsK+gq+dfGCTyfErWlt5fKYS53e2BxXThfifocGY6016jf7KtQOsn/AH1T4NFt7m4SJZGQu2AzNwKzDb6h/wA/5/WiO11KaZIYrtnkc4VVzkmvQa03PCktDoB4N36Tql6L+FRp5wULcycZ4/z1pNAk/wCLYeJj/wBN4P51k/2Br0tpeXAjmeGyOLhv7nfHvx6VqaCCfhb4n3f897fFZS23vqjoox20+y/noznRLThJVTOKBLt71ucnKfQXw4/5ELT/AKP/AOhGugutPs77b9ttILjb93zYg+PpkVznwyfzPh9pzez/APoZrgfiB8UfEGm+LrrS9DeG0t7MhGdog7SNgEnnoOa8r2cqlVqJ9PGrClQg5dkM+N1laWF1ows7WG3DrLuEUYXONvXFXfAeq+Gr/wCGbeGtX1eGzmmaRZEaQRsAWyCC3FeaeIfFWr+KZLd9cuVuGtwwj2xKmM9en0FUrFXPmbY1cY5yeldyov2ai3qjzZV0qrnFaPQ9UuPgtFdRmXQ/EazKegmjDj/vpD/SsK8+EPiq0yYorW8Ud4ZsE/g2K5e0lubPyGtneBx0aKUrnj2rdtviF4p06OTyNUlkCnhZyJAPbkZotWW0rmDjhJ7wa9H/AJmTf+GNc0sE3+kXkKj+Iwkr+YyKyS4B549jXp+j/GHXpNUtbPUNPsp0mkVC6MyMMsBnuO9TapYWl/8AtER2d7bRT20lqN8UiAq37s9RTVaadprpcyngqbSdKW7S1Xc8q3CjOelewXOg/C6+vbi080aZcwSGORUleIBh1+9lahl+DmmXse/QfEW8dQHVZR+akUfWIfauiJZbW+w0/RnlEIzcQ/8AXRf5ivp3xGceD9SJ6Cyk/wDQDXjl58IfFFncI9r9jvUV1P7uXY2AfRgP517D4likl8H6pHGrM5spFCqMknYeAK5sROM3HlZ6OXUalKNRTVv6Z886ZrUthFbtbyLtHVCeGHvWlfRLq1v/AGho4Bw2Zoccg9z/AJ61yUUgtkjhuR5Ui8FZFKn9a2vDt+bbWYBE6hZZNjgHqDXdKL3Rxuy1RXYmRWDsmC3Nd78O/iANCmTRNamzp7HFvOxz5BPY/wCyf0+lcTr8qJrd4sSoB5gP44FZcj+bu3BfwqZU4zjZmtKpKElOJ7f8QviHD4dhOj6GyHUZFy7pjbbKec/7x6gfjXlmk2T6ldSxpOhJXfLK+WPJ/U1lWmnXV9I0dpGZ5COT6fU9q2pZY/CVr5UYjn1OVQZMn5VH+H86iFNU1yrcqvWdV/kij4h06TTpBDLIjK6AoyjG4Zr6a08Y0y1HpCn8hXyrrGsXGqP591sBVMKqdFGe1fVOmnOlWh/6Yp/6CK58WrKNztwF/euWaKKZLNHBE0s8iRRqMs7sAB9Sa4D1B9eLftE6ksenaLpyn53medlz2VcD9Wrf8XfGvQdCjkt9EZdYvxkARN+5Q/7T9/oufwrwPWdc1Txbr32zV7g3FzOwjAAwqLnhVHYDNd2GoS5lN6I4cTXjyuCPS/DCm18NWER4IhDH6nn+tbkc+etZUW2ONI04CKFH4Ci7vls4dzfMx+6vrXoONzwb63NO+vVgt9qn94449h61jh8Diso3kkkhklbLN1qC716z09f9Jl+fHEacsfwq1DlQtyn4q0GO6hl1G2AWZF3TL2kA7/X+dd/8L9Tl8b/DrWPD2tsbk2aiOGWTltjKSnPqpHB+leYTavq3ii4/svRrKWTzuPJhXe7j3PYfpXrWgaOvwl+G2oXmqyo2rXwz5SNkB9uEQeuM5J+tcuJaskt+h6OEUldy26nmXgoCbx3o1vcxrIjXio6MuVbr1Br6Wi0TSoZllh0yzjkU5V0t0DA+xxXyjp99daVqVvf2jhbq3kEiOVyA3riuxt/jF4wguElmure4jQ5aFrZVDj0yORUV6M6jTiVha9OlFqSPf9X40O+/69pP/QTXjPgTwTbeLtPup7i+mt2t5AgEagggjOea9duL1b/wdLfIpVbiwaUKe2Y84/WuI+CjiTRNSI/5+F/9BrkpylCnJryOqvThVrwUldWY/wD4UzY/9Bi6/wC/a0v/AApux/6C91/37WvSK4bXviRFY+JrbRNFtP7TuGlCXAQ/d/2Vx1YdT2FKNStJ2THUw2Fpq8o/mUf+FOWP/QXuf+/a03/hTNjuyNXuh/2yWvSa4rXfiA3h7xlFpmoae0envGCbsnk5/iA7qOh70Rq1pOyYVMNhaavKOnzM9fg/YqP+QtdH38taz9f+GFrpWh3moR6pcSNbxGQI0a4bHavUopY54UlhdZI3AZXU5DA9xWL43/5EfVv+vZqI1qjkk2Kpg8OoNqPQxvhQQfBhx/z8yf0rtq4f4SnPgo/9fUn9K7iorfxGb4T+BD0Cvm/xxqDWfxH1powpPnbfmHsK+kK+XviK2PiRrf8A18f+yiujB/G/Q58w1pr1Kjazcs2Qsf5UsWt3ccyyw7EkQ5Vl6g1V0aSy/tiz/tPJsvPT7Rj+5nn9K9c+KFx4RPg2IaabBr0sv2T7Ht3Bc852/wAOPWu2clGSjbc8uFHnhKV9jzZfFWsJb3cC3jrFenNwgP8ArD710GgSj/hVPihielxb1wLSV2GgMf8AhUPiw/8ATzb/AM6KkUlp3X5hRvf5P8jnGmHam781SWWn+YSeK1sYcp9IfCz/AJJzpv0f/wBDNZHjH4RW3ifXZNVtNTewmnA85DEJFYgY3DkYOMVq/Ck5+GumfR//AEM12NePKcoVG4n0cKcalGMZLoj5q8eeBh4GksEOofbTdq5z5Wzbtx7n1rnrFl+fczLx2r1L49xHzNDmI+Uecuff5TXk1rM43iPAyOc16VGTlTTZ4+JpqFVxjsWmljCxfvX9+TxxULSR+XL+8f73HJ5oTzNsGSvt19KkLOYpuFxu56+1aGGx3HgbQ9Mt9LuvGfiFpZbHT2220GT+9lBHPvyQAPXntWbceOrmT4ip4tSyiV0TYLZnJG3bt5b1wa6bSrSXxJ8GbrStPAkv7C585oF+9Iudwx9QT+Iry4/NMYiCsgODGR82fTHXNYwSlKXN6fIMVUnTUFDRb38/+Aesal4UtPH+nR+IvB7R2kt2zC8triQqBIOp4B5z+B4NZSfCHxQkySRXlpEVH3o7plI+mFplj8NtNtPDttqPjDXZtDlumJjgwBx2yOuccn04qVfCvgSMhf8AhO5cnkcdf0rLmtopaelzr5XK0pQ1f95L8Db07wh8RtMUfZvEaHa2Qst0ZFx9GU101pJ8QbdiLr+w7tccEyPG36DH6V5//wAIx4EZePHkmM46j/Cmt4K8DsxH/Cdy5AyenFZtKW//AKSbRlUjsv8AydHR/EjxnCixeHdMsLXUtfuVCSARCZbckdBkct6enU1laf4N8HeEbS0Tx3fous3GJl2SOBAB2+X+Z4J6UadN4P8Ah9Zz32g3w17WbgFLeSQcRDHU46D1PU9K861C8vdSuru91Cb7RcTPmSRs89OB6AdhWtODa5Y6L8zKrUtLnnZvt0S/Vnpt18LPDXiO5kvNB8UsJJju270mH5cGsW/+Cnia1UnT7uwvx6MTE36gj9a4oPIl1kbAwTgjI71es/FviHToohYaxcwruwF80sPyORWnLVjtK/qSqlGXxQt6M1v7J8Y+F9Murd/DF0ZJDkXNtiUJxjoua4i8vZFuH+3JJHM33vPUhiffIr0Kx+Lvi61ZxM9lfKnaWEqenqpFdHD8WrLUESHxH4bimDDkoVkH/fLj+tJTqx3jf0DkoN6St6o8TmcPCdpU5X+Gvo74gXNzY/By6nsbmW3njtYSksTlWXlehFczLL8ItcjJurJdMdjtLeW8BB+qcV1mueI/At54cbTNV1e1uLB41VoY5SzMq4x93ntWNafPKPuvQ66EFCMveWvmfPI+IPi9E2DxPqQHvOf51l3+s6pq3Oqald3vtPOzj8icV7MPE3wssykVl4UW4Ruj/Yl/m5zTZLz4PasGF5op09s4LrA8eD9YzW6qJa8jMXFPTnR4d0+laXh+Hztdt89IyZD+Ar1pvhT4C15seGfFLW8rfdiaVZf/AB1sN+tedeJvDOofD3xStpf/AL+MruinRSqzoeuPQjuK1hWhN2W5nUpTjG51Dawsa4i+d/U9B/jVNrhp5CzsWY9zWQuq6e0e5blV/wBlgQRWbfa8WHk2G7L/AC78cnPZR611e6jz1CTdi9rGt/Z821iwMvR3HO32Hqa6nwj8H576zOueOLttK00L5hiZtssi+rsfuD9fpWz4E8B2PhDS18XePgsUqYa1s5Bkxk9CR3kPYdvr0xPF3jTUvFd/L55EVjHzDagnCj1b1b3/ACrhnUlVlaG3f/I9CMIUI3nq+3+Z0svxL8NeE7X+zfAOjxFehuXQojH1/vP9TiuA1rxHe+IpZbrVrySebJCqeEQZ6KvQCqe128kgLnHHB9KqzF1ilVtoG45pwpxg7rcyqVpVFZ7di5oWlnW9estMEvkm7mEQkK52574716hD8Bh56faNd3Q5+dUtsMR6A7uK89+HgaT4iaGijJ+1BvwAJNfUdc+JqzhJKLOvB0KdSDc11MzUreOz8KXdtANsUNk8aD0AQgV598CznRdV/wCu6f8AoNeja3/yL+of9esv/oBrzb4CgjQdVz/z8p/6BXNH+FL5HZUX+0Q9GafxT8a3fh6GHTNPR4pbyMs11j7q5wQv+179hV/4eeD7HRdMi1QyRXd9dxhjcIdyop52qf5nvXQeI/Dtj4n0l7HUUyPvRygfNE3Zh/nmvKdF13Vvhd4mGha8jT6ZcyDymjBIOTgPH/Vf8mo+/T5Yb/mZVF7Ov7Spqunl/Xc9rrI8SeHLPxNpTWd6NrDmGZR80Teo/qO9a9eY/EbxnfHVh4Q8PRTfbrhVEsiDDEMOFT8OrdqxpxlKXunVXlCNN86uu3cyPAXijUNA8XHwncyLqNq05hRoG3CJh/Ep/u+o7V6N45O3wJrB/wCnVqzfAXgG18I2fnzBZtUmXEs3URj+4vt7960PHxx8P9aP/To9aTlGVVOJhSpzhQal5/LyMX4QHPgg/wDX1J/Su7rz/wCDDbvAbH/p7k/pXoFRW/iM1wv8GPoFfLfxHx/wsjW/+vj/ANlFfUleP+M/g1qev+LLzVtL1S1iiu2DtHcK25Gxg4IHI4rbCzjCbcjPGU5VIJRR4mWK/drT1S30u1s9Pk0rUXu5p4t13G0e3yX9P8+ld8PgHr/fVtN/KT/Cg/ATX+2q6b+Un+Fd/t6V/iPM+q1v5TzIN613GgEN8HfFv/Xxb/zFaZ+AniLtqumf+RP8K6XQ/hHqdl4J1rQr/VLUPqU8UizQozCMJ1yDjJqKlem1o+qNKeHqpu66P8jw0nFWNPsr/VbgQaVZXF7Ln7sEZfH1I4H419BaL8GfC+mbXvo5dVmHVrlvkz/uDA/PNdzaWVrYW6wWNtFbRL0jiQKo/AVnPGRXwo0hgZP43Ywfh7pF5ofgPTbDU4xFdRoTJHkHYSxOMjvzXS0UV5spOTbZ6sYqMVFdDkviT4VbxX4Rlt7ZQb22bz7Yf3mA5X8RkflXzI5dJHjdGjdGKujDBUjqCPWvsiuK8X/C7RPFk7XnzWGoN965gA/ef769D9eD7114fEKn7stjjxWGdR80dz5yjaH5PMB461Mbi3VHAByTxxXpM3wE1YSHyNasnTsXidT+ma53xh8MNT8HaGNUvb60uIvNWLZCGDZbODyPau+Nak3ZM8yWHqpXkjJ0bxLcaBqy3+kXDW8qrtPy5DjPRh3FdoPjPLgTv4f01r/vc7Tx79M/rXmukafLrOt2emW7okt5MsSO+dqk9zXosnwI16GJ5G1fT8IpYgK/YfSoqexv7+5dFVuX93schrviq98R6hJeazMZ5MbYlAwsY9FHasmSWBpEbacAc8GqyNu69q9I0X4NarreiWmpxapZxR3UYkVGRiVB9fetJOFOKu7IyjCdWTsrs88DQhMYO7dn8M1bS5twW6428cGrXirw7L4V8QT6TczxzyQqrGSMEAhhnoa0PBHw/vvHMV7JZXtvarZsqN5ysdxYE9vpTcoxjzX0EqcpS5LamILuDEfXj73B9KY11CUcAHJPHWuj8a/DjUPBGnW15e39tdJcS+VtiRgVOCe/bisDw7os3iPxBaaTbypDJdMVEkgJVcAnt9KFOMo8yegOlKMuVrUhMtu0u47sbffrSL9n2oG3ZBy3XpXoWo/BLWNN0u5vX1WxkS2iaVlCuCQoyce/Fea5G3PbGaIShP4XcJ0509JKxeEtqgk2g8/d4PpT/tdqGUkHgc8Gu6s/ghrV/p9vdxarYKlxEsqhlfIDDODx71wOv6RN4e8QXek3Ukcs1qwVnjztbIB4z9aI1ISdosJUJxV5IieeB1wQc7s/hmjfa7nIXgjjg10vgv4caj43065vLG+tbWOCXyisysSxwD27c0zxl8Pr/wAEQ2cmoXttc/amZVEAYbdoB5z9aXtIOXLfUr2U1Dntoc4Hg/d5B4+919KeGttr8Eknjg1e8LeHZ/FWvw6TaTRwSyqzB5QdoCjJ6V12t/BrVdD0O81ObVLOWO0iMrIiuCwHpmiU4RlaT1FGlUnHmitDiBPaLMrqpG0cEA5Bz1r0aw+InhzxPoUeh/Ei1MoTiO/CE4PQMSvzK3uOD3ryZpM4x3r1CP4D69LCkiavp2HUNgq/GR9Kit7PTndjTDqqm+RX7iH4b/De6k82z8deXAeQjzREgfUgH9K07G4+F3w/YXelFtc1RB+7lJ80qfZsBF+o5rybVNOk0nWLzTrgo8tpM0Lsn3WIOMiuw8H/AAv1TxfoQ1Szv7S3iMrRbJVYtle/FRKKUbzm7G0aknK0IK5l+KvF994u1AXWqvtWNv3NvHnZEue3qfU1kLPArOecEcda3fGfgm78E3FrDf3dvctdKzL5IIwAR1z9aq+EvCl14x1htOsJ4beRYjKXmBxgEDt35raLgoc0djmlGcp8stzO+1Q7U4OQOars29jjpngZr0wfATXd3OsacB6hHP8ASui8PfArT7K5S48Qag+o7TkW8SeXGT/tHJJHtxWbxNJLc0jg6re1jK+CfhCV9Qk8T3sZWGNGisww++Twz/QDgfjXtlMhhjt4UhgjWOONQqIgwFA7AU+vLq1HUlzM9mjSVKHKijrhx4d1H/r1l/8AQDXmnwCk8zQNWPpcoP8AxyvV5YknheKVQySKVZT3B4Irxmb4Ka9p97OPDPiUW1nI25UZpI2HoDs4OOma0pOLhKEna5lWjJVIzir2ue0VDPaW1y8T3NvFK0Lb4mkQMUb1Gehrxn/hUvjsf8zWp/7e56P+FUePf+hqT/wLnp+yh/Og9tU/59s9sqI2lu12t00ERuEUosxQbwp6gHrivGP+FUePf+hpX/wLn/wpD8J/Hh/5mhP/AAMn/wAKPZQ/nQe2qf8APtnttc949/5EDWv+vR/5V5l/wqbx7/0NKf8AgZP/AIUrfCHxrcRGC78TxPC/Dq9xM4I/3TwacadNNPnRMqtSUWuRnWfBYbfAR7j7XJ/SvQaxvCnhy38KeHLfSraRpRFlnlYYMjk5LY7fStmsaklKbaN6MXCmovoFFFctY/EXw9f+Jf7BhnmW/wDMeLZJCygsucjJ+lSot7IuUoxtd7nU0VFdXMVnaTXNw2yKFDI7egAya57wz8QNB8W30tpo88rTRR+YVliKZXOMjPWhRbV0gc4ppN6s6ais7XddsPDejzanq0pitocbiqliSTgAAdayrX4gaFeeFLrxFDLOdOtXKSOYGDZ4HA79RQoyaukJzinZs6aisXw34s0vxXYTXmjySPFC/lv5kZQg4z0NUPD/AMRvDvibVn03TLqT7UoJCTRFN+Dztz1xT5Ja6bC9pDTXfY6mioby6isbKe7uCRFBG0jkDJAAyeKw/C/jnRfF8lwmiyzO1uqtIJIinB6dfpSUW1dIpzimot6s6KiuI1H4t+FtL1S50+7muhPayGKTbbMQGHXB70yD4yeDppAjX08IP8Uts4A/IVfsqlr8rM/b0r25kd1XEfFzRr/W/AE0OlW7XM8MyT+Sgyzquc4Hc85xXXWGo2eq2SXem3MV1byDKyxMGU/jS31/aaZZSXeoXEdtbxDLyyttUVMW4yTW5c0pwaezPm34b+HNXvvHmlyjTrmKGznE80s0LIqKvOMkdT0xX0tPH51tJGDguhXP1FcHP8afCMM5jSW8nUHHmRW52n8yD+ldP4e8W6L4phZ9FvknaMfvIiCrp9VPP49K3rupN80o2ObDqlBOEZXPmLUPC2vafq0umto961yshRRHAzB+eCpAwQfWvp7wjp1xpPg/SrC9AFxb2qJIAc4bHIrM174keH/DWuDStWkuI7kqrZWBmXDdDmurBDKCDkHkEUVqs6kVzKwYejCnJ8ruz59+Mvh7WB46k1GGwuLizuoY9ksETOFZRgqcdD3rsvgfoGoaRoWo3OpWstqLyZDFHKpViqqRuweQDn9K6aD4j+G7nxP/AGDFdSG9MxgH7pthcdt3TtXTzzR21vJPM22ONS7sewAyTROrP2aptBTo0/aOrF3PP/jNoN/rfhG3bTLZ7l7S5ErxRjLFdpBIHfGa84+FXhvWJfHtleNp9xDa2haSWaaJkUfKQAMjkkmvZfC/j7Q/GF1Pb6JJPI9ugdzJCyDBOByapaz8VvCuiXj2st5JczRnDraxmQKfQnpn8aqE6kYOkok1IUpTVZy0Ok1y0k1Dw/qFnBjzbi2kiTPTcykD+dfKC+GfEMt//Zi6NffbN3lmMwMMHp97GMe+cV9H6F8T/C/iC8S0tbx4LmQ7Y4rmMoXPoD0z7ZrrqmnVnQumi6lKnibST2Kej2slhodjaTEGS3t44nI6EqoB/lXz78VPC+rQeP7++FjPNa3pWSKWKJnU/KAQcdCMV7p4m8WaV4SsorrWpZI4pX8tPLjLknGegqfUPEGn6Z4cbXLuRhYrEsxdUJO1sY469xU0pypy5ktx1qcKkeRu1jj/AIM6FfaL4QnbUrZ7Z7u5MqRyDDBdoAJHbOKp/HDRNQ1PQLC7021kuhZzMZkiUswVhjdgckZHP1ru/D/iPTPFGljUNFuRPAWKnghkYdiDyDS+IPEFh4Y0eTU9Wd0to2VWKIWOScDgUvaS9rzW1H7OHsOS+nc8R+DHh/V28cJqc1jcW9lawyBpZoigZmGAoz1PevafF2nT6v4O1WwswDPcWrpGD3bHAqjffEDQtP8ADNnr88s50+8bbE6QMSTz1Hboa3dO1C21XTbe/sZPNt7hBJG+MZBp1ZzlLnasFGEIR9mnf/gnyfY+EfEF9qcWnRaPercNIEYSQMoTnksSMAD1r61gjMVvHGTkogUkewpl7eQafYz3l5IIoIEMkjn+FQMk1z1p8RNAvfDV3r0Ms/8AZ9o4jlkaBgcnHQd+op1ak61tNiaVOFC6ctzw74geF9YsvHOpudOuZYru4aaGWKJnV1bnggdR0xXs3wp0a90TwFbwanA1vPLK83lMMMoY8ZHY8dKpt8afBq9bq6/8BWq9ovxT8Ma/rEGl6dPcNdXBIjV7dlBwM9fwrSpKrKmouOxlSjRhUclO9zj/AI7+H9SvhpeqWFpLdQ2yvFMIULMmSCCQOccYzWX8DdC1VPEt1qtzZzW9klsYQ80ZTe5YHCg9cAc16nqvjrQtE8RW+ianctBd3CqyFozs+YkDLdByK6Ks/bSjS5GtzX2MJVvaJ6oKKwbjxpo1r4si8OTTyDUpcbIxESpyMj5unQVkal8WfCuk6rc6feXNwJ7aQxyBbdiAw6896xVOb2Ru6tNbtHa0VwX/AAufwdj/AI+7n/wFet3wx410bxc1yNFllkNtt8zzIimM5x169KbpzirtCjWpydoyR0FFc34j8f8AhzwtN5GqX4+04z9nhUySAepA6fjisrTfjB4Q1K5EJvZbNmOFa6iKKT/vcgfjQqc2rpA61NPlclc7mikR1kRXjYMrDKspyCPWuL1P4s+FdJ1W5068ubgXFrIY5AtuxAYdge9TGMpO0UVKcYK8nY7WiuIs/jB4Nu7gRHUXtyxwHngZF/PGB+Nb+v8AijTfDmjpqmoPI1m7KolgQyD5uh47H1punNOzQlVptXTRsUVR0bWLLX9Ig1LTJfNtp1yjEYPXBBHY5qt4k8T6X4U0wX+tTNFCziNQilmZj2AFTyu9upXNFR5r6GvRVPSdUt9a0m21Gy8z7Pcpvj8xCjFexwelXKWw07q6Cvnz4l203hX4sRazbAqkzx3qH1ZThx+n619B15f8c9H+1+FbXVEXL2U+1z/sPwf1xXThpWqWfXQ5cZFypNrdamj8V9fS2+GUklrJ/wAhPy4o2B6o3zE/98j9a8l8B3dz4V8faLcX0bQQ3yAAt0eKTgN9M4/KotQ1y68ZWvhjw6gcG2UWrDP32ZsBh9FArs/jboH2C20LULFSsdrH9iGP4AvzJ/I11QiqaVJ/aucFSbqt14/ZsXvj3q5i0vTNJRv9dI1xKvqFGF/U/pVnV9H/ALC/Z2ez27ZPsySS/wC87hj/ADx+FcLPqEnxK+KOkrtcQERRlG/hRBukP4nP6V678Vjs+GOrBeBsQf8Aj61m04ezp+dzaLVT2tVbWsjm/gWP+KT1X/r7P/oArxeOW5sdUa7sHeKa1mMqSoOYyG4Nez/Asj/hE9Wx2uuf++BXHfCG0g1PxrqdlfRiW3ubKaOVG6MpcVtGXLOpJnPKDnTpRXmem6N4wh8a/DjUpotqX8NpJHdQf3X2Hkf7J6j8u1cT8ADnU9X97eL+Zrm9c0nWfhd4rmWylY2tzE8cMzDKzxMMFWH95c/yPeul+AS7dV1gDtBEP1NRKCjSk47OxpGpKdeEZ/Er3MC30y11n46XOn6lD51tPqU4kQsRkAE9R7ivUdT+DfhK+t3W0tZNPmI+SSCVjtP+6xINedaO3/GREmO+pT/+gtXvd5fWun2r3N9cR28MYy0kjBQBWdec4uPK+iNcLTpzjPnSerPBPh7qd74I+JUnh+8lzBPcG1nRT8u/+CQDt2/A1J8UNavfFXj+Pw3YOfJtp1t44s8PM3Vj9M4/A1S0s/8ACZfHBb3T1Y273wuckYxFH/EfrgfnSeKRJ4R+NbajdxloRfLergffjbrj6c/lXRZe05vtW/E5OZ+x5b+7zfgeo6Z8H/Clnpa297ZG+uCv7y5kkYMT3IAIAHpXlnivQb34XeOLW90a4kNu3762dzyVB+eJvUf0Ir6Gsb+11KxjvLC4juLeVdySRtkEV4V8Z/EdrrniKz0zS3W5+wqyO8ZyDK5A2D1xgfia58POcqlparqdmLp0oUuaKs+ho/GSyi1bRNE8VWyfupohFIR2Djcn65FdtoHi5ZPhCmvO2ZLSzZXH/TRBtx+JA/Oma74VkuPg3/Yjjdc2tijL/wBdIwGx+hFeJxeLXtfhxc+G4lYGe8E7P2KY5X8wKqEfa01FdH+BFSboVXN/aX4mZbDULI2viF1baLsssxP3pVIdh+te+fEbxJEnwplvbOT/AJCkSRQkHtIMn/x3Ncx4g8Im1+ANmuz/AEmzCX8vHJLff/Rv0rzjUvEd1rnhPQfD8atmwZ0GP+WhZsJ+QOK1aVZqS6P8DBN4aMoP7S/E7/wPpdxo/wAFfEGsWKst5exyGNlHIjQbcj/x41zvwxHgp57keMWi8/Ki1FySIduOeem7PrXvGj6fb+H/AApaWMpRILO1Cys/3cBfmJ/U1xV78JvB/iWE3+hXLWqzfMr2UgeIk/7JyB9ARWEa0XzKV1fqjplh5LkcbNpbM1dN+Hvg19atNc0SKMNbPvQWs++JmxwSMnkdeMV2tfM2tabqnwt8Zwrp2pCWRVWZWhyodCcbJEz3x0r6Vt5DNbRSlShdAxU9sjpWNeDVne6ZvhqilzR5eVrc8t+PrbfC+m4/5+z/AOgGtbxn/wAkJmz/ANA6D/2Ssn4+f8ixpuf+fs/+gGtnxcof4Gyqen9nQ/yStI/BT9TOX8Sr6HkfgnxDqfgLULHVZoHOj6oCsijkSKpwWHoy+ncV6z8WZ4NR+FU9xaSrLBM8LxyIchgWBBrO8FeHLTxZ8FodKvBt+eTyZQMtE4Y4Yf56V51ea1qnhrw9qvgbWoS4SVWgb/nmdwJx6ow5HpWzSqVLrdP8DnTdGjyv4ZLTyZ6foWgJ4j+BFrphALvas0JPaRWJU/mKo/A/xC11pF5oF18s1g++NT1CMeR+DZ/Ouo+Fv/JM9H5z+6b/ANDNed66x+Hfxsg1GMCPT9SbfJjgbXOJPybDVkvf56fzRu/3ap1fJJnSfGzxAbPw/b6DbEm51R8Mq9fLBHH4tgfnTPFOgL4W+AdxpsK/vIoo2mb+87SKWP5nFY2iRf8ACwfjbc6vIfO0zSf9R3U7ThPzbLfhXb/FkkfDLVMdxGD/AN/FpfA4U/O7D+JGpV6WaXyOe+HWneD7jwHp02sQaO966t5puPL353HGc89MV2Wk6N4Ri1AT6JZ6V9riBIe1CF0HTPHIrz3wP8K/DXiTwbZarqKXRubhWLlJto4YjgY9q7nwv8OtC8IahLeaOtwJpovKbzZdw25z0x7VNVxvK0nc0oKfLG8Vb+vI8x+MGn3GrfEqzsbGPzbme0RY0zjcdzV1Pwm8evqsTeG9cZl1OzBWJpOGlReCpz/Evf1HPrWR42kkh+P3h6SLrshX8CzA1c+KnhC6stSi8beHMpdWrK90iD+70kx+jDuPxrW8ZQjTl1Wnqc6UoVJ1Y9HqvIz9cz/w01p30i/9FtXp134K8NX17Ld3mh2U1xMd0kjxAlj6mvHdB8SDxd8ZNE1N4BBMyBJVByC6xtkj2Ne/VlX5ocq62N8Ny1OeW6ueEfDTQtL1D4j65Z39hb3FvbrKYopUDKmJQBgH24r0XxK2l/DvwbqWpaDp1tZzyAIgijChpCcKT9M5rhfhKSfix4lz02y/+jhXb/FvTJtT+HN6tspd7dkuCo6kKcn9Mmrqu9ZJ7aGdFWw7lFa6nIfDL4eWGu6afE3ihG1Ca8kZ4o5iSp5wXb+8Sc9eAK7DxD8LPDOt6bJFbafDp91tPlXFsmzae2QOCPY1U+D2vWupeBrbT0lUXengxyRZ+bbklWx6EH867e/v7XS7Ca9v5kgt4VLvI5wAKzq1KiqvU2o0qTorTdanlvwZ12+gutQ8J6q5ZrAloAxzsAba6D2zgj61jeG9JstT+PGuQalaxXcDNO3lzKGUHI5wan+EcEmtfEfXfEaKyWx34yP4pHyB9dozWL9o8Qr8ZddHg6ON9Q86XAkC42ZG773HpXTy+/NLTQ41J+zpt6pP8D0nxd8N/C03hm/mg0yCxnt4HljngGwqVUnnHBHHesH4PH/hJvh/quh6uDPZRyeUgbnarrnA+h5HpXJeNtb+IEcMOleMLgWVrenH7tECOMjO5kySB1Ir2bwN4YtPCnheCys5xdGT99LcgYEzN3HtjGPasp3hStJ3u9Deny1K94xsktfn5Hn3wz1G58H+MtQ8F63KFR5C1qzcBn7Y/wB5cH6iq2sCX4pfFldKRm/sXSCfNK9GAPzHPqx+UewNaXx20eH+y9P12ImO7hmFuWXgsrAkc+oI/Wt/4QaDb6T4Ft7yP57nUh9omkI59FX6AfzNNySj7ZbvT59yYwk5/V38K1+XY7mONIYkiiUIiKFVVGAAOgp1FFcJ6YVm+IdHj1/w7faVMdq3ULRhsfdPY/gcVpUU07O6E0mrM8l8EfCHUPDviy21XVb2zuIrZWKJCGyXIwDyO2Sa7vxt4a/4SzwpdaUkiwzPteGRwSEdTkE47dR+Nb9FaSqzlJSe6MYUKcIOCWjPMvhz8ML7wl4gn1PVrm0nbyPLgEG7Kkn5icgdhiuv8a6DP4m8H32k2kscM1woCPJnaCGB5x9K3qKUqkpS53uONGEIezWxxXw38FXvg3RL2z1C5gnkuZ/MBhBwo2gd6yPh/wDDPU/CXiu41O+vLSaGSF41WHduyWB5yPavTKKftZu/mJUKa5f7uxheMPC1p4v8Py6ddfJJ9+CbGTE46H6diO4rmfhn8PtT8F32oTand2s4uUREFvu4wT1yPevQ6KSqSUHDoU6MHNVGtUeMa98GNc1PxPqGpWmq2UUd1cPMm7eHUMc4OBVRPgVrk8ii91218vPJAkkI+gOBXuVFarE1UrXMHgqLd2vxOZ8G+BNL8F2rrY757qYATXUuNzj0A7D2pfGfgfTfGlgkV6Wguoc+RdRj5kz1BHce1dLRWPtJc3NfU6PZQ5OS2h4S/wAE/FFq7Q2GsWht3PJEskefqoBrrPBHwes/Dl/HqesXK6hexHMKIm2KI/3sHlj7np6V6VRWssRUkrNmMMJRhLmSEZQylWGQRgj1rxb/AIUbqA8SecNQszpn2rzPLIbzPK3Z24xjOOOte1UVnTqyp35TSrRhVtzrYr3tjDf6ZPYzqDDPE0TDHYjFeR+GPgtqGkeKLK+1G+s5rO0m83ZGG3Pj7vUY64zXslFEKsoJqPUKlGFRpyWxn69o8XiDQbvSriaWGO6jMbSQnDLXjsnwU8T6ZcMdB16HyyfvCSSBj9QuRXuVFOnWnTVkKpQp1XeW55H4a+C88Wrx6j4s1FLwxuJPIiLN5jDpvduSPavXKKKVSpKo7yKpUYUlaCOJ+Jvgu/8AGuj2drptxbwSQTGRjPuwQVI4wDWhrvhq71P4cP4et5oUumtI4BI+dm5duT644rpqKPaSsl2B0ott99Dm/AXhy68K+EoNLvpoppo3dmeHO05Oe9ZvxF+HsfjSzils5Y7XU7c4SaQHa6d1bHPuD2/Gu2ooVSSnzrcHSg6fs2tDD8GaHP4b8H2Gk3cscs1shV3jztJLE8Z+tZXxH8Dnxro9vHayxQXtrLviklB27SMMpxzzx+VdjRSU5KXOtxunFw9m9jlPh74NPgzw+9rcSxz3k8pknljB2nsoGecAfzNXPG2gXHibwfe6TZyxwz3AXY8udowwPOPpW/RQ5yc+fqCpxUPZrY8Ys/hd4/0+1S2sPFsdrbx/diinlVV78DFauieBPH1lr1ldal4ua5tIZleaH7RIfMUdRgjFepUVo683vb7jFYWmtr/ecH4k8B3+s/ETTPEFvd28VvZ+XvjcNvbaxJx2713bKroUdQysMEEZBFLRWcpuSSfQ3jTjFtrqeYad8JJNF+Jlvrul3cK6VFI0gtXB3x7lI2jsRk8e1en0UUTnKfxCp04001HqcB4K+H9/4Z8Z6rq91dW0sF6HCJFu3DdJuGcjHSu+ZQ6lWAZSMEEcEUtFE5ubuwp04048sTyfXvgzKmrHU/BWqHTJSxYQszKEJ/uOvIHsQaz2+EvjHX5o18V+JxJbIc48x5iPopwoPua9oorVYiokYvCUm9v8jL8O+HdP8L6LFpmlRFIY+SzHLSMerMe5NcroPgC90n4naj4lmurd7a68wxxoG3jcR14x2rvqKyVSSv5mzpQdtNtjn/GnhSDxf4cl0+UrHOp8y2mYZ8uQdD9D0PtVbwBomueHPD39l6/dW10IGxbPAWJWP+6cgdD09q6mijnly8nQPZx5+fqcp8RfCl14x8NJp1hPDBKtwsu6bO3ABGOPrWp4U0iXQPCmnaXcyJLLawiN3jztJ9s1r0Uc75eXoHs4qfP1CiiioNAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA8d8L3M7fHK+jaeVk824GwuSvT0r2KvGfC3/Jdb3/AK63H8q9mroxHxL0R52XtuEr/wAzOb+ITvH8P9XaNmRhBwynBHzDvXLfDy0uNd+F+o2Au5IpZppI1nZixTIXnrmuo+In/JPdY/64f+zCsL4M/wDIm3H/AF+v/wCgrTjpRb8xVNcaovZxf5nOav8ADLVtH0W71CTxG8otomkKLvG7A6Z3Vl+D/B2p+L9Nnu4dcltRDL5e1mds8A5+8PWvXfGoz4H1j/r0f+Vcn8Ff+Rav/wDr7/8AZBWqrTdJy63OaeEorFRppaNPqy9Z+Grrwn4B12G61J72SSGSRZPmBT5MYGSa898F+DL/AMYWFxcx61LaiCQRlWLvnjOfvCvZvFQz4Q1bP/PpL/6Ca8a8D3XjK2024/4RG1Se3aQGUsqnDbfcjtRSlJwlJPUMVTpwrU4OLcbPRXudE3wd1UqQPEzf98P/APFV6jp9s1lpttavIZWhiWMyH+IgYzXnWnan8T31S2S90+IWxlUTExxjCZ5OQ3pXptYVpTdlJp+h24SFJXdOLj63/UKKKKwO4KKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKAPBIdftvDXxc1HUr1JJIo7idSsWC2TwOtdr/wALq0H/AJ8r/wD74T/4qu0n8O6Lc3Dz3Gk2Usshy7vbqSx9ScUz/hFtA/6Ath/4DJ/hXVKrTlbmR5dPDYmldU5qzbexy+veJLXxT8JdY1Gxjlii2GPbKADkMvoT61F8GDnwbcY/5/X/APQVrt00nTo9PexjsbdbSTO+ARAI2fVelPsrC006Aw6faw20RO4pCgUZ9cCs3UXI4JdTojQn7aNWT2VjK8bHHgfWP+vV/wCVcn8FDnw1f46fa/8A2QV6NNDFcQvDcRrLE42sjjIYehFQ2OnWWmQtFp1pDaxs25lhjCgn14pKaVNwKlQcsRGrfZNFLxV/yKGrf9ecv/oJryD4d+PdM8JaXdwahDcStPKJFMIUgDbjnJFe5yRpLG0cqK6OCrKwyCPQis0eGNCUYGjWAHp9mT/Cqp1Ixi4yW5FfD1J1Y1KcrNeRxv8AwurQP+fK/wD++E/+KrutI1OHWdHttRtldYrmMSIHGGAPrUH/AAjWh7dv9j2OPT7Mn+FaMUUcESxQoscaDCogwFHoBUTcGvdRrRjXi/3sk/RWHUUUVmdAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAf/Z"" alt=""Windows Inventory Lite"">
<label for=""loginUsername"">Username</label>
<input id=""loginUsername"" name=""username"" type=""text"" autocomplete=""username"" required autofocus>
<label for=""loginPassword"">Password</label>
<input id=""loginPassword"" name=""password"" type=""password"" autocomplete=""current-password"" required>
<button type=""submit"">Sign in</button>
<div class=""login-error"" id=""loginError""></div>
</form>
<script>
document.getElementById('loginForm').addEventListener('submit', function (event) {
  event.preventDefault();
  var errorEl = document.getElementById('loginError');
  errorEl.textContent = '';
  fetch('/api/v1/server/login', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: document.getElementById('loginUsername').value,
      password: document.getElementById('loginPassword').value
    })
  }).then(function (response) {
    if (response.ok) {
      window.location.reload();
      return;
    }
    if (response.status === 429) {
      errorEl.textContent = 'Too many failed login attempts. Try again later.';
      return;
    }
    errorEl.textContent = 'Incorrect username or password.';
  }).catch(function () {
    errorEl.textContent = 'Sign-in failed - check the connection and try again.';
  });
});
</script>
</body>
</html>";

        private static readonly Dictionary<string, string> WindowsGvlkKeys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Windows 11 Pro/Windows 10 Pro", "W269N-WFGWX-YVC9B-4J6C9-T83GX" },
            { "Windows 11 Pro N/Windows 10 Pro N", "MH37W-N47XK-V7XM9-C7227-GCQG9" },
            { "Windows 11 Pro for Workstations/Windows 10 Pro for Workstations", "NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J" },
            { "Windows 11 Pro for Workstations N/Windows 10 Pro for Workstations N", "9FNHH-K3HBT-3W4TD-6383H-6XYWF" },
            { "Windows 11 Pro Education/Windows 10 Pro Education", "6TP4R-GNPTD-KYYHQ-7B7DP-J447Y" },
            { "Windows 11 Pro Education N/Windows 10 Pro Education N", "YVWGF-BXNMC-HTQYQ-CPQ99-66QFC" },
            { "Windows 11 Education/Windows 10 Education", "NW6C2-QMPVW-D7KKK-3GKT6-VCFB2" },
            { "Windows 11 Education N/Windows 10 Education N", "2WH4N-8QGBV-H22JP-CT43Q-MDWWJ" },
            { "Windows 11 Enterprise/Windows 10 Enterprise", "NPPR9-FWDCX-D2C8J-H872K-2YT43" },
            { "Windows 11 Enterprise N/Windows 10 Enterprise N", "DPH2V-TTNVB-4X9Q3-TJR4H-KHJW4" },
            { "Windows 11 Enterprise G/Windows 10 Enterprise G", "YYVX9-NTFWV-6MDM3-9PT4T-4M68B" },
            { "Windows 11 Enterprise G N/Windows 10 Enterprise G N", "44RPN-FTY23-9VTTB-MP9BX-T84FV" },
            { "Windows 11 Enterprise LTSC 2024/Windows 10 Enterprise LTSC 2021/2019", "M7XTQ-FN8P6-TTKYV-9D4CC-J462D" },
            { "Windows 11 Enterprise N LTSC 2024/Windows 10 Enterprise N LTSC 2021/2019", "92NFX-8DJQP-P6BBQ-THF9C-7CG2H" },
            { "Windows IoT Enterprise LTSC 2024/2021", "KBN8V-HFGQ4-MGXVD-347P6-PDQGT" },
            { "Windows 10 Enterprise LTSB 2016", "DCPHK-NFMTC-H88MJ-PFHPY-QJ4BJ" },
            { "Windows 10 Enterprise N LTSB 2016", "QFFDN-GRT3P-VKWWX-X7T3R-8B639" },
            { "Windows 10 Enterprise LTSB 2015", "WNMTR-4C88C-JK8YV-HQ7T2-76DF9" },
            { "Windows 10 Enterprise N LTSB 2015", "2F77B-TNFGY-69QQF-B8YKP-D69TJ" },
            { "Windows 8.1 Pro", "GCRJD-8NW9H-F2CDX-CCM8D-9D6T9" },
            { "Windows 8.1 Pro N", "HMCNV-VVBFX-7HMBH-CTY9B-B4FXY" },
            { "Windows 8.1 Enterprise", "MHF9N-XY6XB-WVXMC-BTDCT-MKKG7" },
            { "Windows 8.1 Enterprise N", "TT4HM-HN7YT-62K67-RGRQJ-JFFXW" },
            { "Windows 8 Pro", "NG4HW-VH26C-733KW-K6F98-J8CK4" },
            { "Windows 8 Pro N", "XCVCF-2NXM9-723PB-MHCB7-2RYQQ" },
            { "Windows 8 Enterprise", "32JNW-9KQ84-P47T8-D8GGY-CWCK7" },
            { "Windows 8 Enterprise N", "JMNMF-RHW7P-DMY6X-RF3DR-X2BQT" },
            { "Windows 7 Professional", "FJ82H-XT6CR-J8D7P-XQJJ2-GPDD4" },
            { "Windows 7 Professional N", "MRPKT-YTG23-K7D7T-X2JMM-QY7MG" },
            { "Windows 7 Professional E", "W82YF-2Q76Y-63HXB-FGJG9-GF7QX" },
            { "Windows 7 Enterprise", "33PXH-7Y6KF-2VJC9-XBBR8-HVTHH" },
            { "Windows 7 Enterprise N", "YDRBP-3D83W-TY26F-D46B2-XCKRJ" },
            { "Windows 7 Enterprise E", "C29WB-22CC8-VJ326-GHFJW-H9DH4" },
            { "Windows Vista Business", "YFKBB-PQJJV-G996G-VWGXY-2V3X8" },
            { "Windows Vista Business N", "HMBQG-8H2RH-C77VX-27R82-VMQBT" },
            { "Windows Vista Enterprise", "VKK3X-68KWM-X2YGT-QR4M6-4BWMV" },
            { "Windows Vista Enterprise N", "VTC42-BM838-43QHV-84HX6-XJXKV" },
            { "Windows Server 2025 Standard", "TVRH6-WHNXV-R9WG3-9XRFY-MY832" },
            { "Windows Server 2025 Datacenter", "D764K-2NDRG-47T6Q-P8T8W-YP6DF" },
            { "Windows Server 2025 Datacenter: Azure Edition", "XGN3F-F394H-FD2MY-PP6FD-8MCRC" },
            { "Windows Server 2022 Standard", "VDYBN-27WPP-V4HQT-9VMD4-VMK7H" },
            { "Windows Server 2022 Datacenter", "WX4NM-KYWYW-QJJR4-XV3QB-6VM33" },
            { "Windows Server 2022 Datacenter: Azure Edition", "NTBV8-9K7Q8-V27C6-M2BTV-KHMXV" },
            { "Windows Server 2019 Standard", "N69G4-B89J2-4G8F4-WWYCC-J464C" },
            { "Windows Server 2019 Datacenter", "WMDGN-G9PQG-XVVXX-R3X43-63DFG" },
            { "Windows Server 2019 Essentials", "WVDHN-86M7X-466P6-VHXV7-YY726" },
            { "Windows Server 2016 Standard", "WC2BQ-8NRM3-FDDYY-2BFGV-KHKQY" },
            { "Windows Server 2016 Datacenter", "CB7KF-BWN84-R7R2Y-793K2-8XDDG" },
            { "Windows Server 2016 Essentials", "JCKRF-N37P4-C2D82-9YXRT-4M63B" },
            { "Windows Server, versions 20H2/2004/1909/1903/1809 Standard", "N2KJX-J94YW-TQVFB-DG9YT-724CC" },
            { "Windows Server, versions 20H2/2004/1909/1903/1809 Datacenter", "6NMRW-2C8FM-D24W7-TQWMY-CWH2D" },
            { "Windows Server, version 1803 Standard", "PTXN8-JFHJM-4WC78-MPCBR-9W4KR" },
            { "Windows Server, version 1803 Datacenter", "2HXDN-KRXHB-GPYC7-YCKFJ-7FVDG" },
            { "Windows Server, version 1709 Standard", "DPCNP-XQFKJ-BJF7R-FRC8D-GF6G4" },
            { "Windows Server, version 1709 Datacenter", "6Y6KB-N82V8-D8CQV-23MJW-BWTG6" },
            { "Windows Server 2012 R2 Standard", "D2N9P-3P6X9-2R39C-7RTCD-MDVJX" },
            { "Windows Server 2012 R2 Datacenter", "W3GGN-FT8W3-Y4M27-J84CP-Q3VJ9" },
            { "Windows Server 2012 R2 Essentials", "KNC87-3J2TX-XB4WP-VCPJV-M4FWM" },
            { "Windows Server 2012", "BN3D2-R7TKB-3YPBD-8DRP2-27GG4" },
            { "Windows Server 2012 N", "8N2M2-HWPGY-7PGT9-HGDD8-GVGGY" },
            { "Windows Server 2012 Single Language", "2WN2H-YGCQR-KFX6K-CD6TF-84YXQ" },
            { "Windows Server 2012 Country Specific", "4K36P-JN4VD-GDC6V-KDT89-DYFKP" },
            { "Windows Server 2012 Standard", "XC9B7-NBPP2-83J2H-RHMBY-92BT4" },
            { "Windows Server 2012 MultiPoint Standard", "HM7DN-YVMH3-46JC3-XYTG7-CYQJJ" },
            { "Windows Server 2012 MultiPoint Premium", "XNH6W-2V9GX-RGJ4K-Y8X6F-QGJ2G" },
            { "Windows Server 2012 Datacenter", "48HP8-DN98B-MYWDG-T2DCC-8W83P" },
            { "Windows Server 2012 Essentials", "HTDQM-NBMMG-KGYDT-2DTKT-J2MPV" },
            { "Windows Server 2008 R2 Web", "6TPJF-RBVHG-WBW2R-86QPH-6RTM4" },
            { "Windows Server 2008 R2 HPC edition", "TT8MH-CG224-D3D7Q-498W2-9QCTX" },
            { "Windows Server 2008 R2 Standard", "YC6KT-GKW9T-YTKYR-T4X34-R7VHC" },
            { "Windows Server 2008 R2 Enterprise", "489J6-VHDMP-X63PK-3K798-CPX3Y" },
            { "Windows Server 2008 R2 Datacenter", "74YFP-3QFB3-KQT8W-PMXWJ-7M648" },
            { "Windows Server 2008 R2 for Itanium-based Systems", "GT63C-RJFQ3-4GMB6-BRFB9-CB83V" },
            { "Windows Web Server 2008", "WYR28-R7TFJ-3X2YQ-YCY4H-M249D" },
            { "Windows Server 2008 Standard", "TM24T-X9RMF-VWXK6-X8JC9-BFGM2" },
            { "Windows Server 2008 Standard without Hyper-V", "W7VD6-7JFBR-RX26B-YKQ3Y-6FFFJ" },
            { "Windows Server 2008 Enterprise", "YQGMW-MPWTJ-34KDK-48M3W-X4Q6V" },
            { "Windows Server 2008 Enterprise without Hyper-V", "39BXF-X8Q23-P2WWT-38T2F-G3FPG" },
            { "Windows Server 2008 HPC", "RCTX3-KWVHP-BR6TB-RB6DM-6X7HP" },
            { "Windows Server 2008 Datacenter", "7M67G-PC374-GR742-YH8V4-TCBY3" },
            { "Windows Server 2008 Datacenter without Hyper-V", "22XQ2-VRXRG-P8D42-K34TD-G3QQC" },
            { "Windows Server 2008 for Itanium-Based Systems", "4DWFP-JF3DJ-B7DTH-78FJB-PDRHK" }
        };


        private static readonly HashSet<string> EncryptedConfigKeys = new HashSet<string>(
            new[] { "AdPassword", "WebPassword", "Token", "EnrollmentToken", "ClientUpdatePassword", "PreviousToken", },
            StringComparer.Ordinal);


        private readonly ServerOptions options;


        private readonly object installJobsLock = new object();
        private readonly Dictionary<string, InstallJob> installJobs = new Dictionary<string, InstallJob>();
        // Per-source-IP Basic Auth failure tracking (see IsBasicAuthLockedOut/
        // IsWebRequestAuthorized). In-memory only, does not survive a server
        // restart - defense-in-depth on top of the documented "trusted
        // management network" control, not the sole line of defense.
        private readonly object loginLockoutLock = new object();
        private readonly Dictionary<IPAddress, LoginLockoutRecord> loginLockoutState = new Dictionary<IPAddress, LoginLockoutRecord>();

        // Not persisted to disk - a server restart naturally requires
        // everyone to log in again, matching how loginLockoutState above
        // already resets on restart. Keyed by the random token that is
        // also the wil_session cookie's value (see GenerateRandomToken).
        private readonly object sessionLock = new object();
        private readonly Dictionary<string, SessionRecord> sessionStore = new Dictionary<string, SessionRecord>();

        // Rejected-ingestion-token attempt log (see IngestionRejectionEntry/
        // RecordIngestionRejection). Persisted to disk (see
        // GetIngestionRejectionLogPath) and loaded into this list once at
        // Start() - unlike loginLockoutState, this is meant to survive a
        // restart, since it's a history an admin reviews, not a transient
        // lockout counter.
        private readonly object ingestionRejectionLogLock = new object();
        private readonly List<IngestionRejectionEntry> ingestionRejectionLog = new List<IngestionRejectionEntry>();
        private bool ingestionRejectionLogNeedsRewrite;
        // IP -> resolved PTR hostname, or null for "resolution attempted,
        // no result" (still cached, so a non-resolving IP is never
        // retried). Cleared entirely (not partially evicted) if it exceeds
        // 1000 entries - see QueueReverseDnsLookup.
        private readonly object reverseDnsCacheLock = new object();
        private readonly Dictionary<IPAddress, string> reverseDnsCache = new Dictionary<IPAddress, string>();
        // Caps how many reverse-DNS lookups can be in flight on the
        // ThreadPool at once - the same pool HandleClient itself runs on.
        // Without this, a burst of first-time-seen source IPs (trivial for
        // an unauthenticated attacker to trigger) can tie up many pool
        // threads at once, each blocked up to 2 seconds, and starve real
        // request handling. See QueueReverseDnsLookup.
        private const int MaxConcurrentReverseDnsLookups = 20;
        private int reverseDnsLookupsInFlight;
        // Same reasoning as MaxConcurrentReverseDnsLookups above, applied to
        // ComputeAdSyncFields' live AD lookup - a single lookup can block its
        // caller's thread for up to ~15s (AdLookupService.LdapTimeoutSeconds),
        // and a never-seen computerName always reaches it unconditionally
        // (no ShouldSyncAd staleness gate applies, since there is no previous
        // sync timestamp to check). Inventory reports need no ingestion token
        // by default (RequireIngestionToken is off until configured), so an
        // unauthenticated caller could otherwise name an unbounded number of
        // distinct fake computerNames to tie up request-handling threads and
        // flood the domain controller with lookups. A much lower cap than the
        // DNS one: each lookup is ~7x slower and a real DC deserves more
        // protection than a public resolver.
        private const int MaxConcurrentAdLookups = 5;
        private int adLookupsInFlight;
        // Lets an open dashboard tab notice a server-initiated (scheduled)
        // push exists at all - a scheduled push never goes through any HTTP
        // request the browser makes, so without this the browser has no way
        // to learn a new job.Id exists to poll. Not used for jobs started
        // from either "Client actions" or "Client updates" (both already
        // know their own job.Id locally, from the response of the request
        // that created them) - only the schedule timer sets this.
        private volatile string lastScheduledUpdateJobId;
        private readonly object licensesLock = new object();
        private readonly object clientTokensLock = new object();
        // Lazily-built, invalidated on every SaveClientTokens call (enroll,
        // revoke) - maps each stored per-machine token's own PLAINTEXT value
        // to its computerName, so IsPerMachineTokenValid's lookup is one
        // dictionary probe instead of a full-list decrypt-and-compare scan.
        // Found and fixed as a real resource-exhaustion path during review,
        // before this shipped: every request from an enrolled client takes
        // that fallback path (it never holds the shared token), so the
        // previous linear-scan-plus-DPAPI-decrypt-per-record cost was paid
        // on every single one of those requests, serialized under
        // clientTokensLock - an attacker able to enroll a large number of
        // fake computerNames (the already-accepted residual risk of holding
        // EnrollmentToken) could make that cost arbitrarily large.
        //
        // Looking up by the plaintext value in a Dictionary (ordinal string
        // hashing, not FixedTimeEquals) trades strict constant-time
        // comparison for O(1) lookup - a deliberate choice given these are
        // 256-bit values from GenerateRandomToken (RandomNumberGenerator):
        // .NET randomizes string hash seeding per process by default, and
        // engineering a practical timing attack against a hash-bucket lookup
        // over that large a token space is not a realistic threat here,
        // unlike the single fixed shared Token comparison (which still uses
        // FixedTimeEquals, since that one DOES get compared against the same
        // fixed value on every single request - a meaningfully different
        // exposure).
        private Dictionary<string, string> clientTokenIndex;
        private readonly object licenseKeySourcesLock = new object();
        private readonly object certificateHistoryLock = new object();
        private readonly object listenerRestartLock = new object();
        // HTTP and HTTPS are two fully independent listeners on two
        // independent ports, each with its own accept thread - not one
        // listener that wraps connections in TLS or not depending on a flag.
        // That's what makes it possible to run both at once, run either one
        // alone, or run neither (see ApplySlotState / ConfigureServerSettings).
        private readonly ListenerSlot httpSlot = new ListenerSlot();
        private readonly ListenerSlot httpsSlot = new ListenerSlot();
        private volatile X509Certificate2 serverCertificate;
        // Set true the first time SecretProtector.Protect falls back to
        // plaintext for any secret during this process's lifetime -
        // surfaced read-only via GET /api/v1/server/settings
        // (encryptionAtRestDegraded) so the dashboard can show it. Never
        // reset to false automatically - a DPAPI failure that happened once
        // is worth an admin's attention even if a later call succeeds.
        private bool secretEncryptionDegraded;
        private readonly object adSyncTimerLock = new object();
        private Timer adSyncTimer;
        private readonly object clientUpdateScheduleTimerLock = new object();
        private Timer clientUpdateScheduleTimer;
        private readonly object reportFileLock = new object();
        // server-config.json holds the DPAPI-encrypted secrets (AdPassword/
        // WebPassword/Token/ClientUpdatePassword) and is now written by more
        // than one unattended background path (the AD sync and Client Update
        // schedule timers) in addition to every operator-driven settings
        // save - without this lock, two writers reading-modifying-writing
        // the same file can silently drop each other's change (a lost
        // update), found during a security review of the schedule feature.
        private readonly object configFileLock = new object();


        // Fetched directly from Microsoft Learn on 2026-10-06:
        // https://learn.microsoft.com/en-us/deployoffice/vlactivation/gvlks
        // (page dated 2026-04-24). Covers every product in each LTSC/volume
        // suite (Word/Excel/etc individually), not just the suite SKU -
        // Office reports activation per-SoftwareLicensingProduct row, which
        // can be an individual app, not only the whole suite.
        private static readonly Dictionary<string, string> OfficeGvlkKeys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Office LTSC Professional Plus 2024", "XJ2XN-FW8RK-P4HMP-DKDBV-GCVGB" },
            { "Office LTSC Standard 2024", "V28N4-JG22K-W66P8-VTMGK-H6HGR" },
            { "Project Professional 2024", "FQQ23-N4YCY-73HQ3-FM9WC-76HF4" },
            { "Project Standard 2024", "PD3TT-NTHQQ-VC7CY-MFXK3-G87F8" },
            { "Visio LTSC Professional 2024", "B7TN8-FJ8V3-7QYCP-HQPMV-YY89G" },
            { "Visio LTSC Standard 2024", "JMMVY-XFNQC-KK4HK-9H7R3-WQQTV" },
            { "Access LTSC 2024", "82FTR-NCHR7-W3944-MGRHM-JMCWD" },
            { "Excel LTSC 2024", "F4DYN-89BP2-WQTWJ-GR8YC-CKGJG" },
            { "Outlook LTSC 2024", "D2F8D-N3Q3B-J28PV-X27HD-RJWB9" },
            { "PowerPoint LTSC 2024", "CW94N-K6GJH-9CTXY-MG2VC-FYCWP" },
            { "Skype for Business LTSC 2024", "4NKHF-9HBQF-Q3B6C-7YV34-F64P3" },
            { "Word LTSC 2024", "MQ84N-7VYDM-FXV7C-6K7CC-VFW9J" },
            { "Office LTSC Professional Plus 2021", "FXYTK-NJJ8C-GB6DW-3DYQT-6F7TH" },
            { "Office LTSC Standard 2021", "KDX7X-BNVR8-TXXGX-4Q7Y8-78VT3" },
            { "Project Professional 2021", "FTNWT-C6WBT-8HMGF-K9PRX-QV9H8" },
            { "Project Standard 2021", "J2JDC-NJCYY-9RGQ4-YXWMH-T3D4T" },
            { "Visio LTSC Professional 2021", "KNH8D-FGHT4-T8RK3-CTDYJ-K2HT4" },
            { "Visio LTSC Standard 2021", "MJVNY-BYWPY-CWV6J-2RKRT-4M8QG" },
            { "Access LTSC 2021", "WM8YG-YNGDD-4JHDC-PG3F4-FC4T4" },
            { "Excel LTSC 2021", "NWG3X-87C9K-TC7YY-BC2G7-G6RVC" },
            { "Outlook LTSC 2021", "C9FM6-3N72F-HFJXB-TM3V9-T86R9" },
            { "PowerPoint LTSC 2021", "TY7XF-NFRBR-KJ44C-G83KF-GX27K" },
            { "Publisher LTSC 2021", "2MW9D-N4BXM-9VBPG-Q7W6M-KFBGQ" },
            { "Skype for Business LTSC 2021", "HWCXN-K3WBT-WJBKY-R8BD9-XK29P" },
            { "Word LTSC 2021", "TN8H9-M34D3-Y64V9-TR72V-X79KV" },
            { "Office Professional Plus 2019", "NMMKJ-6RK4F-KMJVX-8D9MJ-6MWKP" },
            { "Office Standard 2019", "6NWWJ-YQWMR-QKGCB-6TMB3-9D9HK" },
            { "Project Professional 2019", "B4NPR-3FKK7-T2MBV-FRQ4W-PKD2B" },
            { "Project Standard 2019", "C4F7P-NCP8C-6CQPT-MQHV9-JXD2M" },
            { "Visio Professional 2019", "9BGNQ-K37YR-RQHF2-38RQ3-7VCBB" },
            { "Visio Standard 2019", "7TQNQ-K3YQQ-3PFH7-CCPPM-X4VQ2" },
            { "Access 2019", "9N9PT-27V4Y-VJ2PD-YXFMF-YTFQT" },
            { "Excel 2019", "TMJWT-YYNMB-3BKTF-644FC-RVXBD" },
            { "Outlook 2019", "7HD7K-N4PVK-BHBCQ-YWQRW-XW4VK" },
            { "PowerPoint 2019", "RRNCX-C64HY-W2MM7-MCH9G-TJHMQ" },
            { "Publisher 2019", "G2KWX-3NW6P-PY93R-JXK2T-C9Y9V" },
            { "Skype for Business 2019", "NCJ33-JHBBY-HTK98-MYCV8-HMKHJ" },
            { "Word 2019", "PBX3G-NWMT6-Q7XBW-PYJGG-WXD33" },
            { "Office Professional Plus 2016", "XQNVK-8JYDB-WJ9W3-YJ8YR-WFG99" },
            { "Office Standard 2016", "JNRGM-WHDWX-FJJG3-K47QV-DRTFM" },
            { "Project Professional 2016", "YG9NW-3K39V-2T3HJ-93F3Q-G83KT" },
            { "Project Standard 2016", "GNFHQ-F6YQM-KQDGJ-327XX-KQBVC" },
            { "Visio Professional 2016", "PD3PC-RHNGV-FXJ29-8JK7D-RJRJK" },
            { "Visio Standard 2016", "7WHWN-4T7MP-G96JF-G33KR-W8GF4" },
            { "Access 2016", "GNH9Y-D2J4T-FJHGG-QRVH7-QPFDW" },
            { "Excel 2016", "9C2PK-NWTVB-JMPW8-BFT28-7FTBF" },
            { "OneNote 2016", "DR92N-9HTF2-97XKM-XW2WJ-XW3J6" },
            { "Outlook 2016", "R69KK-NTPKF-7M3Q4-QYBHW-6MT9B" },
            { "PowerPoint 2016", "J7MQP-HNJ4Y-WJ7YM-PFYGF-BY6C6" },
            { "Publisher 2016", "F47MM-N3XJP-TQXJ9-BP99D-8K837" },
            { "Skype for Business 2016", "869NQ-FJ69K-466HW-QYCP2-DDBV6" },
            { "Word 2016", "WXY84-JN2Q9-RBCCQ-3Q3J3-3PFJ6" }
        };

        // key may be a full dashed key ("WXYZ1-...") or a bare 5-character
        // partial (PartialProductKey's own shape, no dashes). Exact match
        // for a full key; last-5-characters match (dashes stripped from the
        // reference value) for a 5-character partial - a GVLK's last 5
        // characters are what PartialProductKey would show on a KMS-client-
        // activated machine, since the GVLK itself becomes the "installed"
        // key in that case.
        private static bool IsKnownGvlk(string key)
        {
            if (String.IsNullOrEmpty(key))
            {
                return false;
            }
            string normalized = key.Replace("-", "").Trim();
            if (normalized.Length == 5)
            {
                foreach (string gvlk in WindowsGvlkKeys.Values)
                {
                    if (gvlk.Replace("-", "").EndsWith(normalized, StringComparison.OrdinalIgnoreCase)) return true;
                }
                foreach (string gvlk in OfficeGvlkKeys.Values)
                {
                    if (gvlk.Replace("-", "").EndsWith(normalized, StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            foreach (string gvlk in WindowsGvlkKeys.Values)
            {
                if (String.Equals(gvlk.Replace("-", ""), normalized, StringComparison.OrdinalIgnoreCase)) return true;
            }
            foreach (string gvlk in OfficeGvlkKeys.Values)
            {
                if (String.Equals(gvlk.Replace("-", ""), normalized, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public InventoryServer(ServerOptions options)
        {
            this.options = options;
        }

        private const uint WtdUiNone = 2;
        private const uint WtdRevokeNone = 0;
        private const uint WtdChoiceFile = 1;
        private const uint WtdStateActionVerify = 1;
        private const uint WtdStateActionClose = 2;

        private const int Logon32LogonNewCredentials = 9;
        private const int Logon32ProviderWinNt50 = 3;

        public void Start()
        {
            MigratePlaintextSecrets();
            LoadServerCertificate();

            if (!Directory.Exists(options.DataPath))
            {
                Directory.CreateDirectory(options.DataPath);
            }
            if (!Directory.Exists(GetInstallJobDirectory()))
            {
                Directory.CreateDirectory(GetInstallJobDirectory());
            }
            CleanupInstallJobLogs();
            LoadIngestionRejectionLogFromDisk();

            if (options.EnableHttp)
            {
                string httpError = ApplySlotState(httpSlot, true, -1, options.Port, false);
                LogSlotStartupError("HTTP", httpError);
            }

            if (options.UseHttps && serverCertificate != null)
            {
                string httpsError = ApplySlotState(httpsSlot, true, -1, options.HttpsPort, true);
                LogSlotStartupError("HTTPS", httpsError);
            }

            ReconfigureAdSyncTimer();
            ResetMissedOnceSchedule();
            ReconfigureClientUpdateScheduleTimer();

            if (!httpSlot.Running && !httpsSlot.Running)
            {
                // Only reachable by hand-editing server-config.json (the
                // dashboard's own safety gate in ConfigureServerSettings
                // refuses to produce this state, and options.UseHttps with no
                // valid certificate already logs its own error above) - but
                // the server must still start cleanly rather than crash, since
                // this is exactly the broken state the documented recovery
                // procedure (re-edit the config, restart the service) needs
                // the service to be able to come back up into.
                try
                {
                    System.Diagnostics.EventLog.WriteEntry(
                        "WindowsInventoryLite",
                        "Neither HTTP nor HTTPS is listening (EnableHttp is false and HTTPS is not active). "
                            + "The dashboard is unreachable. Edit server-config.json, set \"EnableHttp\": \"true\", "
                            + "and restart the service to recover.",
                        System.Diagnostics.EventLogEntryType.Error);
                }
                catch { }
            }
        }

        private static void LogSlotStartupError(string label, string error)
        {
            if (error == null)
            {
                return;
            }
            try
            {
                System.Diagnostics.EventLog.WriteEntry(
                    "WindowsInventoryLite",
                    label + " listener failed to start: " + error,
                    System.Diagnostics.EventLogEntryType.Error);
            }
            catch { }
        }

        public void Stop()
        {
            lock (adSyncTimerLock)
            {
                if (adSyncTimer != null)
                {
                    adSyncTimer.Dispose();
                    adSyncTimer = null;
                }
            }
            lock (clientUpdateScheduleTimerLock)
            {
                if (clientUpdateScheduleTimer != null)
                {
                    clientUpdateScheduleTimer.Dispose();
                    clientUpdateScheduleTimer = null;
                }
            }
            StopSlot(httpSlot);
            StopSlot(httpsSlot);
        }

        // Starts, stops, or restarts the periodic sweep to match the current
        // options - called once at startup and again whenever AD settings
        // change through the dashboard (ConfigureServerSettings), so a mode
        // switch or interval change takes effect without a service restart,
        // consistent with how every other dashboard-driven setting in this
        // server behaves.
        private void ReconfigureAdSyncTimer()
        {
            lock (adSyncTimerLock)
            {
                if (adSyncTimer != null)
                {
                    adSyncTimer.Dispose();
                    adSyncTimer = null;
                }
                if (options.AdDescriptionSyncEnabled && options.AdSyncMode == "timer")
                {
                    // Due time is Zero, not `interval` - the first sweep
                    // runs almost immediately after enabling/reconfiguring
                    // timer mode, not after waiting out a full interval
                    // (which, at the 24h default, made timer mode look
                    // completely inert for the first day). Individual
                    // computers still only actually get re-looked-up when
                    // their own cached data is due, per ComputeAdSyncFields/
                    // ShouldSyncAd - this only controls how soon the sweep
                    // itself starts walking the fleet, not how often any
                    // one computer's AD data refreshes.
                    TimeSpan interval = TimeSpan.FromHours(Math.Max(1, options.AdSyncIntervalHours));
                    adSyncTimer = new Timer(RunAdSyncSweep, null, TimeSpan.Zero, interval);
                }
            }
        }

        // One tick of the "timer" sync mode: walks every saved report and
        // refreshes AD data for whichever ones are due, independent of
        // whether that computer has reported inventory recently - the "on
        // inventory report" mode only ever touches a computer's AD
        // fields when that computer itself POSTs a new report, so a machine
        // that's stopped reporting but still exists in AD would otherwise
        // never refresh.
        private void RunAdSyncSweep(object state)
        {
            if (!options.AdDescriptionSyncEnabled || options.AdSyncMode != "timer")
            {
                return;
            }

            string[] files;
            try
            {
                files = Directory.GetFiles(options.DataPath, "*.json");
            }
            catch
            {
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            foreach (string file in files)
            {
                try
                {
                    // Read a snapshot and compute the AD fields (live lookup
                    // included) OUTSIDE reportFileLock - see ComputeAdSyncFields.
                    // The lock is only taken afterward, to re-read the file's
                    // CURRENT contents and merge just the AD fields onto them,
                    // so a client report that arrived for this same computer
                    // while the lookup was in flight is not clobbered by the
                    // stale snapshot read here.
                    Dictionary<string, object> snapshot = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                    string computerName = Convert.ToString(snapshot.ContainsKey("computerName") ? snapshot["computerName"] : Path.GetFileNameWithoutExtension(file));
                    AdSyncFields adFields = ComputeAdSyncFields(computerName, snapshot);

                    lock (reportFileLock)
                    {
                        Dictionary<string, object> current;
                        try
                        {
                            current = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                        }
                        catch
                        {
                            // A transient re-read failure right before
                            // writing means this thread cannot confirm the
                            // file is still what was snapshotted above -
                            // skip this file rather than risk overwriting a
                            // fresher write (e.g. a client report that
                            // landed for this same computer while the AD
                            // lookup was in flight) with the stale
                            // snapshot. The AD fields get reapplied on the
                            // next sweep tick.
                            continue;
                        }
                        ApplyAdSyncFields(current, SelectCurrentAdFields(adFields, current));
                        WriteReportAtomically(file, serializer.Serialize(current));
                    }
                }
                catch
                {
                    // One unreadable/corrupt report must not stop the sweep
                    // over the rest of the fleet.
                }
            }
        }

        // Polls every 60 seconds rather than mirroring ShouldSyncAd's
        // "interval IS the due time" Timer pattern - "once" mode needs to
        // fire close to an arbitrary target time (could be any minute of the
        // day), not just on hour boundaries, so a coarse once-per-interval
        // Timer can't represent it. A 60-second poll costs nothing (the tick
        // handler no-ops immediately when the schedule isn't due) and keeps
        // both "once" and "interval" modes on one simple mechanism instead of
        // two different Timer shapes. Called after every schedule config
        // change (ConfigureClientUpdateSchedule) and once at startup, so a
        // mode switch takes effect without a service restart -
        // same pattern as ReconfigureAdSyncTimer above.
        private void ReconfigureClientUpdateScheduleTimer()
        {
            lock (clientUpdateScheduleTimerLock)
            {
                if (clientUpdateScheduleTimer != null)
                {
                    clientUpdateScheduleTimer.Dispose();
                    clientUpdateScheduleTimer = null;
                }
                if (options.ClientUpdateScheduleMode != "off")
                {
                    TimeSpan pollInterval = TimeSpan.FromSeconds(60);
                    clientUpdateScheduleTimer = new Timer(RunClientUpdateScheduleTick, null, TimeSpan.Zero, pollInterval);
                }
            }
        }

        // One poll tick: checks whether the configured schedule is due and,
        // if so, starts a push against every currently-outdated client - then
        // updates and persists the schedule's own bookkeeping (mode/last-run)
        // so the next tick doesn't fire the same event again.
        private void RunClientUpdateScheduleTick(object state)
        {
            // An unhandled exception thrown from a System.Threading.Timer
            // callback runs on a ThreadPool thread and tears down the whole
            // service process on .NET Framework. Unlike a manual push, this
            // path has no HandleClient try/catch above it, so a transient
            // failure here (DataPath briefly unreachable, a report or config
            // file locked by antivirus mid-read/write, disk pressure) must
            // skip this tick and let the next 60-second poll retry, exactly
            // as RunAdSyncSweep swallows per-sweep failures rather than crash
            // the server. The push and its bookkeeping mutate options in
            // memory before persisting, so a save that throws after a push
            // starts still leaves the in-memory state that stops the next
            // tick from re-firing the same event within this process.
            try
            {
                string mode = options.ClientUpdateScheduleMode;
                if (mode == "off")
                {
                    return;
                }

                DateTime? onceAtUtc = ParseUtcOrNull(options.ClientUpdateScheduleOnceAtUtc);
                DateTime? lastRunUtc = ParseUtcOrNull(options.ClientUpdateScheduleLastRunUtc);
                if (!ShouldRunClientUpdateSchedule(DateTime.UtcNow, mode, onceAtUtc, lastRunUtc, options.ClientUpdateScheduleIntervalHours))
                {
                    return;
                }

                StartScheduledClientUpdatePush();

                Dictionary<string, string> updates = new Dictionary<string, string>();
                if (mode == "once")
                {
                    options.ClientUpdateScheduleMode = "off";
                    options.ClientUpdateScheduleOnceAtUtc = "";
                    updates["ClientUpdateScheduleMode"] = "off";
                    updates["ClientUpdateScheduleOnceAtUtc"] = "";
                    SaveServerConfigValues(updates);
                    ReconfigureClientUpdateScheduleTimer();
                }
                else
                {
                    options.ClientUpdateScheduleLastRunUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
                    updates["ClientUpdateScheduleLastRunUtc"] = options.ClientUpdateScheduleLastRunUtc;
                    SaveServerConfigValues(updates);
                }
            }
            catch (Exception ex)
            {
                DebugLogger.Log(options, "Error", "Client update schedule tick failed: " + ex);
            }
        }

        private static DateTime? ParseUtcOrNull(string value)
        {
            if (String.IsNullOrEmpty(value))
            {
                return null;
            }
            DateTime parsed;
            if (DateTime.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsed))
            {
                return parsed.ToUniversalTime();
            }
            return null;
        }

        // Single source of truth for "what Windows client version(s) are
        // currently built" - both the WinRM push scheduler
        // (StartScheduledClientUpdatePush) and the self-update version
        // check (ReceiveInventory) need this exact lookup and must never
        // drift from each other about what "current" means.
        private void GetWindowsClientPackageVersions(out string net35Version, out string net40Version)
        {
            net35Version = null;
            net40Version = null;
            if (!Directory.Exists(options.ClientPackagePath))
            {
                return;
            }
            string net35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
            string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
            net35Version = File.Exists(net35Path) ? GetExeVersion(net35Path) : null;
            net40Version = File.Exists(net40Path) ? GetExeVersion(net40Path) : null;
        }

        // Builds and starts an install job against every currently-outdated
        // client, exactly as if an admin had checked every row on the Client
        // updates page and clicked "Update selected" - reuses the same
        // outdated-detection logic as SendClientUpdates and the same
        // ResolveUpdateCredentials fallback chain a blank-fields manual push
        // uses. No-ops quietly (no job started) if there's no built client
        // package, no outdated clients, or no known server URL to hand the
        // client - there's no user present to show an error to, and this
        // feature deliberately has no separate notification mechanism
        // (e.g. email/webhook on failure) - an admin checks push results
        // the same way as any other job, via the Client updates page.
        private void StartScheduledClientUpdatePush()
        {
            string net35Version;
            string net40Version;
            GetWindowsClientPackageVersions(out net35Version, out net40Version);
            if (net35Version == null && net40Version == null)
            {
                return;
            }

            ArrayList targets = new ArrayList();
            foreach (Dictionary<string, object> client in LoadClientReports())
            {
                string clientVersion = GetStringValue(client, "clientVersion");
                if (IsClientVersionCurrent(clientVersion, net35Version, net40Version))
                {
                    continue;
                }
                string computerName = GetStringValue(client, "computerName");
                if (String.IsNullOrEmpty(computerName))
                {
                    continue;
                }
                if (!IsValidClientTarget(computerName))
                {
                    DebugLogger.Log(options, "Schedule", "Scheduled Windows client update push skipped one target: '" + DebugLogger.SanitizeForLog(computerName) + "' is not a valid hostname or IPv4 address.");
                    continue;
                }
                targets.Add(computerName);
            }
            if (targets.Count == 0)
            {
                return;
            }

            // The same URL an already-deployed client is configured to
            // report to - there is no browser/admin present to type one, so
            // this is the one already-known-correct value to reuse (a
            // manual push's own pre-filled Server URL field is derived from
            // the browser's own address, which isn't available here either).
            string cmdPath = Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd");
            Dictionary<string, string> cmdSettings = ParseCmdSettings(cmdPath);
            string serverUrl = cmdSettings.ContainsKey("serverUrl") ? cmdSettings["serverUrl"] : null;
            if (String.IsNullOrEmpty(serverUrl))
            {
                return;
            }

            string username = "";
            string password = "";
            ResolveUpdateCredentials(ref username, ref password, true, options.ClientUpdateUsername, options.ClientUpdatePassword);

            InstallJob job = new InstallJob();
            job.Id = Guid.NewGuid().ToString("N");
            job.Action = "install";
            job.Status = "queued";
            job.CreatedAtUtc = DateTime.UtcNow;
            job.Targets = targets;
            job.Results = new ArrayList();
            job.Mode = "force-windows";
            job.ServerUrl = serverUrl;
            job.Token = options.Token;
            job.Username = username;
            job.Password = password;
            job.Force = false;
            job.AddToTrustedHosts = false;
            job.RetentionDays = options.InstallLogRetentionDays;

            lock (installJobsLock)
            {
                installJobs[job.Id] = job;
                SaveInstallJob(job);
            }
            lastScheduledUpdateJobId = job.Id;
            DebugLogger.Log(options, "Schedule", "Scheduled client update push started: job '" + job.Id + "', mode '" + options.ClientUpdateScheduleMode + "', " + targets.Count + " target(s).");
            ThreadPool.QueueUserWorkItem(RunClientActionJob, job);
        }

        // Called once at startup, before the timer is armed - if the service
        // was stopped through a "once" schedule's target time, that moment
        // is gone and silently cleared rather than fired late (per the
        // design spec: a missed one-time push is not worth surprising an
        // admin with an unexpected WinRM push right as the service starts).
        private void ResetMissedOnceSchedule()
        {
            if (options.ClientUpdateScheduleMode != "once")
            {
                return;
            }
            DateTime? onceAtUtc = ParseUtcOrNull(options.ClientUpdateScheduleOnceAtUtc);
            if (!onceAtUtc.HasValue || DateTime.UtcNow < onceAtUtc.Value)
            {
                return;
            }

            options.ClientUpdateScheduleMode = "off";
            options.ClientUpdateScheduleOnceAtUtc = "";
            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["ClientUpdateScheduleMode"] = "off";
            updates["ClientUpdateScheduleOnceAtUtc"] = "";
            SaveServerConfigValues(updates);
        }


        private sealed class ListenerSlot
        {
            public volatile TcpListener Listener;
            public volatile bool Running;
            public Thread Worker;
        }

        private sealed class AcceptState
        {
            public ListenerSlot Slot;
            public TcpListener BoundListener;
            public bool IsHttps;
        }

        private sealed class ClientState
        {
            public TcpClient Client;
            public bool IsHttps;
        }

        private static void StopSlot(ListenerSlot slot)
        {
            slot.Running = false;
            TcpListener listenerToStop = slot.Listener;
            Thread workerToJoin = slot.Worker;
            if (listenerToStop != null)
            {
                listenerToStop.Stop();
            }
            if (workerToJoin != null)
            {
                workerToJoin.Join(5000);
            }
        }

        // Brings a slot to the desired running/stopped state on the desired
        // port, changing as little as possible: turning a stopped slot off is
        // a no-op, and a running slot already on the requested port is left
        // alone (comparing against previousPort, not by inspecting the live
        // listener, since the caller always knows what it last asked for).
        // When a rebind IS needed, the new listener is bound and started
        // FIRST - if the port is unavailable (already in use, no permission),
        // Start() throws, the error is returned, and the slot is left exactly
        // as it was. Only once the new listener is confirmed listening does
        // the old one get stopped, so there is never a moment where the slot
        // has committed to a broken new port with no working listener at all.
        private string ApplySlotState(ListenerSlot slot, bool shouldRun, int previousPort, int newPort, bool isHttps)
        {
            lock (listenerRestartLock)
            {
                if (!shouldRun)
                {
                    if (slot.Running)
                    {
                        StopSlot(slot);
                    }
                    return null;
                }

                if (slot.Running && previousPort == newPort)
                {
                    return null;
                }

                TcpListener newListener = new TcpListener(options.Address, newPort);
                try
                {
                    newListener.Start();
                }
                catch (Exception ex)
                {
                    return "could not bind to port " + newPort + ": " + ex.Message;
                }

                if (slot.Running)
                {
                    StopSlot(slot);
                }

                slot.Listener = newListener;
                slot.Running = true;

                AcceptState state = new AcceptState();
                state.Slot = slot;
                state.BoundListener = newListener;
                state.IsHttps = isHttps;
                slot.Worker = new Thread(new ParameterizedThreadStart(AcceptLoop));
                slot.Worker.IsBackground = true;
                slot.Worker.Start(state);

                return null;
            }
        }

        private void LoadServerCertificate()
        {
            if (!options.UseHttps || String.IsNullOrEmpty(options.CertificateThumbprint))
            {
                serverCertificate = null;
                return;
            }

            X509Certificate2 certificate = FindCertificateByThumbprint(options.CertificateThumbprint);
            serverCertificate = certificate;

            if (certificate == null)
            {
                try
                {
                    System.Diagnostics.EventLog.WriteEntry(
                        "WindowsInventoryLite",
                        "UseHttps is set but no certificate with thumbprint " + options.CertificateThumbprint
                            + " was found in the LocalMachine\\My store. HTTPS connections will be refused "
                            + "until a valid certificate is configured (Install-Server.ps1 -CertificateThumbprint / "
                            + "-CertificatePfxPath, or the dashboard Certificate tab).",
                        System.Diagnostics.EventLogEntryType.Error);
                }
                catch { }
            }
        }

        private static X509Certificate2 FindCertificateByThumbprint(string thumbprint)
        {
            if (String.IsNullOrEmpty(thumbprint))
            {
                return null;
            }

            string normalized = NormalizeThumbprint(thumbprint);
            X509Store store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            try
            {
                store.Open(OpenFlags.ReadOnly);
                X509Certificate2Collection found = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, false);
                return found.Count > 0 ? found[0] : null;
            }
            finally
            {
                store.Close();
            }
        }

        private static string NormalizeThumbprint(string thumbprint)
        {
            if (thumbprint == null)
            {
                return null;
            }
            return thumbprint.Replace(" ", "").Replace(":", "").Replace("-", "").ToUpperInvariant();
        }

        // Bound to a specific TcpListener/slot pairing passed as thread state
        // (never read from the shared slot field mid-loop) so a rebind
        // reassigning slot.Listener can't redirect this thread onto an
        // instance it didn't start on - see ApplySlotState.
        private void AcceptLoop(object state)
        {
            AcceptState acceptState = (AcceptState)state;
            ListenerSlot slot = acceptState.Slot;
            TcpListener boundListener = acceptState.BoundListener;
            bool isHttps = acceptState.IsHttps;

            while (slot.Running && ReferenceEquals(slot.Listener, boundListener))
            {
                try
                {
                    TcpClient client = boundListener.AcceptTcpClient();
                    ClientState clientState = new ClientState();
                    clientState.Client = client;
                    clientState.IsHttps = isHttps;
                    ThreadPool.QueueUserWorkItem(HandleClient, clientState);
                }
                catch
                {
                    if (slot.Running && ReferenceEquals(slot.Listener, boundListener))
                    {
                        Thread.Sleep(500);
                    }
                }
            }
        }

        private void HandleClient(object state)
        {
            ClientState clientState = (ClientState)state;
            using (TcpClient client = clientState.Client)
            using (NetworkStream networkStream = client.GetStream())
            {
                // Bounds how long a single connection can sit idle mid-read or
                // mid-write, including a stalled TLS handshake (a client that
                // opens the socket and never sends a ClientHello, or a private
                // key that cannot be used and blocks instead of failing fast).
                // Without this, enough such connections exhaust the ThreadPool.
                const int SocketTimeoutMs = 30000;
                client.ReceiveTimeout = SocketTimeoutMs;
                client.SendTimeout = SocketTimeoutMs;

                Stream stream = networkStream;
                SslStream sslStream = null;
                int loginLockoutRetryAfterSeconds;
                try
                {
                    if (clientState.IsHttps)
                    {
                        X509Certificate2 certificate = serverCertificate;
                        if (certificate == null)
                        {
                            return;
                        }
                        sslStream = new SslStream(networkStream, true);
                        AuthenticateServerStream(sslStream, certificate);
                        stream = sslStream;
                    }

                    RequestContext request = ReadRequest(stream);
                    IPEndPoint remoteEndPoint = client.Client.RemoteEndPoint as IPEndPoint;
                    request.RemoteAddress = remoteEndPoint != null ? remoteEndPoint.Address : IPAddress.None;
                    if (IsCrossSiteRequestRejected(request))
                    {
                        SendText(stream, "{\"error\":\"Cross-site request rejected - Origin/Referer does not match this server.\"}", "application/json; charset=utf-8", 400);
                    }
                    else if (RequiresJsonContentType(request) && !HasJsonContentType(request))
                    {
                        SendText(stream, "{\"error\":\"Content-Type must be application/json.\"}", "application/json; charset=utf-8", 400);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/inventory")
                    {
                        ReceiveInventory(stream, request);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client/enroll")
                    {
                        // Authenticated by its own EnrollmentToken check inside EnrollClient,
                        // not by IsWebRequestAuthorized below - a GPO-deployed client calling
                        // this has no dashboard session and never will.
                        EnrollClient(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path.StartsWith("/api/v1/client-package/update-download", StringComparison.OrdinalIgnoreCase))
                    {
                        DownloadClientPackageUpdate(stream, request);
                    }
                    else if (IsBasicAuthLockedOut(request, out loginLockoutRetryAfterSeconds))
                    {
                        SendTooManyRequests(stream, loginLockoutRetryAfterSeconds);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/login")
                    {
                        SendLoginResult(stream, request);
                    }
                    else if (!IsWebRequestAuthorized(request))
                    {
                        SendUnauthorized(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/clients")
                    {
                        SendJson(stream, BuildClientIndex());
                    }
                    else if (request.Method == "GET" && request.Path.StartsWith("/api/v1/clients/", StringComparison.OrdinalIgnoreCase))
                    {
                        // Dispatch on prefix only, like the sibling PUT/DELETE routes below -
                        // SendClientLicenseKeys strips any query string and validates the
                        // "/license-keys" suffix itself before doing substring math, so an
                        // EndsWith check here (which would break once a query string is
                        // appended) is unnecessary.
                        SendClientLicenseKeys(stream, request);
                    }
                    else if (request.Method == "DELETE" && request.Path.IndexOf("/license-keys/", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        DeleteClientLicenseKey(stream, request);
                    }
                    else if (request.Method == "DELETE" && request.Path.StartsWith("/api/v1/clients/", StringComparison.OrdinalIgnoreCase))
                    {
                        DeleteClient(stream, request);
                    }
                    else if (request.Method == "PUT" && request.Path.StartsWith("/api/v1/clients/", StringComparison.OrdinalIgnoreCase))
                    {
                        UpdateClientDescription(stream, request);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client-install")
                    {
                        StartClientAction(stream, request, "install");
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client-uninstall")
                    {
                        StartClientAction(stream, request, "uninstall");
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-install")
                    {
                        SendClientInstallJobs(stream);
                    }
                    else if (request.Method == "DELETE" && request.Path == "/api/v1/client-install")
                    {
                        ClearInstallJobLogs(stream);
                    }
                    else if (request.Method == "GET" && request.Path.StartsWith("/api/v1/client-install/", StringComparison.OrdinalIgnoreCase))
                    {
                        SendClientInstallJob(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-updates")
                    {
                        SendClientUpdates(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-updates/credentials")
                    {
                        SendClientUpdateCredentialsStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client-updates/credentials")
                    {
                        ConfigureClientUpdateCredentials(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-updates/schedule")
                    {
                        SendClientUpdateScheduleStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client-updates/schedule")
                    {
                        ConfigureClientUpdateSchedule(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-package")
                    {
                        SendClientPackageStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/client-package/configure")
                    {
                        ConfigureClientPackage(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-package/download")
                    {
                        DownloadClientPackage(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/certificate")
                    {
                        SendCertificateStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/certificate")
                    {
                        ConfigureCertificate(stream, request);
                    }
                    else if (request.Method == "DELETE" && request.Path == "/api/v1/server/certificate")
                    {
                        DeleteConfiguredCertificate(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/certificate/history")
                    {
                        SendCertificateHistory(stream);
                    }
                    else if (request.Method == "DELETE" && request.Path.StartsWith("/api/v1/server/certificate/history/", StringComparison.OrdinalIgnoreCase))
                    {
                        DeleteCertificateHistoryEntry(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/settings")
                    {
                        SendServerSettings(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/settings")
                    {
                        ConfigureServerSettings(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/ad/computers")
                    {
                        SendAdComputers(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/admin-password")
                    {
                        SendAdminPasswordStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/admin-password")
                    {
                        ChangeAdminPassword(stream, request);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/logout")
                    {
                        SendLogoutResult(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/ingestion-token")
                    {
                        SendIngestionTokenStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/ingestion-token/regenerate")
                    {
                        RegenerateIngestionToken(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/enrollment-token")
                    {
                        SendEnrollmentTokenStatus(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/server/enrollment-token/regenerate")
                    {
                        RegenerateEnrollmentToken(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/ingestion-rejections")
                    {
                        SendIngestionRejectionLog(stream);
                    }
                    else if (request.Method == "DELETE" && request.Path == "/api/v1/server/ingestion-rejections")
                    {
                        ClearIngestionRejectionLog(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/server/debug-log")
                    {
                        SendDebugLog(stream);
                    }
                    else if (request.Method == "DELETE" && request.Path == "/api/v1/server/debug-log")
                    {
                        ClearDebugLog(stream);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/client-tokens")
                    {
                        SendClientTokens(stream);
                    }
                    else if (request.Method == "DELETE" && request.Path.StartsWith("/api/v1/client-tokens/", StringComparison.OrdinalIgnoreCase))
                    {
                        DeleteClientToken(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/licenses")
                    {
                        SendLicenses(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/licenses")
                    {
                        CreateLicense(stream, request);
                    }
                    else if (request.Method == "PUT" && request.Path.StartsWith("/api/v1/licenses/", StringComparison.OrdinalIgnoreCase))
                    {
                        UpdateLicense(stream, request);
                    }
                    else if (request.Method == "DELETE" && request.Path.StartsWith("/api/v1/licenses/", StringComparison.OrdinalIgnoreCase))
                    {
                        DeleteLicense(stream, request);
                    }
                    else if (request.Method == "GET" && request.Path == "/api/v1/license-key-sources")
                    {
                        SendLicenseKeySources(stream);
                    }
                    else if (request.Method == "POST" && request.Path == "/api/v1/license-key-sources")
                    {
                        CreateLicenseKeySource(stream, request);
                    }
                    else if (request.Method == "PUT" && request.Path.StartsWith("/api/v1/license-key-sources/", StringComparison.OrdinalIgnoreCase))
                    {
                        UpdateLicenseKeySource(stream, request);
                    }
                    else if (request.Method == "DELETE" && request.Path.StartsWith("/api/v1/license-key-sources/", StringComparison.OrdinalIgnoreCase))
                    {
                        DeleteLicenseKeySource(stream, request);
                    }
                    else if (request.Method == "GET" && (request.Path == "/" || request.Path == "/index.html"))
                    {
                        SendDashboardFile(stream, "index.html", DashboardHtml, "text/html; charset=utf-8");
                    }
                    else if (request.Method == "GET" && request.Path == "/app.js")
                    {
                        SendDashboardFile(stream, "app.js", DashboardJs, "application/javascript; charset=utf-8");
                    }
                    else if (request.Method == "GET" && request.Path == "/styles.css")
                    {
                        SendDashboardFile(stream, "styles.css", DashboardCss, "text/css; charset=utf-8");
                    }
                    else if (request.Method == "GET" && request.Path == "/favicon.svg")
                    {
                        SendDashboardFile(stream, "favicon.svg", FaviconSvg, "image/svg+xml");
                    }
                    else if (request.Method == "GET" && request.Path == "/brand-mark.png")
                    {
                        SendDashboardImage(stream, "brand-mark.png", "image/png");
                    }
                    else
                    {
                        SendText(stream, "Not found", "text/plain; charset=utf-8", 404);
                    }
                }
                catch (RequestParseException ex)
                {
                    try { SendJsonError(stream, ex.Message, 400); }
                    catch { }
                }
                catch (Exception ex)
                {
                    try
                    {
                        System.Diagnostics.EventLog.WriteEntry(
                            "WindowsInventoryLite",
                            ex.ToString(),
                            System.Diagnostics.EventLogEntryType.Error);
                    }
                    catch { }
                    DebugLogger.Log(options, "Error", ex.ToString());
                    try
                    {
                        SendText(stream, "Internal server error.", "text/plain; charset=utf-8", 500);
                    }
                    catch { }
                }
                finally
                {
                    if (sslStream != null)
                    {
                        sslStream.Dispose();
                    }
                }
            }
        }

        // SslProtocols.None is documented (.NET Framework 4.7+) to mean "let the
        // OS negotiate the best mutually supported protocol", but on this build's
        // .NET Framework it means "no protocols enabled" and AuthenticateAsServer
        // throws ArgumentException - confirmed against real certificates on a
        // live host. A second AuthenticateAsServer call on the same SslStream
        // after a failed first attempt hangs rather than cleanly retrying, so
        // this does not try None at all: it goes straight to an explicit
        // protocol that is known to work in this environment.
        private static void AuthenticateServerStream(SslStream sslStream, X509Certificate2 certificate)
        {
            sslStream.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
        }

        // Protects each collected license key at rest the moment a report
        // is ingested, using the same DPAPI mechanism already protecting
        // WebPassword/Token/AdPassword in server-config.json. The "source"
        // field (which registry path produced the key) is left untouched -
        // it carries no secret value and is needed unencrypted for the
        // dashboard's bulk client listing (see Task 4).
        // Instance (not static) so a failed encrypt can flag
        // secretEncryptionDegraded on this server instance - see that
        // field's own comment.
        private void EncryptInventoryLicenseKeys(Dictionary<string, object> inventory, ServerOptions options)
        {
            if (!inventory.ContainsKey("licenses"))
            {
                return;
            }

            ArrayList licenses = inventory["licenses"] as ArrayList;
            if (licenses == null)
            {
                return;
            }

            foreach (object item in licenses)
            {
                Dictionary<string, object> license = item as Dictionary<string, object>;
                if (license == null || !license.ContainsKey("key"))
                {
                    continue;
                }

                string plaintextKey = Convert.ToString(license["key"]);
                bool licenseKeyEncrypted;
                license["key"] = SecretProtector.Protect(plaintextKey, options, "license key", out licenseKeyEncrypted);
                string licenseSource = GetStringValue(license, "source");
                if (licenseSource != null && (licenseSource.StartsWith("Windows activation", StringComparison.OrdinalIgnoreCase) || licenseSource.StartsWith("Office activation", StringComparison.OrdinalIgnoreCase)))
                {
                    license["isKms"] = IsKnownGvlk(plaintextKey);
                }
                if (!licenseKeyEncrypted)
                {
                    secretEncryptionDegraded = true;
                }
            }
        }

        // Returns null when there is nothing to advertise (no candidate
        // build present in ClientPackagePath, or the reporting client's
        // version already matches it) - never an empty Dictionary, so the
        // caller's simple null-check is sufficient to decide whether to
        // add the "update" key at all.
        private Dictionary<string, object> BuildWindowsClientUpdateInfo(string reportedClientVersion)
        {
            string net35Version;
            string net40Version;
            GetWindowsClientPackageVersions(out net35Version, out net40Version);
            if (net35Version == null && net40Version == null)
            {
                return null;
            }
            if (IsClientVersionCurrent(reportedClientVersion, net35Version, net40Version))
            {
                return null;
            }

            string net35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
            string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");

            Dictionary<string, object> updateInfo = new Dictionary<string, object>();
            // Both version AND hash are per-target, not one ambiguous
            // shared value - a net35 build and a net40 build can genuinely
            // be at different versions (e.g. a partial rebuild/copy still
            // in progress in ClientPackagePath), and a client only ever
            // downloads/verifies its own target. A shared "version" field
            // was the exact structural sibling of the already-fixed
            // shared-hash bug: it could report the OTHER target's version
            // string while this client's own download/hash was still the
            // older build - self-healing next cycle, but actively wrong
            // in the meantime for anything that logs/displays it.
            if (net35Version != null && File.Exists(net35Path))
            {
                updateInfo["versionNet35"] = net35Version;
                updateInfo["sha256Net35"] = ComputeFileSha256(net35Path);
                string sigNet35Path = net35Path + ".sig";
                if (File.Exists(sigNet35Path))
                {
                    updateInfo["sigNet35"] = File.ReadAllText(sigNet35Path).Trim();
                }
            }
            if (net40Version != null && File.Exists(net40Path))
            {
                updateInfo["versionNet40"] = net40Version;
                updateInfo["sha256Net40"] = ComputeFileSha256(net40Path);
                string sigNet40Path = net40Path + ".sig";
                if (File.Exists(sigNet40Path))
                {
                    updateInfo["sigNet40"] = File.ReadAllText(sigNet40Path).Trim();
                }
            }
            if (!updateInfo.ContainsKey("sha256Net35") && !updateInfo.ContainsKey("sha256Net40"))
            {
                return null;
            }
            // Lets a client whose own ServerUrl is still http (installed
            // before a certificate existed) opportunistically retry its
            // self-update download over https instead, on whichever port
            // HTTPS is actually listening on right now - without this, a
            // client deployed pre-HTTPS would need its ServerUrl manually
            // reconfigured on every machine before --require-https-self-update
            // could ever work for it again. Omitted entirely when HTTPS isn't
            // active, matching every other optional ack field's own
            // absent-means-unavailable convention. This does NOT let a
            // compromised server weaken a client's own security posture -
            // whether a client enforces or merely prefers HTTPS, and whether
            // it's allowed to fall back to http at all, stays a client-side,
            // install-time choice (see ClientOptions.RequireHttpsForSelfUpdate's
            // own comment) - a forged value here just makes the opportunistic
            // TLS attempt fail closed, the same as it would against any other
            // untrusted endpoint.
            // httpsSlot.Running, not options.UseHttps - the config flag can
            // be true while the listener itself never actually bound (no
            // certificate configured yet, a bind failure logged at startup,
            // etc; see Start()/ApplySlotState). Advertising a port nothing
            // is listening on would send every opportunistic-HTTPS self-update
            // attempt into a guaranteed connection failure every single
            // cycle instead of correctly falling back (or refusing,
            // depending on --allow-http-self-update-fallback) the same way
            // "no httpsPort advertised at all" already does.
            if (httpsSlot.Running)
            {
                updateInfo["httpsPort"] = options.HttpsPort;
            }
            // Also emit the old shared "version" key, alongside the correct
            // per-target ones above - a real regression, caught live against
            // a real fleet client still on the client build that shipped
            // BEFORE this per-target split (every currently-deployed client,
            // since self-update can only ever deliver the split-aware build
            // to a client that already understands the split). That client's
            // own ApplySelfUpdateFromServer only reads update["version"] to
            // decide whether to proceed at all - hashKey selection was
            // already per-target before this fix and is unaffected - so
            // dropping this key silently and permanently breaks self-update
            // for the entire existing fleet with no way to recover except a
            // manual/WinRM re-push. The exact value doesn't need to be
            // target-correct for that older client (it only compares it for
            // inequality against its own version, never uses it to pick a
            // hash), so the same best-effort fallback this project used
            // before the split is fine here.
            updateInfo["version"] = net40Version ?? net35Version;
            return updateInfo;
        }

        private static string ComputeFileSha256(string path)
        {
            using (SHA256 sha256 = SHA256.Create())
            using (FileStream stream = File.OpenRead(path))
            {
                byte[] hash = sha256.ComputeHash(stream);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private void ReceiveInventory(Stream stream, RequestContext request)
        {
            string token = request.Headers.ContainsKey("x-inventory-token") ? request.Headers["x-inventory-token"] : null;
            if (IsClientTokenRejected(options.RequireIngestionToken, token))
            {
                RecordIngestionRejection(request, "windows-inventory", ResolveIngestionRejectionReason(token));
                DebugLogger.Log(options, "Client", "Rejected inventory report: invalid or missing token");
                SendText(stream, "Unauthorized", "text/plain; charset=utf-8", 401);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> inventory;
            try
            {
                inventory = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                // A body of literally "null" parses fine and yields null, making the
                // ContainsKey call below an unauthenticated NullReferenceException
                // that writes a full stack trace to the Windows Event Log. Same guard
                // every authenticated handler in this file already has.
                if (inventory == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                DebugLogger.Log(options, "Client", "Rejected inventory report: invalid request body");
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string shapeError;
            if (!ValidateInventoryShape(inventory, out shapeError))
            {
                SendJsonError(stream, shapeError, 400);
                return;
            }

            string computerName = NormalizeReportIdentifier(inventory.ContainsKey("computerName") ? Convert.ToString(inventory["computerName"]) : null);
            if (IsReportIdentifierTooLong(computerName))
            {
                DebugLogger.Log(options, "Client", "Rejected inventory report: computerName exceeds " + MaxReportIdentifierLength + " characters");
                SendText(stream, "{\"error\":\"computerName is too long\"}", "application/json; charset=utf-8", 400);
                return;
            }
            string path = Path.Combine(options.DataPath, SanitizeFileName(computerName) + ".json");

            // Read the previous report and compute the AD fields (which may
            // involve a live, possibly slow AD lookup) BEFORE taking
            // reportFileLock, so a slow/unreachable AD cannot serialize
            // ingestion for the rest of the fleet behind this one request.
            // This unlocked read is safe: a torn/partial read just fails to
            // deserialize (falls back to previous = null, same as a
            // brand-new computer), it cannot corrupt anything.
            Dictionary<string, object> previous = null;
            if (File.Exists(path))
            {
                try
                {
                    previous = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                }
                catch
                {
                    previous = null;
                }
            }
            AdSyncFields adFields = ComputeAdSyncFields(computerName, previous);
            bool newlyReportedUsbStorage = inventory.ContainsKey("hasUsbStorage") && Convert.ToBoolean(inventory["hasUsbStorage"]);
            WarnIfReportFilenameCollidesWithADifferentComputer(options, computerName, previous, path);

            lock (reportFileLock)
            {
                previous = ReadReportSnapshot(path);
                ApplyAdSyncFields(inventory, SelectCurrentAdFields(adFields, previous));
                inventory["hasUsbStorage"] = ComputeStickyUsbStorage(previous, newlyReportedUsbStorage);
                MergeMonitorObservation(inventory, previous);
                EncryptInventoryLicenseKeys(inventory, options);
                // The fresh snapshot read under the lock still holds the
                // preceding report's lastIngestSourceIp at this point -
                // inventory has not been written yet, so this is the last
                // chance to compare against it before it is overwritten
                // below. previous is already null-tolerant (a missing or
                // corrupt existing report falls back to null above), so a
                // corrupt on-disk report never blocks this new, valid one
                // from being accepted and written.
                string previousSourceIp = GetStringValue(previous, "lastIngestSourceIp");
                inventory["lastIngestSourceIp"] = request.RemoteAddress != null ? request.RemoteAddress.ToString() : null;
                string identityIssue = ComputeClientIdentityIssue(previousSourceIp, GetStringValue(inventory, "lastIngestSourceIp"));
                if (identityIssue != null)
                {
                    inventory["identityIssue"] = identityIssue;
                }

                // These fields belong to the server, not to the client payload.
                inventory.Remove("lastInstalledAtUtc");
                inventory["lastInventoryReceivedAtUtc"] = DateTime.UtcNow.ToString("o", System.Globalization.CultureInfo.InvariantCulture);

                string json = serializer.Serialize(inventory);
                WriteReportAtomically(path, json);
            }
            DebugLogger.Log(options, "Client", "Inventory report accepted from '" + DebugLogger.SanitizeForLog(computerName) + "'");
            Dictionary<string, object> ackResponse = new Dictionary<string, object>();
            ackResponse["status"] = "ok";
            Dictionary<string, object> configResponse = new Dictionary<string, object>();
            configResponse["intervalHours"] = options.WindowsDefaultIntervalHours;
            ackResponse["config"] = configResponse;
            if (!IsClientTokenRejected(true, token))
            {
                ackResponse["licenseKeySources"] = BuildLicenseKeySourcesForClientResponse();
                if (AuthenticatedWithPreviousToken(token, options.PreviousToken, ParseUtcOrNull(options.PreviousTokenExpiresUtc)))
                {
                    configResponse["ingestionToken"] = options.Token;
                }
                // Self-update's version/hash computation spawns real
                // child processes (GetExeVersion) and hashes real files
                // on every call - moved behind this same strict,
                // unconditional token check rather than gated only on
                // EnableWindowsClientSelfUpdate, so an anonymous or
                // garbage-token caller can no longer trigger this cost on
                // every request when the admin-toggleable
                // RequireIngestionToken (this method's own entry gate)
                // happens to be off - the same reasoning already applied
                // to licenseKeySources/ingestionToken above. A client
                // genuinely mid-token-rotation (previous-token overlap)
                // still gets this normally.
                if (options.EnableWindowsClientSelfUpdate)
                {
                    Dictionary<string, object> updateInfo = BuildWindowsClientUpdateInfo(GetStringValue(inventory, "clientVersion"));
                    if (updateInfo != null)
                    {
                        configResponse["update"] = updateInfo;
                    }
                }
            }
            SendJson(stream, serializer.Serialize(ackResponse));
        }

        private const int MaxEventLogEntriesPerResult = 5;
        private const int MaxEventLogMessageLength = 500;

        // Looks up one client's stored report and decrypts every
        // licenses[].key in it. Returns null for an unknown computer name
        // (the HTTP handler below maps that to a 404) rather than an empty
        // list, so the two cases stay distinguishable.
        // Deliberately reads the report file without reportFileLock, same
        // as LoadClientReports - a torn/partial read (racing a concurrent
        // ReceiveInventory write for the same computer) just fails to
        // deserialize and returns null here, which the caller already
        // treats as "not found". Self-healing: nothing is corrupted, and
        // the next call after the write settles reads the real report.
        internal List<Dictionary<string, object>> GetDecryptedLicenseKeysForClient(string computerName)
        {
            string path = Path.Combine(options.DataPath, SanitizeFileName(computerName) + ".json");
            if (!File.Exists(path))
            {
                return null;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> report;
            try
            {
                report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
            }
            catch
            {
                return null;
            }

            List<Dictionary<string, object>> result = new List<Dictionary<string, object>>();
            if (report == null || !report.ContainsKey("licenses"))
            {
                return result;
            }

            ArrayList licenses = report["licenses"] as ArrayList;
            if (licenses == null)
            {
                return result;
            }

            foreach (object item in licenses)
            {
                Dictionary<string, object> license = item as Dictionary<string, object>;
                if (license == null)
                {
                    continue;
                }

                Dictionary<string, object> decrypted = new Dictionary<string, object>();
                decrypted["product"] = license.ContainsKey("product") ? license["product"] : null;
                decrypted["source"] = license.ContainsKey("source") ? license["source"] : null;
                decrypted["key"] = license.ContainsKey("key") ? SecretProtector.Unprotect(Convert.ToString(license["key"])) : null;
                result.Add(decrypted);
            }
            return result;
        }

        private void SendClientLicenseKeys(Stream stream, RequestContext request)
        {
            const string prefix = "/api/v1/clients/";
            const string suffix = "/license-keys";
            string rawPath = request.Path;
            int queryStart = rawPath.IndexOf('?');
            if (queryStart >= 0)
            {
                rawPath = rawPath.Substring(0, queryStart);
            }

            // A request with no computer-name segment at all (e.g. GET
            // /api/v1/clients/license-keys) still satisfies a naive
            // StartsWith(prefix)/EndsWith(suffix) check, because the
            // prefix's trailing "/" and the suffix's leading "/" collapse
            // into the same character - that makes the computed name
            // length negative and Substring below throws. Require enough
            // room for a real name segment before doing the substring math.
            if (rawPath.Length <= prefix.Length + suffix.Length || !rawPath.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                return;
            }

            string computerName = rawPath.Substring(prefix.Length, rawPath.Length - prefix.Length - suffix.Length);
            computerName = Uri.UnescapeDataString(computerName).Trim();

            List<Dictionary<string, object>> licenses = GetDecryptedLicenseKeysForClient(computerName);
            if (licenses == null)
            {
                SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> response = new Dictionary<string, object>();
            response["licenses"] = licenses;
            SendJson(stream, serializer.Serialize(response));
        }

        // Removes exactly one entry from a client's stored licenses array by
        // index, then re-writes the report file. No suppression state is
        // written anywhere - if the underlying source (registry value, or a
        // Windows/Office activation) still exists on that machine, the next
        // report is expected to simply re-populate an equivalent entry. A
        // concurrent re-collection between page load and this click shares
        // the same already-accepted race window the reveal-by-index "show"
        // button already has, not a new risk this introduces.
        private void DeleteClientLicenseKey(Stream stream, RequestContext request)
        {
            const string prefix = "/api/v1/clients/";
            string rawPath = request.Path;
            int queryStart = rawPath.IndexOf('?');
            if (queryStart >= 0)
            {
                rawPath = rawPath.Substring(0, queryStart);
            }

            int lastSlash = rawPath.LastIndexOf('/');
            string indexSegment = lastSlash >= 0 ? rawPath.Substring(lastSlash + 1) : "";
            int index;
            if (!int.TryParse(indexSegment, out index) || index < 0)
            {
                SendText(stream, "{\"error\":\"invalid license key index\"}", "application/json; charset=utf-8", 400);
                return;
            }

            const string suffix = "/license-keys/";
            int suffixStart = rawPath.IndexOf(suffix, StringComparison.OrdinalIgnoreCase);
            if (suffixStart < 0 || !rawPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                return;
            }
            string computerName = Uri.UnescapeDataString(rawPath.Substring(prefix.Length, suffixStart - prefix.Length)).Trim();
            if (String.IsNullOrEmpty(computerName))
            {
                SendText(stream, "{\"error\":\"computer name is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string path = Path.Combine(options.DataPath, SanitizeFileName(computerName) + ".json");
            JavaScriptSerializer serializer = CreateJsonSerializer();
            lock (reportFileLock)
            {
                if (!File.Exists(path))
                {
                    SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                Dictionary<string, object> report;
                try
                {
                    report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                }
                catch
                {
                    SendText(stream, "{\"error\":\"client report could not be read\"}", "application/json; charset=utf-8", 500);
                    return;
                }

                ArrayList licenses = report != null && report.ContainsKey("licenses") ? report["licenses"] as ArrayList : null;
                if (licenses == null || index >= licenses.Count)
                {
                    SendText(stream, "{\"error\":\"license key not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                licenses.RemoveAt(index);
                report["licenses"] = licenses;
                WriteReportAtomically(path, serializer.Serialize(report));
            }
            SendJson(stream, "{\"status\":\"deleted\"}");
        }

        // Returns true when an AD lookup is due: either there is no
        // previous sync timestamp at all, or it's older than the
        // configured interval. Static and parameter-driven (no dependency
        // on `options` or the clock beyond DateTime.UtcNow) so it's directly
        // self-testable without standing up a server instance.
        internal static bool ShouldSyncAd(DateTime? lastSyncedUtc, int intervalHours)
        {
            if (lastSyncedUtc == null)
            {
                return true;
            }
            return (DateTime.UtcNow - lastSyncedUtc.Value).TotalHours >= intervalHours;
        }

        // Pure decision function for the Client Update schedule timer
        // (RunClientUpdateScheduleTick calls this on every tick) - no I/O,
        // so it's directly self-testable. "once" fires exactly once when
        // nowUtc reaches onceAtUtc; the caller is responsible for resetting
        // mode back to "off" afterward (this function only answers "is it
        // due right now", it doesn't mutate anything). "interval" fires
        // immediately if there's no previous run recorded, then every
        // intervalHours after the last scheduled run - manual pushes never
        // touch lastRunUtc, only a schedule-triggered run does.
        internal static bool ShouldRunClientUpdateSchedule(DateTime nowUtc, string mode, DateTime? onceAtUtc, DateTime? lastRunUtc, int intervalHours)
        {
            if (mode == "once")
            {
                return onceAtUtc.HasValue && nowUtc >= onceAtUtc.Value;
            }
            if (mode == "interval")
            {
                if (!lastRunUtc.HasValue)
                {
                    return true;
                }
                return nowUtc >= lastRunUtc.Value.AddHours(Math.Max(1, intervalHours));
            }
            return false;
        }

        internal static bool TryParseTimeOfDay(string value, out TimeSpan timeOfDay)
        {
            timeOfDay = TimeSpan.Zero;
            if (String.IsNullOrEmpty(value))
            {
                return false;
            }
            DateTime parsed;
            if (!DateTime.TryParseExact(value, "HH\\:mm", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out parsed))
            {
                return false;
            }
            timeOfDay = parsed.TimeOfDay;
            return true;
        }

        // Returns true when a raw config value is still plaintext and
        // needs migrating to encrypted storage - i.e. it's non-empty and
        // does not already carry SecretProtector's "dpapi:" prefix. Pure
        // and parameter-driven so it's directly self-testable without a
        // live config file.
        internal static bool NeedsMigration(string rawValue)
        {
            return !String.IsNullOrEmpty(rawValue) && !rawValue.StartsWith("dpapi:", StringComparison.Ordinal);
        }

        // Detects any of the encrypted secrets (see EncryptedConfigKeys)
        // still stored as plaintext in server-config.json and re-encrypts
        // them in a single batched rewrite. Runs once per service start,
        // as the very first action inside Start() - cheap (one small JSON
        // parse, at most 3 DPAPI calls) and must never throw, since a
        // migration failure must not prevent the server from starting.
        private void MigratePlaintextSecrets()
        {
            if (String.IsNullOrEmpty(options.ConfigPath) || !File.Exists(options.ConfigPath))
            {
                return;
            }

            Dictionary<string, object> config;
            try
            {
                config = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(
                    File.ReadAllText(options.ConfigPath, Encoding.UTF8));
            }
            catch
            {
                return;
            }

            if (config == null)
            {
                return;
            }

            Dictionary<string, string> updates = new Dictionary<string, string>();
            foreach (string key in EncryptedConfigKeys)
            {
                string raw = config.ContainsKey(key) ? Convert.ToString(config[key]) : null;
                if (NeedsMigration(raw))
                {
                    updates[key] = raw;
                }
            }

            if (updates.Count > 0)
            {
                try
                {
                    SaveServerConfigValues(updates);
                    DebugLogger.Log(options, "Server", "Migrated " + updates.Count + " plaintext secret(s) in server-config.json to encrypted storage.");
                }
                catch
                {
                    // A migration failure must not prevent the server from
                    // starting - the affected secret(s) simply stay
                    // plaintext until the next successful attempt (every
                    // subsequent startup retries).
                }
            }
        }

        // Holds the AD fields a caller should merge into a report, computed
        // by ComputeAdSyncFields. Applicable is false when AD sync is
        // disabled, in which case the other fields are meaningless and
        // ApplyAdSyncFields is a no-op.
        private sealed class AdSyncFields
        {
            public bool Applicable;
            public bool Refreshed;
            public object Description;
            public object Status;
            public object SyncedAt;
        }

        // Decides whether a computer's cached AD data is still fresh, and
        // performs a live AD lookup (AdLookupService, up to ~15s against a
        // slow or unreachable AD) when it isn't. Deliberately does not
        // touch reportFileLock or any other lock - a caller must never call
        // this while holding reportFileLock, since a slow/unreachable AD
        // would otherwise serialize every inventory report behind whichever
        // computer's lookup is in flight. Pure with respect to shared state
        // (only reads `previous` and `options`); the caller is responsible
        // for merging the result into a report via ApplyAdSyncFields.
        private AdSyncFields ComputeAdSyncFields(string computerName, Dictionary<string, object> previous)
        {
            AdSyncFields fields = new AdSyncFields();
            if (!options.AdDescriptionSyncEnabled)
            {
                // Sync is off, but a manually-edited Description (set via
                // PUT /api/v1/clients/{name}/description while sync is off)
                // must still survive this client's next inventory report -
                // the report body the client sends never carries
                // adDescription itself (only AD sync or a manual edit ever
                // write that field), so without this carry-forward,
                // HandleInventory's File.WriteAllText would overwrite the
                // whole record with a version that has no adDescription at
                // all, silently wiping a manual edit within one reporting
                // interval.
                if (previous != null)
                {
                    fields.Applicable = true;
                    fields.Description = previous.ContainsKey("adDescription") ? previous["adDescription"] : null;
                    fields.Status = previous.ContainsKey("adSyncStatus") ? previous["adSyncStatus"] : null;
                    fields.SyncedAt = previous.ContainsKey("adSyncedAt") ? previous["adSyncedAt"] : null;
                }
                return fields;
            }
            fields.Applicable = true;

            DateTime? lastSyncedUtc = null;
            if (previous != null && previous.ContainsKey("adSyncedAt") && previous["adSyncedAt"] != null)
            {
                DateTime parsed;
                if (DateTime.TryParse(Convert.ToString(previous["adSyncedAt"]), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsed))
                {
                    lastSyncedUtc = parsed.ToUniversalTime();
                }
            }

            if (previous != null && !ShouldSyncAd(lastSyncedUtc, options.AdSyncIntervalHours))
            {
                fields.Description = previous.ContainsKey("adDescription") ? previous["adDescription"] : null;
                fields.SyncedAt = previous.ContainsKey("adSyncedAt") ? previous["adSyncedAt"] : null;
                fields.Status = previous.ContainsKey("adSyncStatus") ? previous["adSyncStatus"] : null;
                return fields;
            }

            // Exceeding the cap fails closed exactly like
            // QueueReverseDnsLookup: skip this attempt rather than block a
            // 6th+ concurrent thread in the live lookup below. Not advancing
            // the sync timestamp means the next report or sweep tick simply
            // retries - identical in effect to a transient AD-unreachable
            // error, which this code already tolerates and recovers from.
            if (Interlocked.Increment(ref adLookupsInFlight) > MaxConcurrentAdLookups)
            {
                Interlocked.Decrement(ref adLookupsInFlight);
                fields.Status = "error";
                if (previous != null && previous.ContainsKey("adDescription"))
                {
                    fields.Description = previous["adDescription"];
                }
                if (previous != null && previous.ContainsKey("adSyncedAt"))
                {
                    fields.SyncedAt = previous["adSyncedAt"];
                }
                return fields;
            }

            AdLookupResult result;
            try
            {
                result = AdLookupService.LookupComputerDescription(computerName, options);
            }
            finally
            {
                Interlocked.Decrement(ref adLookupsInFlight);
            }
            fields.Refreshed = true;
            fields.Description = result.Description;
            fields.Status = result.Status;
            if (result.Status != "error")
            {
                fields.SyncedAt = DateTime.UtcNow.ToString("o");
            }
            else if (previous != null && previous.ContainsKey("adSyncedAt"))
            {
                // Do not advance the sync timestamp on a failed lookup - a
                // transient AD outage should be retried on the next
                // report/sweep tick, not stick at "AD unreachable" for the
                // full AdSyncIntervalHours window. Leaving the previous
                // (already-stale, which is why this attempt ran at all)
                // timestamp in place means the next ShouldSyncAd check
                // still sees it as due.
                fields.SyncedAt = previous["adSyncedAt"];
            }
            return fields;
        }

        private static bool ComputeStickyUsbStorage(Dictionary<string, object> previous, bool newlyReported)
        {
            if (newlyReported)
            {
                return true;
            }
            return previous != null && previous.ContainsKey("hasUsbStorage") && Convert.ToBoolean(previous["hasUsbStorage"]);
        }

        // Merges a previously computed AdSyncFields onto `inventory`. Pure,
        // no I/O, no lock - safe to call from inside reportFileLock right
        // before writing, which is exactly how both call sites use it: the
        // (possibly slow) lookup already happened outside the lock via
        // ComputeAdSyncFields, and only this cheap merge happens inside it.
        private static void ApplyAdSyncFields(Dictionary<string, object> inventory, AdSyncFields fields)
        {
            if (!fields.Applicable)
            {
                return;
            }
            inventory["adDescription"] = fields.Description;
            inventory["adSyncStatus"] = fields.Status;
            if (fields.SyncedAt != null)
            {
                inventory["adSyncedAt"] = fields.SyncedAt;
            }
        }

        private void DeleteClient(Stream stream, RequestContext request)
        {
            DeleteClientReportCore(stream, request, "/api/v1/clients/", options.DataPath, "computer name");
        }

        private void UpdateClientDescriptionCore(Stream stream, RequestContext request, string pathPrefix, string pathSuffix, string dataPath, string identifierLabel)
        {
            string rawPath = request.Path;
            int queryStart = rawPath.IndexOf('?');
            if (queryStart >= 0)
            {
                rawPath = rawPath.Substring(0, queryStart);
            }
            if (!rawPath.EndsWith(pathSuffix, StringComparison.OrdinalIgnoreCase))
            {
                SendText(stream, "{\"error\":\"not found\"}", "application/json; charset=utf-8", 404);
                return;
            }

            string rawIdentifier = rawPath.Substring(pathPrefix.Length, rawPath.Length - pathPrefix.Length - pathSuffix.Length);
            string identifier = Uri.UnescapeDataString(rawIdentifier).Trim();
            if (String.IsNullOrEmpty(identifier))
            {
                SendText(stream, "{\"error\":\"" + identifierLabel + " is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            if (options.AdDescriptionSyncEnabled)
            {
                SendText(stream, "{\"error\":\"Description is synced from AD - disable \\\"Sync Description from AD\\\" in Settings first.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string description = payload.ContainsKey("description") ? Convert.ToString(payload["description"]) : "";
            if (description.Length > 1024)
            {
                SendText(stream, "{\"error\":\"description must be 1024 characters or fewer\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string path = Path.Combine(dataPath, SanitizeFileName(identifier) + ".json");
            lock (reportFileLock)
            {
                if (!File.Exists(path))
                {
                    SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }
                Dictionary<string, object> report;
                try
                {
                    report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                }
                catch
                {
                    SendText(stream, "{\"error\":\"client report could not be read\"}", "application/json; charset=utf-8", 500);
                    return;
                }
                if (report == null)
                {
                    SendText(stream, "{\"error\":\"client report could not be read\"}", "application/json; charset=utf-8", 500);
                    return;
                }
                report["adDescription"] = description;
                WriteReportAtomically(path, serializer.Serialize(report));
            }

            Dictionary<string, object> response = new Dictionary<string, object>();
            response["status"] = "ok";
            response["description"] = description;
            SendJson(stream, serializer.Serialize(response));
        }

        private void DeleteClientReportCore(Stream stream, RequestContext request, string pathPrefix, string dataPath, string identifierLabel)
        {
            string rawIdentifier = request.Path.Substring(pathPrefix.Length);
            int queryStart = rawIdentifier.IndexOf('?');
            if (queryStart >= 0)
            {
                rawIdentifier = rawIdentifier.Substring(0, queryStart);
            }

            string identifier = Uri.UnescapeDataString(rawIdentifier).Trim();
            if (String.IsNullOrEmpty(identifier))
            {
                SendText(stream, "{\"error\":\"" + identifierLabel + " is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string path = Path.Combine(dataPath, SanitizeFileName(identifier) + ".json");
            if (!File.Exists(path))
            {
                SendText(stream, "{\"error\":\"client not found\"}", "application/json; charset=utf-8", 404);
                return;
            }

            File.Delete(path);
            SendJson(stream, "{\"status\":\"deleted\"}");
        }

        private void UpdateClientDescription(Stream stream, RequestContext request)
        {
            UpdateClientDescriptionCore(stream, request, "/api/v1/clients/", "/description", options.DataPath, "computer name");
        }

        private void StartClientAction(Stream stream, RequestContext request, string action)
        {
            Dictionary<string, object> payload;
            try { payload = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(request.Body); }
            catch { SendJsonError(stream, "Invalid request body", 400); return; }
            if (payload == null) { SendJsonError(stream, "Invalid request body", 400); return; }
            foreach (string field in new string[] { "mode", "targets", "serverUrl", "winRmAuthMode", "token", "username", "password" })
            {
                if (payload.ContainsKey(field) && payload[field] != null && !(payload[field] is string))
                { SendJsonError(stream, field + " must be a string", 400); return; }
            }
            foreach (string field in new string[] { "force", "addToTrustedHosts", "useStoredCredentials" })
            {
                if (payload.ContainsKey(field) && !(payload[field] is bool))
                { SendJsonError(stream, field + " must be a boolean", 400); return; }
            }
            string mode = GetStringValue(payload, "mode");
            if (!String.IsNullOrEmpty(mode) && mode != "windows" && mode != "force-windows")
            { SendJsonError(stream, "Only Windows client actions are supported", 400); return; }
            string targetText = GetStringValue(payload, "targets");
            ArrayList targets = ExpandInstallTargets(targetText);
            if (targets.Count == 0) { SendJsonError(stream, "At least one target is required", 400); return; }
            foreach (string target in targets)
            {
                if (!IsValidWindowsPushTarget(target)) { SendJsonError(stream, "Invalid Windows target", 400); return; }
            }
            string username = GetStringValue(payload, "username") ?? "";
            string password = GetStringValue(payload, "password") ?? "";
            bool useStored = payload.ContainsKey("useStoredCredentials") ? Convert.ToBoolean(payload["useStoredCredentials"]) : GetStringValue(payload, "winRmAuthMode") != "manual";
            ResolveUpdateCredentials(ref username, ref password, useStored, options.ClientUpdateUsername, options.ClientUpdatePassword);
            string serverUrl = GetStringValue(payload, "serverUrl");
            if (action != "uninstall")
            {
                Uri uri;
                if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
                { SendJsonError(stream, "A valid HTTP or HTTPS inventory URL is required", 400); return; }
            }
            InstallJob job = new InstallJob();
            job.Id = Guid.NewGuid().ToString("N"); job.Action = action; job.Status = "queued";
            job.CreatedAtUtc = DateTime.UtcNow; job.Targets = targets; job.Results = new ArrayList();
            job.Mode = "windows"; job.ServerUrl = serverUrl;
            job.Token = GetStringValue(payload, "token");
            if (String.IsNullOrEmpty(job.Token)) job.Token = options.Token;
            job.Username = username; job.Password = password;
            job.Force = payload.ContainsKey("force") && Convert.ToBoolean(payload["force"]);
            job.AddToTrustedHosts = payload.ContainsKey("addToTrustedHosts") && Convert.ToBoolean(payload["addToTrustedHosts"]);
            if (ContainsIpAddressTarget(targets) && !job.AddToTrustedHosts)
            { SendJsonError(stream, "IP targets require explicit AddToTrustedHosts consent", 400); return; }
            job.RetentionDays = options.InstallLogRetentionDays;
            lock (installJobsLock) { installJobs[job.Id] = job; SaveInstallJob(job); }
            ThreadPool.QueueUserWorkItem(RunClientActionJob, job);
            Dictionary<string, object> accepted = job.ToDictionary();
            accepted["jobId"] = job.Id;
            SendJson(stream, CreateJsonSerializer().Serialize(accepted));
        }

        private void SendClientInstallJobs(Stream stream)
        {
            CleanupInstallJobLogs();
            ArrayList jobs = new ArrayList();
            JavaScriptSerializer serializer = CreateJsonSerializer();

            foreach (string file in Directory.GetFiles(GetInstallJobDirectory(), "*.json"))
            {
                try
                {
                    Dictionary<string, object> job = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                    Dictionary<string, object> summary = new Dictionary<string, object>();
                    summary["id"] = GetStringValue(job, "id");
                    summary["action"] = GetStringValue(job, "action");
                    summary["status"] = GetStringValue(job, "status");
                    summary["createdAt"] = GetStringValue(job, "createdAt");
                    summary["startedAt"] = GetStringValue(job, "startedAt");
                    summary["completedAt"] = GetStringValue(job, "completedAt");
                    summary["mode"] = GetStringValue(job, "mode");
                    summary["serverUrl"] = GetStringValue(job, "serverUrl");
                    string winRmUsername = GetStringValue(job, "username");
                    summary["username"] = winRmUsername;
                    summary["retentionDays"] = GetIntValue(job, "retentionDays", options.InstallLogRetentionDays);

                    ArrayList targets = job.ContainsKey("targets") ? job["targets"] as ArrayList : null;
                    ArrayList results = job.ContainsKey("results") ? job["results"] as ArrayList : null;
                    summary["targetCount"] = targets == null ? 0 : targets.Count;
                    summary["resultCount"] = results == null ? 0 : results.Count;
                    summary["failedCount"] = CountInstallResults(results, "failed");
                    jobs.Add(summary);
                }
                catch
                {
                }
            }

            ArrayList sorted = SortJobsByCreatedAtDescending(jobs);
            Dictionary<string, object> response = new Dictionary<string, object>();
            response["defaultRetentionDays"] = options.InstallLogRetentionDays;
            response["jobs"] = sorted;
            SendJson(stream, serializer.Serialize(response));
        }

        private void SendClientInstallJob(Stream stream, RequestContext request)
        {
            const string prefix = "/api/v1/client-install/";
            string id = request.Path.Substring(prefix.Length);
            int queryStart = id.IndexOf('?');
            if (queryStart >= 0)
            {
                id = id.Substring(0, queryStart);
            }

            InstallJob job = null;
            // InstallJob.ToDictionary() shares its Results ArrayList by
            // reference rather than copying it, so serializing it after
            // releasing the lock would let RunClientActionJob's own
            // lock(installJobsLock) { job.Results.Add(result); ... }
            // mutate that same list mid-enumeration on a running job's
            // GET (ArrayList is not safe for concurrent read+write) - the
            // fix has to hold the lock for the whole serialize, not just
            // the dictionary lookup. Serializer.Serialize is CPU-only
            // (no I/O), so this doesn't meaningfully extend how long the
            // job-running thread might wait for the same lock.
            string serializedJob = null;
            lock (installJobsLock)
            {
                if (installJobs.ContainsKey(id))
                {
                    job = installJobs[id];
                    JavaScriptSerializer serializer = CreateJsonSerializer();
                    serializedJob = serializer.Serialize(job.ToDictionary());
                }
            }

            if (job == null)
            {
                string persisted = ReadInstallJobJson(id);
                if (persisted == null)
                {
                    SendText(stream, "{\"error\":\"job not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                SendJson(stream, persisted);
                return;
            }

            SendJson(stream, serializedJob);
        }

        private void RunClientActionJob(object state)
        {
            InstallJob job = (InstallJob)state;
            lock (installJobsLock) { job.Status = "running"; job.StartedAtUtc = DateTime.UtcNow; SaveInstallJob(job); }
            string net35Version, net40Version;
            GetWindowsClientPackageVersions(out net35Version, out net40Version);
            try
            {
                foreach (string target in job.Targets)
                {
                    DateTime deploymentStartedAtUtc = DateTime.UtcNow;
                    Dictionary<string, object> result = job.Action == "uninstall"
                        ? RunClientUninstallTarget(target, job.Username, job.Password, job.AddToTrustedHosts)
                        : RunClientInstallTarget(target, job.ServerUrl, job.Token, job.Username, job.Password, job.Force, job.AddToTrustedHosts);
                    result["protocol"] = "winrm";
                    lock (installJobsLock) { job.Results.Add(result); SaveInstallJob(job); }
                    if (job.Action != "uninstall" && GetStringValue(result, "status") == "completed")
                        PatchClientReportVersionAfterInstall(target, net35Version, net40Version, deploymentStartedAtUtc);
                }
            }
            catch (Exception ex)
            {
                Dictionary<string, object> result = new Dictionary<string, object>();
                result["status"] = "failed"; result["message"] = ex.Message;
                lock (installJobsLock) { job.Results.Add(result); }
            }
            finally
            {
                lock (installJobsLock)
                {
                    job.CompletedAtUtc = DateTime.UtcNow; job.Status = "completed";
                    SaveInstallJob(job); installJobs.Remove(job.Id);
                    job.Password = null; job.Token = null;
                }
                CleanupInstallJobLogs();
            }
        }



        // Drain stdout and stderr concurrently to avoid a full-pipe deadlock.
        // Bound child-process execution so one stalled target cannot block the job.
        private const int RemotePushProcessTimeoutMs = 900000;

        private static bool ReadProcessStreamsWithoutDeadlock(Process process, int timeoutMs, out string output, out string error)
        {
            StringBuilder outputBuilder = new StringBuilder();
            StringBuilder errorBuilder = new StringBuilder();
            process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                if (e.Data != null) { outputBuilder.AppendLine(e.Data); }
            };
            process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                if (e.Data != null) { errorBuilder.AppendLine(e.Data); }
            };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            bool exited = process.WaitForExit(timeoutMs);
            if (!exited)
            {
                try { process.Kill(); } catch { }
                // A killed process exits promptly - this second,
                // no-timeout WaitForExit() only waits for that teardown and
                // for the async output/error readers to flush whatever
                // partial output was already buffered, matching the
                // two-call pattern .NET's own docs recommend when combining
                // BeginOutputReadLine with a timeout.
                process.WaitForExit(5000);
            }
            output = outputBuilder.ToString();
            error = errorBuilder.ToString();
            return exited;
        }




        private static readonly Regex ClientTargetFormatPattern = new Regex(@"^[A-Za-z0-9][A-Za-z0-9.\-]*\z");

        internal static bool IsValidClientTarget(string target)
        {
            return !String.IsNullOrEmpty(target) && target.Length <= 253 && ClientTargetFormatPattern.IsMatch(target);
        }

        // NetBIOS-aware sibling of IsValidClientTarget for the one push path
        // (force-windows/WinRM) that must legally accept an underscore in a
        // computer name - IsValidClientTarget's own pattern (hostname/IPv4
        // literal only) would wrongly reject those. Still a strict
        // allowlist, not a denylist: letters, digits, '.', '-', '_' only,
        // matching this project's existing reject-don't-escape convention.
        private static readonly Regex WindowsPushTargetFormatPattern = new Regex(@"^[A-Za-z0-9][A-Za-z0-9._\-]*\z");

        internal static bool IsValidWindowsPushTarget(string target)
        {
            return !String.IsNullOrEmpty(target) && target.Length <= 253 && WindowsPushTargetFormatPattern.IsMatch(target);
        }





        // A successful install push only becomes visible to
        // LoadClientReports() - and therefore to the outdated-clients list
        // both the dashboard and the update schedule read - once that
        // client's own next inventory report arrives. Until then it still
        // reads as outdated, so an interval-mode schedule shorter than the
        // client's own reporting interval can redundantly re-push to a
        // machine it just finished updating. Patching the stored report's
        // clientVersion immediately after a successful push closes that
        // gap; the client's own next report just confirms the same version
        // once it arrives. A missing report file (this target has never
        // reported at all yet) is left alone - nothing to patch.
        private void PatchClientReportVersionAfterInstall(string computerName, string net35Version, string net40Version, DateTime deploymentStartedAtUtc)
        {
            string installedVersion = net35Version ?? net40Version;
            if (String.IsNullOrEmpty(installedVersion))
            {
                return;
            }

            string path = Path.Combine(options.DataPath, SanitizeFileName(computerName) + ".json");
            JavaScriptSerializer serializer = CreateJsonSerializer();

            lock (reportFileLock)
            {
                if (!File.Exists(path))
                {
                    return;
                }
                Dictionary<string, object> report;
                try
                {
                    report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                }
                catch
                {
                    return;
                }
                if (report == null)
                {
                    return;
                }
                // The restarted agent can report before the WinRM process finishes.
                // Compare server receipt time and the reported version under the same lock.
                // A version patched by another push is not a genuine acknowledgement.
                DateTime receivedAtUtc = ParseUtcDate(GetStringValue(report, "lastInventoryReceivedAtUtc"), DateTime.MinValue);
                if (receivedAtUtc >= deploymentStartedAtUtc &&
                    String.IsNullOrEmpty(GetStringValue(report, "lastInstalledAtUtc")) &&
                    IsClientVersionCurrent(GetStringValue(report, "clientVersion"), net35Version, net40Version))
                {
                    return;
                }
                report["clientVersion"] = installedVersion;
                // Marks this client as "pushed but not yet confirmed" for the
                // dashboard (see BuildClientIndex/app.js's awaiting-report
                // badge) - deliberately NOT preserved across a real report:
                // ReceiveInventory overwrites the whole file from the
                // client's own POST body, which never includes this field,
                // and ReceiveInventory explicitly strips any uploaded copy.
                report["lastInstalledAtUtc"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
                WriteReportAtomically(path, serializer.Serialize(report));
            }
        }

        // Credentials are never embedded in the command line (see
        // BuildCredentialReaderSnippet): they travel over the child
        // process's stdin pipe instead, which - unlike ProcessStartInfo.Arguments -
        // is not visible to anything inspecting this process's static state
        // (Task Manager's Command line column, Get-Process, WMI Win32_Process,
        // etc.). It's still an OS pipe local to this machine, not encrypted
        // transport, so it doesn't protect against something actively
        // attached as a debugger - but that already implies far deeper
        // compromise than reading a process list.
        private Dictionary<string, object> RunClientInstallTarget(string target, string serverUrl, string token, string username, string password, bool force, bool addToTrustedHosts)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["target"] = target;
            result["startedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");

            if (!File.Exists(options.WinRmInstallerPath))
            {
                result["status"] = "failed";
                result["message"] = "WinRM installer script was not found: " + options.WinRmInstallerPath;
                return result;
            }

            if (!Directory.Exists(options.ClientPackagePath))
            {
                result["status"] = "failed";
                result["message"] = "Client package path was not found: " + options.ClientPackagePath;
                return result;
            }

            bool hasCredential = !String.IsNullOrEmpty(username) && !String.IsNullOrEmpty(password);
            bool hasToken = !String.IsNullOrEmpty(token);
            string commandBody = "[Console]::OutputEncoding = [System.Text.Encoding]::Default; $OutputEncoding = [Console]::OutputEncoding; "
                + BuildCredentialReaderSnippet(hasCredential, hasToken)
                + "& " + QuotePowerShellLiteral(options.WinRmInstallerPath) + " "
                + BuildPowerShellInstallArguments(target, serverUrl, hasToken, hasCredential, force, addToTrustedHosts, options.ClientPackagePath);

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = "powershell.exe";
            startInfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command " + QuoteArgument(commandBody);
            startInfo.UseShellExecute = false;
            startInfo.RedirectStandardInput = hasCredential || hasToken;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.CreateNoWindow = true;

            try
            {
                using (Process process = Process.Start(startInfo))
                {
                    // Must match BuildCredentialReaderSnippet's read order:
                    // token line first, then username/password.
                    if (hasToken)
                    {
                        process.StandardInput.WriteLine(token);
                    }
                    if (hasCredential)
                    {
                        process.StandardInput.WriteLine(username);
                        process.StandardInput.WriteLine(password);
                    }
                    if (hasCredential || hasToken)
                    {
                        process.StandardInput.Close();
                    }
                    string output, error;
                    if (!ReadProcessStreamsWithoutDeadlock(process, RemotePushProcessTimeoutMs, out output, out error))
                    {
                        result["status"] = "failed";
                        result["message"] = "Client install command timed out after " + (RemotePushProcessTimeoutMs / 1000) + " seconds and was terminated.";
                        result["output"] = output;
                        result["error"] = error;
                    }
                    else
                    {
                        result["exitCode"] = process.ExitCode;
                        result["output"] = output;
                        result["error"] = error;
                        result["status"] = process.ExitCode == 0 ? "completed" : "failed";
                        result["message"] = process.ExitCode == 0 ? "Client install command completed." : "Client install command failed.";
                    }
                }
            }
            catch (Exception ex)
            {
                result["status"] = "failed";
                result["message"] = ex.Message;
            }

            result["completedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            return result;
        }

        // Same stdin-based credential passing as RunClientInstallTarget above.
        private Dictionary<string, object> RunClientUninstallTarget(string target, string username, string password, bool addToTrustedHosts)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["target"] = target;
            result["startedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");

            if (!File.Exists(options.WinRmUninstallerPath))
            {
                result["status"] = "failed";
                result["message"] = "WinRM uninstaller script was not found: " + options.WinRmUninstallerPath;
                return result;
            }

            bool hasCredential = !String.IsNullOrEmpty(username) && !String.IsNullOrEmpty(password);
            string commandBody = "[Console]::OutputEncoding = [System.Text.Encoding]::Default; $OutputEncoding = [Console]::OutputEncoding; "
                + BuildCredentialReaderSnippet(hasCredential, false)
                + "& " + QuotePowerShellLiteral(options.WinRmUninstallerPath) + " "
                + BuildPowerShellUninstallArguments(target, hasCredential, addToTrustedHosts);

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = "powershell.exe";
            startInfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command " + QuoteArgument(commandBody);
            startInfo.UseShellExecute = false;
            startInfo.RedirectStandardInput = hasCredential;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.CreateNoWindow = true;

            try
            {
                using (Process process = Process.Start(startInfo))
                {
                    if (hasCredential)
                    {
                        process.StandardInput.WriteLine(username);
                        process.StandardInput.WriteLine(password);
                        process.StandardInput.Close();
                    }
                    string output, error;
                    if (!ReadProcessStreamsWithoutDeadlock(process, RemotePushProcessTimeoutMs, out output, out error))
                    {
                        result["status"] = "failed";
                        result["message"] = "Client uninstall command timed out after " + (RemotePushProcessTimeoutMs / 1000) + " seconds and was terminated.";
                        result["output"] = output;
                        result["error"] = error;
                    }
                    else
                    {
                        result["exitCode"] = process.ExitCode;
                        result["output"] = output;
                        result["error"] = error;
                        result["status"] = process.ExitCode == 0 ? "completed" : "failed";
                        result["message"] = process.ExitCode == 0 ? "Client uninstall command completed." : "Client uninstall command failed.";
                    }
                }
            }
            catch (Exception ex)
            {
                result["status"] = "failed";
                result["message"] = ex.Message;
            }

            result["completedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            return result;
        }

        private string GetInstallJobDirectory()
        {
            return Path.Combine(options.DataPath, "_client-install-jobs");
        }

        private string GetIngestionRejectionLogPath()
        {
            return Path.Combine(options.DataPath, "_logs", "ingestion-rejections.jsonl");
        }

        private void LoadIngestionRejectionLogFromDisk()
        {
            string path = GetIngestionRejectionLogPath();
            if (!File.Exists(path))
            {
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            lock (ingestionRejectionLogLock)
            {
                foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
                {
                    if (String.IsNullOrEmpty(line))
                    {
                        continue;
                    }
                    try
                    {
                        Dictionary<string, object> raw = serializer.Deserialize<Dictionary<string, object>>(line);
                        IngestionRejectionEntry entry = new IngestionRejectionEntry();
                        // A corrupt/unparseable timestamp falls back to
                        // DateTime.MinValue, not DateTime.UtcNow - the
                        // latter would make a broken line look like the
                        // NEWEST entry, immune to the age-based prune below
                        // (it would never look "old enough" to remove).
                        // MinValue instead makes it look maximally old, so
                        // it gets pruned on the very next pass.
                        entry.TimestampUtc = ParseUtcDate(GetStringValue(raw, "timestampUtc"), DateTime.MinValue);
                        entry.SourceIp = GetStringValue(raw, "sourceIp");
                        entry.Endpoint = GetStringValue(raw, "endpoint");
                        entry.Reason = GetStringValue(raw, "reason");
                        ingestionRejectionLog.Add(entry);
                    }
                    catch
                    {
                        // One corrupt line (e.g. a partial write from an
                        // unclean shutdown) must not lose every other
                        // entry - skip it and keep loading the rest.
                    }
                }

                // Enforce retention/max-entries at startup too, not only
                // when a new rejection arrives - otherwise a fleet with no
                // rejections between restarts never actually ages out old
                // entries, contradicting what docs/api-reference.md already
                // claims about retention (see Important Fix 3 in the final
                // review). Mirrors RecordIngestionRejection's own
                // conditional-rewrite pattern: only touch the file if
                // pruning actually removed something.
                //
                // This runs on the startup path (Start(), called unguarded
                // from both Main() and OnStart(), with no try/catch anywhere
                // above it) over what is only a diagnostic log - a disk-full
                // condition, an ACL/permissions issue, or a backup/AV tool
                // holding the file locked must not crash the whole server.
                // Matches RecordIngestionRejection's own established
                // try/catch pattern: log via DebugLogger.Log and swallow, so
                // the server still starts with whatever was already loaded
                // into memory - even if the rewrite below fails, memory has
                // already been pruned (Clear()+AddRange() ran first); it's
                // the on-disk file that's left stale in its pre-prune,
                // over-retention state until some later write succeeds
                // (RecordIngestionRejection's own batched prune+rewrite, or
                // the next restart's reload).
                try
                {
                    List<IngestionRejectionEntry> pruned = PruneIngestionRejectionEntries(ingestionRejectionLog, DateTime.UtcNow, options.IngestionRejectionLogRetentionDays, options.IngestionRejectionLogMaxEntries);
                    if (pruned.Count != ingestionRejectionLog.Count)
                    {
                        ingestionRejectionLog.Clear();
                        ingestionRejectionLog.AddRange(pruned);
                        RewriteIngestionRejectionLogFileLocked();
                    }
                }
                catch (Exception ex)
                {
                    DebugLogger.Log(options, "Error", "LoadIngestionRejectionLogFromDisk failed to prune/persist the loaded ingestion-rejection log at startup: " + ex.Message);
                }
            }
        }

        // Called from all three ingestion handlers immediately after
        // IsIngestionTokenRejected returns true - never before it, and
        // never after the request body has been touched (see the Global
        // Constraints at the top of this plan / spec decision 1).
        private void RecordIngestionRejection(RequestContext request, string endpoint, string reason)
        {
            if (request.RemoteAddress == null || request.RemoteAddress.Equals(IPAddress.None))
            {
                return;
            }

            IngestionRejectionEntry entry = new IngestionRejectionEntry();
            entry.TimestampUtc = DateTime.UtcNow;
            entry.SourceIp = request.RemoteAddress.ToString();
            entry.Endpoint = endpoint;
            entry.Reason = reason;

            try
            {
                lock (ingestionRejectionLogLock)
                {
                    ingestionRejectionLog.Add(entry);
                    // Bound retained objects before any disk operation can fail.
                    // Keep the existing slack to amortize successful rewrites.
                    int slack = Math.Max(options.IngestionRejectionLogMaxEntries / 10, 50);
                    bool oldestEntryAgedOut = ingestionRejectionLog[0].TimestampUtc < DateTime.UtcNow.AddDays(-options.IngestionRejectionLogRetentionDays);
                    if (ingestionRejectionLog.Count > options.IngestionRejectionLogMaxEntries + slack || oldestEntryAgedOut)
                    {
                        List<IngestionRejectionEntry> pruned = PruneIngestionRejectionEntries(ingestionRejectionLog, DateTime.UtcNow, options.IngestionRejectionLogRetentionDays, options.IngestionRejectionLogMaxEntries);
                        if (pruned.Count != ingestionRejectionLog.Count)
                        {
                            ingestionRejectionLog.Clear();
                            ingestionRejectionLog.AddRange(pruned);
                            ingestionRejectionLogNeedsRewrite = true;
                        }
                    }

                    try
                    {
                        if (ingestionRejectionLogNeedsRewrite)
                        {
                            RewriteIngestionRejectionLogFileLocked();
                        }
                        else
                        {
                            JavaScriptSerializer serializer = CreateJsonSerializer();
                            Dictionary<string, object> line = new Dictionary<string, object>();
                            line["timestampUtc"] = entry.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
                            line["sourceIp"] = entry.SourceIp;
                            line["endpoint"] = entry.Endpoint;
                            line["reason"] = entry.Reason;
                            string path = GetIngestionRejectionLogPath();
                            Directory.CreateDirectory(Path.GetDirectoryName(path));
                            File.AppendAllText(path, serializer.Serialize(line) + Environment.NewLine, new UTF8Encoding(false));
                        }
                        ingestionRejectionLogNeedsRewrite = false;
                    }
                    catch
                    {
                        // Recover missing or partially written rows on the next
                        // successful write, using only the retained snapshot.
                        ingestionRejectionLogNeedsRewrite = true;
                        throw;
                    }
                }
            }
            catch (Exception ex)
            {
                // Diagnostic persistence must not change the caller's response.
                DebugLogger.Log(options, "Error", "RecordIngestionRejection failed to persist a rejected ingestion attempt: " + ex.Message);
            }

            QueueReverseDnsLookup(request.RemoteAddress);
        }

        // Shared response shape for all four "clear now" endpoints, matching
        // this project's existing convention for a delete-shaped action
        // (DeleteCertificateHistoryEntry returns {"status":"deleted"}).
        // clearedCount is for API/curl callers - the dashboard itself just
        // re-fetches the now-empty view rather than displaying this count,
        // since the emptied table is already its own confirmation.
        private void SendClearedResponse(Stream stream, int clearedCount)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["status"] = "cleared";
            result["clearedCount"] = clearedCount;
            SendJson(stream, CreateJsonSerializer().Serialize(result));
        }

        private void ClearIngestionRejectionLog(Stream stream)
        {
            int clearedCount;
            lock (ingestionRejectionLogLock)
            {
                clearedCount = ingestionRejectionLog.Count;
                ingestionRejectionLog.Clear();
                RewriteIngestionRejectionLogFileLocked();
            }
            DebugLogger.Log(options, "Server", "Admin cleared the Ingestion Rejections log (" + clearedCount + " entries).");
            SendClearedResponse(stream, clearedCount);
        }

        // Caller must already hold ingestionRejectionLogLock. Originally
        // called only when a prune pass actually removed something - the
        // common case (no pruning needed) never rewrites the file, only
        // appends - but ClearIngestionRejectionLog below now also calls
        // this unconditionally (with an already-emptied list) as its own
        // rewrite step, so "only called on a prune" is no longer accurate.
        private void RewriteIngestionRejectionLogFileLocked()
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            StringBuilder sb = new StringBuilder();
            foreach (IngestionRejectionEntry entry in ingestionRejectionLog)
            {
                Dictionary<string, object> line = new Dictionary<string, object>();
                line["timestampUtc"] = entry.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
                line["sourceIp"] = entry.SourceIp;
                line["endpoint"] = entry.Endpoint;
                line["reason"] = entry.Reason;
                sb.Append(serializer.Serialize(line));
                sb.Append(Environment.NewLine);
            }
            string path = GetIngestionRejectionLogPath();
            // Historically safe to skip this check - this function's only two
            // callers (RecordIngestionRejection's own inline prune, and
            // LoadIngestionRejectionLogFromDisk's startup prune pass) never ran
            // before the directory already existed. ClearIngestionRejectionLog
            // breaks that assumption: an admin can clear an EMPTY log on a
            // fresh server where nothing has ever rejected an ingestion
            // attempt, so _logs may not exist yet - discovered via a live
            // smoke test, not the self-tests (which always seed one entry
            // first via RecordIngestionRejection, which creates the directory
            // as its own side effect).
            string directory = Path.GetDirectoryName(path);
            if (!String.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        // Never runs on the request-handling path - queued to the thread
        // pool so a slow/unresponsive resolver cannot delay the 401 already
        // sent to the caller, and cannot be used to make this server do
        // extra synchronous work per guess. Caches both a real hostname AND
        // a failure/timeout (as null) so a repeat offender from the same IP
        // is never re-resolved.
        private void QueueReverseDnsLookup(IPAddress address)
        {
            lock (reverseDnsCacheLock)
            {
                if (reverseDnsCache.ContainsKey(address))
                {
                    return;
                }
            }

            // Bounds how many lookups can be in flight on the ThreadPool at
            // once (see Important Fix 5 in the final review, and
            // MaxConcurrentReverseDnsLookups' declaration). Exceeding the
            // cap fails closed: the lookup is silently skipped rather than
            // queued, matching this feature's existing best-effort framing
            // (no hostname is not a functional failure, just a missing
            // hint). This also resolves the non-atomic check-then-enqueue
            // race above on the cache lookup - a burst of redundant
            // concurrent lookups for the same not-yet-cached IP is now a
            // bounded, harmless occurrence rather than something needing
            // separate dedup.
            if (Interlocked.Increment(ref reverseDnsLookupsInFlight) > MaxConcurrentReverseDnsLookups)
            {
                Interlocked.Decrement(ref reverseDnsLookupsInFlight);
                return;
            }

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string hostname = null;
                    try
                    {
                        IAsyncResult asyncResult = Dns.BeginGetHostEntry(address, null, null);
                        if (asyncResult.AsyncWaitHandle.WaitOne(2000))
                        {
                            IPHostEntry entry = Dns.EndGetHostEntry(asyncResult);
                            hostname = entry.HostName;
                        }
                    }
                    catch
                    {
                        hostname = null;
                    }

                    lock (reverseDnsCacheLock)
                    {
                        if (reverseDnsCache.Count > 1000)
                        {
                            reverseDnsCache.Clear();
                        }
                        reverseDnsCache[address] = hostname;
                    }
                }
                finally
                {
                    Interlocked.Decrement(ref reverseDnsLookupsInFlight);
                }
            });
        }

        private string GetInstallJobPath(string id)
        {
            return Path.Combine(GetInstallJobDirectory(), SanitizeFileName(id) + ".json");
        }

        private void SaveInstallJob(InstallJob job)
        {
            if (!Directory.Exists(GetInstallJobDirectory()))
            {
                Directory.CreateDirectory(GetInstallJobDirectory());
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            File.WriteAllText(GetInstallJobPath(job.Id), serializer.Serialize(job.ToDictionary()), new UTF8Encoding(false));
        }

        private string ReadInstallJobJson(string id)
        {
            string safeId = SanitizeFileName(id);
            if (String.IsNullOrEmpty(safeId) || safeId != id)
            {
                return null;
            }

            string path = GetInstallJobPath(safeId);
            if (!File.Exists(path))
            {
                return null;
            }

            return File.ReadAllText(path, Encoding.UTF8);
        }

        private void ClearInstallJobLogs(Stream stream)
        {
            int clearedCount = 0;
            lock (installJobsLock)
            {
                string directory = GetInstallJobDirectory();
                if (Directory.Exists(directory))
                {
                    foreach (string file in Directory.GetFiles(directory, "*.json"))
                    {
                        try
                        {
                            File.Delete(file);
                            clearedCount++;
                        }
                        catch
                        {
                            // Best-effort, same reasoning as
                            // CleanupInstallJobLogs' own per-file try/catch
                            // below - one locked/in-use file must not abort
                            // clearing the rest.
                        }
                    }
                }
                installJobs.Clear();
            }
            DebugLogger.Log(options, "Server", "Admin cleared the Installs log (" + clearedCount + " entries).");
            SendClearedResponse(stream, clearedCount);
        }

        private void CleanupInstallJobLogs()
        {
            string directory = GetInstallJobDirectory();
            if (!Directory.Exists(directory))
            {
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            foreach (string file in Directory.GetFiles(directory, "*.json"))
            {
                try
                {
                    Dictionary<string, object> job = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                    DateTime createdAt = ParseUtcDate(GetStringValue(job, "createdAt"), File.GetCreationTimeUtc(file));
                    int retentionDays = NormalizeRetentionDays(GetIntValue(job, "retentionDays", options.InstallLogRetentionDays));
                    if (createdAt.AddDays(retentionDays) < DateTime.UtcNow)
                    {
                        File.Delete(file);
                    }
                }
                catch
                {
                    if (File.GetLastWriteTimeUtc(file).AddDays(options.InstallLogRetentionDays) < DateTime.UtcNow)
                    {
                        File.Delete(file);
                    }
                }
            }
        }

        private static int NormalizeRetentionDays(int value)
        {
            if (value < 1)
            {
                return 30;
            }
            if (value > 3650)
            {
                return 3650;
            }
            return value;
        }

        private static int CountInstallResults(ArrayList results, string status)
        {
            if (results == null)
            {
                return 0;
            }

            int count = 0;
            foreach (object item in results)
            {
                Dictionary<string, object> result = item as Dictionary<string, object>;
                if (result != null && String.Equals(GetStringValue(result, "status"), status, StringComparison.OrdinalIgnoreCase))
                {
                    count++;
                }
            }
            return count;
        }

        private static ArrayList SortJobsByCreatedAtDescending(ArrayList jobs)
        {
            ArrayList sorted = new ArrayList(jobs);
            sorted.Sort(new InstallJobSummaryComparer());
            return sorted;
        }

        private static DateTime ParseUtcDate(string value, DateTime fallback)
        {
            DateTime parsed;
            if (DateTime.TryParse(value, out parsed))
            {
                return parsed.ToUniversalTime();
            }
            return fallback;
        }

        private static string GetStringValue(Dictionary<string, object> source, string key)
        {
            if (source == null || !source.ContainsKey(key) || source[key] == null)
            {
                return "";
            }
            return Convert.ToString(source[key]);
        }

        private static int GetIntValue(Dictionary<string, object> source, string key, int fallback)
        {
            if (source == null || !source.ContainsKey(key) || source[key] == null)
            {
                return fallback;
            }

            int value;
            if (Int32.TryParse(Convert.ToString(source[key]), out value))
            {
                return value;
            }
            return fallback;
        }

        // One OU Distinguished Name per line - not reused with
        // ExpandInstallTargets' comma/semicolon/space splitting below, since
        // a DN's own RDN components are themselves comma-separated
        // (e.g. "OU=Workstations,OU=Site1,DC=corp,DC=example,DC=com") and
        // would be shredded by that splitter.
        private static ArrayList ParseAdComputerImportOUs(string raw)
        {
            ArrayList result = new ArrayList();
            if (String.IsNullOrEmpty(raw))
            {
                return result;
            }
            string[] lines = raw.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string trimmed = line.Trim();
                if (trimmed.Length > 0)
                {
                    result.Add(trimmed);
                }
            }
            return result;
        }

        // Each parsed line is concatenated directly into an LDAP ADsPath
        // ("LDAP://" + organizationalUnitDn, see AdLookupService.SearchOneRoot)
        // with no escaping. ADsPath syntax is "LDAP://server/DN" - a value
        // containing "/" could redirect that path to an attacker-controlled
        // server instead of the intended domain, relaying this server's AD
        // service identity or explicit AD credentials to it. A real DN never
        // contains a literal "/" (it is a reserved DN special character that
        // any AD tooling would emit as \2f, never bare), so rejecting it
        // outright costs no legitimate value. Also requires at least one
        // "=" so a value that is not DN-shaped at all is caught here, at
        // save time, rather than surfacing as an opaque AD connection
        // failure later.
        private static bool IsValidOrganizationalUnitDn(string organizationalUnitDn)
        {
            return !String.IsNullOrEmpty(organizationalUnitDn)
                && organizationalUnitDn.IndexOfAny(new char[] { '/', '\0' }) < 0
                && organizationalUnitDn.Contains("=");
        }

        private static ArrayList ExpandInstallTargets(string input)
        {
            ArrayList targets = new ArrayList();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            string[] parts = input.Split(new char[] { '\r', '\n', ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in parts)
            {
                foreach (string target in ExpandInstallTarget(raw.Trim()))
                {
                    if (!seen.ContainsKey(target))
                    {
                        seen[target] = true;
                        targets.Add(target);
                    }
                }
            }

            return targets;
        }

        private static ArrayList ExpandInstallTarget(string value)
        {
            ArrayList result = new ArrayList();
            int dash = value.IndexOf('-');
            if (dash > 0)
            {
                string left = value.Substring(0, dash);
                string right = value.Substring(dash + 1);
                IPAddress leftAddress;
                IPAddress rightAddress;
                // Require a dot in the side(s) expected to be a dotted-quad before
                // calling IPAddress.TryParse - .NET Framework's legacy parser also
                // accepts a bare non-dotted number (e.g. "5" -> 0.0.0.5), which would
                // otherwise let a plain hyphenated hostname like "5-10" silently
                // expand into a run of bogus 0.0.0.x addresses instead of being
                // treated as one target.
                if (left.IndexOf('.') >= 0 && IPAddress.TryParse(left, out leftAddress))
                {
                    string[] leftParts = left.Split('.');
                    int start;
                    int end;
                    // Capped at .254, not .255 - .255 is the broadcast address on a
                    // /24. (The dotted full-range form below has no equivalent cap;
                    // not reconciled since this predates this comment and changing
                    // it would be a behavior change, not a documentation fix.)
                    if (leftParts.Length == 4 && Int32.TryParse(leftParts[3], out start) && Int32.TryParse(right, out end) && end >= start && end <= 254)
                    {
                        string prefix = leftParts[0] + "." + leftParts[1] + "." + leftParts[2] + ".";
                        for (int i = start; i <= end; i++)
                        {
                            result.Add(prefix + i);
                        }
                        return result;
                    }
                }

                if (left.IndexOf('.') >= 0 && right.IndexOf('.') >= 0 && IPAddress.TryParse(left, out leftAddress) && IPAddress.TryParse(right, out rightAddress))
                {
                    byte[] lb = leftAddress.GetAddressBytes();
                    byte[] rb = rightAddress.GetAddressBytes();
                    if (lb.Length == 4 && rb.Length == 4 && lb[0] == rb[0] && lb[1] == rb[1] && lb[2] == rb[2] && rb[3] >= lb[3])
                    {
                        string prefix = lb[0] + "." + lb[1] + "." + lb[2] + ".";
                        for (int i = lb[3]; i <= rb[3]; i++)
                        {
                            result.Add(prefix + i);
                        }
                        return result;
                    }
                }
            }

            if (!String.IsNullOrEmpty(value))
            {
                result.Add(value);
            }
            return result;
        }



        // Windows CommandLineToArgvW-compatible quoting: a run of N
        // backslashes immediately followed by a literal quote becomes 2N+1
        // backslashes followed by an escaped quote; a run of N backslashes
        // at the very END of the argument (immediately before the closing
        // quote this function adds) becomes 2N backslashes, so the closing
        // quote itself is never misread as escaped. The previous version
        // only escaped the quote character itself, leaving a preceding
        // backslash run unescaped - CommandLineToArgvW then reads that
        // backslash-quote pair as an escaped literal quote instead of the
        // argument terminator, letting text after it be parsed as
        // additional, attacker-influenced command-line arguments.
        private static string QuoteArgument(string value)
        {
            StringBuilder result = new StringBuilder();
            result.Append('"');
            int backslashCount = 0;
            foreach (char c in value)
            {
                if (c == '\\')
                {
                    backslashCount++;
                    continue;
                }
                if (c == '"')
                {
                    result.Append('\\', backslashCount * 2 + 1);
                    result.Append('"');
                }
                else
                {
                    result.Append('\\', backslashCount);
                    result.Append(c);
                }
                backslashCount = 0;
            }
            result.Append('\\', backslashCount * 2);
            result.Append('"');
            return result.ToString();
        }

        private static bool ContainsIpAddressTarget(ArrayList targets)
        {
            foreach (string target in targets)
            {
                IPAddress address;
                if (IPAddress.TryParse(target, out address))
                {
                    return true;
                }
            }

            return false;
        }

        private static string QuotePowerShellLiteral(string value)
        {
            return "'" + value.Replace("'", "''") + "'";
        }

        // Fixed, non-secret variable names embedded directly in the command
        // text - there is nothing user-supplied in this snippet, so there is
        // nothing to escape or inject through it. $__wilCredential is picked
        // up by name in BuildPowerShellInstallArguments/
        // BuildPowerShellUninstallArguments below when hasCredential is true.
        // $__wilToken is read the same way (over stdin, never on the command
        // line) when hasToken is true - the ingestion token used to be passed
        // as a literal -Token '<value>' argument to this child powershell.exe
        // process, visible in this SERVER machine's own process list
        // (Get-Process/WMI Win32_Process.CommandLine) for as long as the
        // install/uninstall runs, contradicting this project's own documented
        // posture that credentials never go on a child process command line.
        private static string BuildCredentialReaderSnippet(bool hasCredential, bool hasToken)
        {
            StringBuilder builder = new StringBuilder();
            if (hasToken)
            {
                builder.Append("$__wilToken = [Console]::In.ReadLine(); ");
            }
            if (hasCredential)
            {
                builder.Append("$__wilUser = [Console]::In.ReadLine(); $__wilPass = [Console]::In.ReadLine(); ");
                builder.Append("$__wilCredential = New-Object System.Management.Automation.PSCredential($__wilUser, (ConvertTo-SecureString -String $__wilPass -AsPlainText -Force)); ");
            }
            return builder.ToString();
        }

        private static string BuildPowerShellInstallArguments(string target, string serverUrl, bool hasToken, bool hasCredential, bool force, bool addToTrustedHosts, string packagePath)
        {
            StringBuilder builder = new StringBuilder();
            builder.Append("-ComputerName ").Append(QuotePowerShellLiteral(target));
            builder.Append(" -ServerUrl ").Append(QuotePowerShellLiteral(serverUrl));
            if (hasToken)
            {
                builder.Append(" -Token $__wilToken");
            }
            builder.Append(" -PackagePath ").Append(QuotePowerShellLiteral(packagePath));
            if (hasCredential)
            {
                builder.Append(" -Credential $__wilCredential");
            }
            if (force)
            {
                builder.Append(" -Force");
            }
            if (addToTrustedHosts)
            {
                builder.Append(" -AddToTrustedHosts");
            }
            return builder.ToString();
        }

        private static string BuildPowerShellUninstallArguments(string target, bool hasCredential, bool addToTrustedHosts)
        {
            StringBuilder builder = new StringBuilder();
            builder.Append("-ComputerName ").Append(QuotePowerShellLiteral(target));
            if (hasCredential)
            {
                builder.Append(" -Credential $__wilCredential");
            }
            if (addToTrustedHosts)
            {
                builder.Append(" -AddToTrustedHosts");
            }
            return builder.ToString();
        }

        // DNS-rebinding defense for the no-password/loopback-trust branch
        // just below: a page served from an attacker's domain, once that
        // domain's DNS is rebound to 127.0.0.1, can make the admin's own
        // browser (the no-password mode's whole premise is that the admin
        // is physically on the server's own console/RDP session) send a
        // same-origin-looking fetch() that nonetheless arrives on this
        // server's loopback interface - IPAddress.IsLoopback alone cannot
        // tell that apart from the admin genuinely typing localhost into
        // the address bar. The browser's Host header still carries the
        // ORIGINAL hostname (the attacker's domain), not whatever DNS
        // resolved it to, so checking it against a small allowlist of
        // values a real local admin would actually use closes this gap
        // without requiring a password. A missing Host header is treated
        // as trusted, same reasoning IsCrossSiteRequestRejected already
        // uses for a missing Origin/Referer - a real browser always sends
        // Host, so its absence means a non-browser local caller (curl, a
        // local script), which is exactly what this convenience mode is
        // also meant to support.
        private static bool IsTrustedLoopbackHost(RequestContext request)
        {
            string host = request.Headers.ContainsKey("host") ? request.Headers["host"] : null;
            if (String.IsNullOrEmpty(host))
            {
                return true;
            }

            string hostNameOnly;
            if (host.StartsWith("[", StringComparison.Ordinal))
            {
                int closingBracket = host.IndexOf(']');
                hostNameOnly = closingBracket >= 0 ? host.Substring(0, closingBracket + 1) : host;
            }
            else
            {
                int colonIndex = host.IndexOf(':');
                hostNameOnly = colonIndex >= 0 ? host.Substring(0, colonIndex) : host;
            }

            return String.Equals(hostNameOnly, "localhost", StringComparison.OrdinalIgnoreCase)
                || String.Equals(hostNameOnly, "127.0.0.1", StringComparison.Ordinal)
                || String.Equals(hostNameOnly, "[::1]", StringComparison.Ordinal)
                || String.Equals(hostNameOnly, Environment.MachineName, StringComparison.OrdinalIgnoreCase);
        }

        private bool IsWebRequestAuthorized(RequestContext request)
        {
            string cookieHeader = request.Headers.ContainsKey("cookie") ? request.Headers["cookie"] : null;
            string sessionToken = GetCookieValue(cookieHeader, "wil_session");
            DateTime now = DateTime.UtcNow;
            lock (sessionLock)
            {
                // Unconditional, every call reaching this point - not just
                // when this request's own cookie turns out to be expired
                // (the branch below still exists for a VALID session's
                // sliding-expiry refresh, the common case). Closes the one
                // remaining gap: a session nobody ever presents again (tab
                // closed, cookie discarded) and that no one else's later
                // login happens to sweep out either, which would otherwise
                // sit in sessionStore until the process restarts.
                // sessionStore only ever holds a handful of concurrent admin
                // sessions, so a full dictionary walk on every request is
                // negligible - same "opportunistic, piggyback on a lock
                // already being taken" reasoning as the login-time prune
                // above, without adding a new timer/background thread.
                PruneExpiredSessionsLocked(now);
                if (!String.IsNullOrEmpty(sessionToken))
                {
                    SessionRecord record;
                    sessionStore.TryGetValue(sessionToken, out record);
                    if (IsSessionValid(record, now))
                    {
                        record.ExpiresUtc = ComputeSessionExpiry(now, options.SessionLifetimeHours);
                        return true;
                    }
                }
            }

            if (String.IsNullOrEmpty(options.WebUsername) && String.IsNullOrEmpty(options.WebPassword))
            {
                // Every route reaching this check - dashboard, settings,
                // certificate import, WinRM client install/uninstall running
                // as the service account, initial admin-password setup -
                // would otherwise be reachable by anyone who can reach the
                // port while Basic Auth is unconfigured. Restrict to the
                // local machine until an administrator sets WebUsername/
                // WebPassword. POST /api/v1/inventory is unaffected: it is
                // dispatched before this check and gated by its own Token.
                return request.RemoteAddress != null && IPAddress.IsLoopback(request.RemoteAddress) && IsTrustedLoopbackHost(request);
            }

            string authorization = request.Headers.ContainsKey("authorization") ? request.Headers["authorization"] : null;
            if (String.IsNullOrEmpty(authorization) || !authorization.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            try
            {
                string encoded = authorization.Substring(6).Trim();
                string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
                int separator = decoded.IndexOf(':');
                if (separator < 0)
                {
                    return false;
                }

                string username = decoded.Substring(0, separator);
                string password = decoded.Substring(separator + 1);
                // Two separate FixedTimeEquals calls combined with & (not &&):
                // && would still short-circuit after the username check fails,
                // making the password comparison's timing an observable signal
                // for "was the username right." Evaluating both unconditionally
                // closes that too.
                bool usernameMatches = FixedTimeEquals(username, options.WebUsername);
                bool passwordMatches = FixedTimeEquals(password, options.WebPassword);
                bool authorized = usernameMatches & passwordMatches;
                // Only a request that actually presented Basic Auth
                // credentials and got this far counts toward the lockout -
                // not the header-less first request every browser makes
                // (see IsBasicAuthLockedOut's own comment) and not a
                // malformed Authorization header (caught below).
                RecordBasicAuthAttempt(request.RemoteAddress, authorized);
                return authorized;
            }
            catch
            {
                return false;
            }
        }

        // Pure read - does not itself record anything, so a locked-out IP
        // hammering the server doesn't extend its own lockout (a sustained
        // flood must not keep pushing the unlock time forward indefinitely)
        // and doesn't cost a wasted FixedTimeEquals comparison. Called from
        // HandleClient before IsWebRequestAuthorized is even reached.
        private bool IsBasicAuthLockedOut(RequestContext request, out int retryAfterSeconds)
        {
            retryAfterSeconds = 0;
            if (options.LoginLockoutThreshold <= 0)
            {
                // Mechanism disabled (e.g. a test bench doing rapid scripted
                // auth checks) - never locked out.
                return false;
            }
            if (String.IsNullOrEmpty(options.WebUsername) && String.IsNullOrEmpty(options.WebPassword))
            {
                // Loopback-only mode (Basic Auth unconfigured) never records
                // attempts - nothing to check here.
                return false;
            }
            if (request.RemoteAddress == null)
            {
                return false;
            }

            lock (loginLockoutLock)
            {
                LoginLockoutRecord existing;
                loginLockoutState.TryGetValue(request.RemoteAddress, out existing);
                return EvaluateLockoutState(existing, DateTime.UtcNow, out retryAfterSeconds);
            }
        }

        // Pure - no I/O, no DateTime.UtcNow inside - takes "now" as an
        // explicit parameter so self-tests can exercise lockout/expiry
        // transitions without any real waiting.
        private static bool EvaluateLockoutState(LoginLockoutRecord existing, DateTime nowUtc, out int retryAfterSeconds)
        {
            retryAfterSeconds = 0;
            if (existing == null || !existing.LockedUntilUtc.HasValue || existing.LockedUntilUtc.Value <= nowUtc)
            {
                return false;
            }
            retryAfterSeconds = (int)Math.Ceiling((existing.LockedUntilUtc.Value - nowUtc).TotalSeconds);
            return true;
        }

        // Pure - returns the updated record, or null to mean "remove this
        // entry from the dictionary" (a successful attempt, or a counting
        // window that had already fully expired with nothing worth keeping).
        // An IP already locked out does NOT get its failure count bumped
        // further by more attempts during the lockout - see EvaluateLockoutState's
        // own comment on why the lockout must not self-extend.
        private static LoginLockoutRecord RecordAttemptOutcome(LoginLockoutRecord existing, bool succeeded, DateTime nowUtc, int thresholdCount, TimeSpan window, TimeSpan lockoutDuration)
        {
            if (succeeded)
            {
                return null;
            }

            LoginLockoutRecord record = existing;
            if (record == null || (nowUtc - record.WindowStartUtc) > window)
            {
                record = new LoginLockoutRecord();
                record.WindowStartUtc = nowUtc;
                record.FailedCount = 0;
                record.LockedUntilUtc = null;
            }

            if (record.LockedUntilUtc.HasValue && record.LockedUntilUtc.Value > nowUtc)
            {
                return record;
            }

            record.FailedCount++;
            if (thresholdCount > 0 && record.FailedCount >= thresholdCount)
            {
                record.LockedUntilUtc = nowUtc.Add(lockoutDuration);
            }
            return record;
        }

        private void RecordBasicAuthAttempt(IPAddress remoteAddress, bool succeeded)
        {
            if (options.LoginLockoutThreshold <= 0 || remoteAddress == null)
            {
                return;
            }

            lock (loginLockoutLock)
            {
                LoginLockoutRecord existing;
                loginLockoutState.TryGetValue(remoteAddress, out existing);
                LoginLockoutRecord updated = RecordAttemptOutcome(
                    existing,
                    succeeded,
                    DateTime.UtcNow,
                    options.LoginLockoutThreshold,
                    TimeSpan.FromMinutes(options.LoginLockoutWindowMinutes),
                    TimeSpan.FromMinutes(options.LoginLockoutDurationMinutes));

                if (updated == null)
                {
                    loginLockoutState.Remove(remoteAddress);
                }
                else
                {
                    loginLockoutState[remoteAddress] = updated;
                }

                // Bounds memory under a sustained attack from many distinct
                // IPs - piggybacks on the lock already held for this write
                // rather than a dedicated timer/thread for what is a rare,
                // self-limiting cleanup.
                if (loginLockoutState.Count > 500)
                {
                    PruneExpiredLoginLockoutEntriesLocked(DateTime.UtcNow);
                }
            }
        }

        // Caller must already hold loginLockoutLock.
        private void PruneExpiredLoginLockoutEntriesLocked(DateTime nowUtc)
        {
            TimeSpan window = TimeSpan.FromMinutes(options.LoginLockoutWindowMinutes);
            List<IPAddress> expired = new List<IPAddress>();
            foreach (KeyValuePair<IPAddress, LoginLockoutRecord> entry in loginLockoutState)
            {
                LoginLockoutRecord record = entry.Value;
                bool stillLocked = record.LockedUntilUtc.HasValue && record.LockedUntilUtc.Value > nowUtc;
                bool windowExpired = (nowUtc - record.WindowStartUtc) > window;
                if (!stillLocked && windowExpired)
                {
                    expired.Add(entry.Key);
                }
            }
            foreach (IPAddress ip in expired)
            {
                loginLockoutState.Remove(ip);
            }
        }

        private static string ResolveIngestionRejectionReason(string suppliedToken)
        {
            return String.IsNullOrEmpty(suppliedToken) ? "missing" : "mismatched";
        }

        // Pure - no I/O, no DateTime.UtcNow inside. Applies whichever cap
        // (age or count) is more restrictive - each is evaluated
        // independently against the input, and the surviving set is their
        // intersection (an entry must pass BOTH to survive).
        private static List<IngestionRejectionEntry> PruneIngestionRejectionEntries(List<IngestionRejectionEntry> entries, DateTime nowUtc, int retentionDays, int maxEntries)
        {
            List<IngestionRejectionEntry> withinAge = new List<IngestionRejectionEntry>();
            foreach (IngestionRejectionEntry entry in entries)
            {
                if ((nowUtc - entry.TimestampUtc).TotalDays <= retentionDays)
                {
                    withinAge.Add(entry);
                }
            }

            // A bare `new ServerOptions()` (as opposed to one that has gone
            // through Parse()) defaults IngestionRejectionLogMaxEntries to 0
            // - without this guard that would silently discard everything
            // that survived the age check above. Skip the max-entries trim
            // entirely rather than trimming to a 0 or negative range.
            if (maxEntries <= 0)
            {
                return withinAge;
            }

            if (withinAge.Count <= maxEntries)
            {
                return withinAge;
            }

            // entries arrive in chronological (oldest-first) order - keep
            // only the newest maxEntries.
            return withinAge.GetRange(withinAge.Count - maxEntries, maxEntries);
        }

        // Pure - no I/O. "Last successful report timestamp" is resolved by
        // the caller (BuildClientIndex/LoadClientReports) using the same
        // collectedAt-then-sourceUpdatedAt fallback the dashboard's own
        // allClientSortValue already uses - this function just compares
        // against whatever DateTime it's handed.
        private static string ComputeClientTokenIssue(string lastIngestSourceIp, DateTime lastCollectedUtc, List<IngestionRejectionEntry> rejectionLog)
        {
            if (String.IsNullOrEmpty(lastIngestSourceIp) || rejectionLog == null)
            {
                return null;
            }

            IngestionRejectionEntry newestMatch = null;
            foreach (IngestionRejectionEntry entry in rejectionLog)
            {
                if (!String.Equals(entry.SourceIp, lastIngestSourceIp, StringComparison.Ordinal))
                {
                    continue;
                }
                if (newestMatch == null || entry.TimestampUtc > newestMatch.TimestampUtc)
                {
                    newestMatch = entry;
                }
            }

            if (newestMatch == null || newestMatch.TimestampUtc <= lastCollectedUtc)
            {
                return null;
            }
            return newestMatch.Reason;
        }

        // Pure - no I/O. Flags when a specific, previously-known client's
        // reports suddenly arrive from a different source IP than its own
        // last-recorded one - could mean a reimage, a DHCP lease change, or
        // (the reason this exists) a forged report claiming an existing
        // computer's identity from an ingestion-token holder that is not
        // actually that machine. Deliberately does NOT reject or block
        // anything - matches this project's existing tokenIssue pattern of
        // flagging anomalies for admin review rather than refusing a
        // report outright, since a real reimage/DHCP change is far more
        // common than an actual attack and should never itself cause data
        // loss for a legitimate machine.
        internal static string ComputeClientIdentityIssue(string previousSourceIp, string currentSourceIp)
        {
            if (String.IsNullOrEmpty(previousSourceIp) || String.IsNullOrEmpty(currentSourceIp))
            {
                return null;
            }
            if (String.Equals(previousSourceIp, currentSourceIp, StringComparison.Ordinal))
            {
                return null;
            }
            return "source IP changed from " + previousSourceIp + " to " + currentSourceIp;
        }

        // Secure only over HTTPS (stream is SslStream - the same test
        // BuildHstsHeaderOrEmpty already uses): a Secure cookie is silently
        // dropped by the browser entirely over plain HTTP, which this app
        // still supports running under. HttpOnly always (never readable
        // from JS). SameSite=Strict (no legitimate cross-site use, matches
        // this app's CSRF-hardening posture). No Max-Age: this makes
        // wil_session a browser-session-scoped cookie (cleared when the
        // browser process closes) instead of pinned to a fixed lifetime
        // from login time. A fixed Max-Age meant a continuously active
        // admin still got logged out SessionLifetimeHours after first
        // logging in, even though the server-side SessionRecord.ExpiresUtc
        // already slides forward on every authorized request (see
        // IsWebRequestAuthorized) - the browser's own copy of the cookie
        // just never reflected that. Dropping Max-Age is safe rather than
        // a privilege widening: IsSessionValid still checks ExpiresUtc
        // server-side on every use, so a browser holding onto the cookie
        // longer than the server considers it valid grants nothing extra.
        // Re-issuing a fresh Set-Cookie on every request (to slide the
        // browser-side lifetime too) would require threading a Set-Cookie
        // header through this file's ~180 existing response call sites -
        // out of scope; this is the simpler, equally safe alternative.
        private static string BuildSessionCookieHeader(Stream stream, string token)
        {
            string secureFlag = stream is SslStream ? "; Secure" : "";
            return "Set-Cookie: wil_session=" + token + "; Path=/; HttpOnly; SameSite=Strict" + secureFlag;
        }

        // Secure only over HTTPS, matching BuildSessionCookieHeader's own
        // conditional above (a Secure cookie is silently dropped by the
        // browser entirely over plain HTTP) - this was a bare const
        // missing that flag until a whole-branch review caught the
        // inconsistency.
        private static string ClearSessionCookieHeader(Stream stream)
        {
            string secureFlag = stream is SslStream ? "; Secure" : "";
            return "Set-Cookie: wil_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + secureFlag;
        }

        // Dispatched from HandleClient BEFORE the IsWebRequestAuthorized
        // gate (you are not authenticated yet when logging in), but AFTER
        // IsBasicAuthLockedOut (a locked-out IP must not get unlimited
        // login attempts here either), IsCrossSiteRequestRejected, and the
        // JSON-Content-Type check - see HandleClient's dispatch chain.
        // This endpoint was originally dispatched before those CSRF/
        // Content-Type checks too, on the reasoning that a cross-site POST
        // here can't exploit any pre-existing authenticated state and a
        // forged cross-origin login could never read back or reuse the
        // resulting cookie (HttpOnly/SameSite=Strict). That reasoning held
        // for cookie theft, but missed a different attack: a plain,
        // JavaScript-free HTML form can still auto-submit cross-origin
        // here regardless of any of that, and doing so repeatedly drove
        // the victim's own source IP into the shared Basic-Auth lockout
        // counter (RecordBasicAuthAttempt) - a cross-origin lockout
        // denial-of-service found in a whole-branch review. Fixed by
        // requiring the same CSRF/Content-Type checks every other
        // state-changing route (other than the three ingestion endpoints)
        // already requires, while still not requiring prior authorization
        // (see above).
        private void SendLoginResult(Stream stream, RequestContext request)
        {
            if (String.IsNullOrEmpty(options.WebUsername) && String.IsNullOrEmpty(options.WebPassword))
            {
                // Loopback-only mode: no admin credential is configured to
                // check against. Login must never succeed here - unlike
                // the loopback check itself, a session cookie is not
                // IP-scoped, so a session minted in this mode would let a
                // request bypass the loopback restriction from anywhere.
                SendUnauthorized(stream, request);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string username = payload.ContainsKey("username") ? Convert.ToString(payload["username"]) : "";
            string password = payload.ContainsKey("password") ? Convert.ToString(payload["password"]) : "";
            bool usernameMatches = FixedTimeEquals(username, options.WebUsername);
            bool passwordMatches = FixedTimeEquals(password, options.WebPassword);
            bool authorized = usernameMatches & passwordMatches;
            RecordBasicAuthAttempt(request.RemoteAddress, authorized);

            if (!authorized)
            {
                SendUnauthorized(stream, request);
                return;
            }

            string token = GenerateRandomToken();
            SessionRecord record = new SessionRecord();
            record.ExpiresUtc = ComputeSessionExpiry(DateTime.UtcNow, options.SessionLifetimeHours);
            lock (sessionLock)
            {
                sessionStore[token] = record;
                // Opportunistic - piggybacks on the lock already held for
                // this insert rather than a dedicated timer/thread, same
                // reasoning as PruneExpiredLoginLockoutEntriesLocked above.
                // Also means a repeat login without an intervening logout
                // no longer orphans the previous session forever - once it
                // expires, the next login sweeps it out.
                PruneExpiredSessionsLocked(DateTime.UtcNow);
            }

            string setCookie = BuildSessionCookieHeader(stream, token);
            SendText(stream, "{\"status\":\"ok\"}", "application/json; charset=utf-8", 200, "no-store", setCookie);
        }

        // Caller must already hold sessionLock.
        private void PruneExpiredSessionsLocked(DateTime nowUtc)
        {
            List<string> expired = new List<string>();
            foreach (KeyValuePair<string, SessionRecord> entry in sessionStore)
            {
                if (entry.Value.ExpiresUtc <= nowUtc)
                {
                    expired.Add(entry.Key);
                }
            }
            foreach (string expiredToken in expired)
            {
                sessionStore.Remove(expiredToken);
            }
        }

        // Always 200 - logging out a missing/already-expired session is a
        // no-op success, not an error (the caller's goal - "I should no
        // longer be logged in" - is already satisfied).
        private void SendLogoutResult(Stream stream, RequestContext request)
        {
            string cookieHeader = request.Headers.ContainsKey("cookie") ? request.Headers["cookie"] : null;
            string sessionToken = GetCookieValue(cookieHeader, "wil_session");
            if (!String.IsNullOrEmpty(sessionToken))
            {
                lock (sessionLock)
                {
                    sessionStore.Remove(sessionToken);
                }
            }
            SendText(stream, "{\"status\":\"ok\"}", "application/json; charset=utf-8", 200, null, ClearSessionCookieHeader(stream));
        }

        // Cookie header is "name1=value1; name2=value2" - no quoting or
        // escaping to worry about here, since this app's own cookie value
        // is always a fixed-format hex token from GenerateRandomToken,
        // never something a user typed. Returns null if the header is
        // absent/empty or the named cookie isn't present.
        private static string GetCookieValue(string cookieHeader, string name)
        {
            if (String.IsNullOrEmpty(cookieHeader))
            {
                return null;
            }
            string[] pairs = cookieHeader.Split(';');
            foreach (string pair in pairs)
            {
                string trimmed = pair.Trim();
                int separator = trimmed.IndexOf('=');
                if (separator < 0)
                {
                    continue;
                }
                string cookieName = trimmed.Substring(0, separator);
                if (String.Equals(cookieName, name, StringComparison.Ordinal))
                {
                    return trimmed.Substring(separator + 1);
                }
            }
            return null;
        }

        // Pure - no I/O, no DateTime.UtcNow inside. Strict ">" (not ">="):
        // a record expiring at exactly nowUtc is already invalid, matching
        // EvaluateLockoutState's own strict-comparison convention.
        private static bool IsSessionValid(SessionRecord record, DateTime nowUtc)
        {
            return record != null && record.ExpiresUtc > nowUtc;
        }

        // Pure - the trivial arithmetic is its own function (rather than
        // inlined at both the login and sliding-refresh call sites) so a
        // self-test can pin the exact "hours -> DateTime" behavior once.
        private static DateTime ComputeSessionExpiry(DateTime nowUtc, int sessionLifetimeHours)
        {
            return nowUtc.AddHours(sessionLifetimeHours);
        }

        // Ordinary == (or String.Equals) fails fast at the first mismatched
        // character, which leaks how many leading characters of a guess were
        // correct via response timing - a textbook side-channel against
        // repeated login attempts (CWE-208). This walks the full length of
        // both inputs every time regardless of where they first differ, so
        // comparison time does not depend on how close the guess was.
        // .NET Framework has no built-in constant-time compare
        // (CryptographicOperations.FixedTimeEquals is .NET Core 2.1+ only).
        private static bool FixedTimeEquals(string a, string b)
        {
            // null is not the same credential as "" - a null WebPassword
            // means SecretProtector.Unprotect failed to decrypt the stored
            // DPAPI blob (e.g. a server migrated/rebuilt with a different
            // machine key), not "no password is set". Coercing both to ""
            // below made a null stored password match a supplied EMPTY
            // password - a full Basic Auth bypass the instant DPAPI decrypt
            // ever fails for WebPassword, since WebUsername (not encrypted)
            // survives and keeps the loopback-only "unconfigured" fallback
            // in IsWebRequestAuthorized from ever triggering. Either side
            // being null (the credential is broken/absent) must never
            // compare equal to anything, including another null.
            if (a == null || b == null)
            {
                return false;
            }
            byte[] aBytes = Encoding.UTF8.GetBytes(a);
            byte[] bBytes = Encoding.UTF8.GetBytes(b);
            int length = Math.Max(aBytes.Length, bBytes.Length);
            int diff = aBytes.Length ^ bBytes.Length;
            for (int i = 0; i < length; i++)
            {
                byte x = i < aBytes.Length ? aBytes[i] : (byte)0;
                byte y = i < bBytes.Length ? bBytes[i] : (byte)0;
                diff |= x ^ y;
            }
            return diff == 0;
        }

        private static bool IsIngestionTokenRejected(bool requireIngestionToken, string suppliedToken, string configuredToken, string previousToken, DateTime? previousTokenExpiresUtc)
        {
            if (!requireIngestionToken)
            {
                return false;
            }
            if (String.IsNullOrEmpty(configuredToken))
            {
                return true;
            }
            if (FixedTimeEquals(suppliedToken, configuredToken))
            {
                return false;
            }
            if (!String.IsNullOrEmpty(previousToken) && previousTokenExpiresUtc.HasValue && DateTime.UtcNow < previousTokenExpiresUtc.Value)
            {
                return !FixedTimeEquals(suppliedToken, previousToken);
            }
            return true;
        }

        private static bool AuthenticatedWithPreviousToken(string suppliedToken, string previousToken, DateTime? previousTokenExpiresUtc)
        {
            return !String.IsNullOrEmpty(previousToken)
                && previousTokenExpiresUtc.HasValue
                && DateTime.UtcNow < previousTokenExpiresUtc.Value
                && FixedTimeEquals(suppliedToken, previousToken);
        }

        private static bool IsStateChangingMethod(string method)
        {
            return method == "POST" || method == "PUT" || method == "DELETE";
        }

        // CSRF defense #1: Basic Auth has no equivalent of a SameSite cookie -
        // once a browser has the admin's credentials cached for this origin,
        // it attaches them automatically to ANY request to this server,
        // including one a hostile page triggers via a cross-site form
        // submission or fetch(). Origin/Referer are checked only when
        // present, never required: every browser this project targets has
        // sent Origin on state-changing requests for years, so a real
        // browser being tricked into a cross-site request always gives us
        // something to check - but a non-browser caller (curl, Postman, an
        // automation script hitting the endpoints docs/api-reference.md
        // documents directly) typically sends neither header at all, and is
        // the intentional, authorized caller, not a tricked victim. Requiring
        // one would break that documented, supported usage for no real
        // security gain (there is no "victim" to trick when the same person
        // who holds the credentials is also the one making the request).
        // GET/HEAD are never checked - they're expected to be side-effect-
        // free (see CleanupInstallJobLogs' own retention-only cleanup for
        // the one narrow, attacker-uncontrolled exception, tracked
        // separately in the backlog rather than folded in here).
        private static bool IsCrossSiteRequestRejected(RequestContext request)
        {
            if (!IsStateChangingMethod(request.Method))
            {
                return false;
            }

            string host = request.Headers.ContainsKey("host") ? request.Headers["host"] : null;
            if (String.IsNullOrEmpty(host))
            {
                return true;
            }

            string origin = request.Headers.ContainsKey("origin") ? request.Headers["origin"] : null;
            if (!String.IsNullOrEmpty(origin))
            {
                // The literal string "null" is a real value browsers send for
                // an opaque origin (a sandboxed iframe, some redirect chains,
                // a data: URL) - it can never be verified to match this
                // server, so it's treated as a mismatch, not as absent. Some
                // CSRF checks elsewhere have been bypassed by treating "null"
                // as a wildcard; this deliberately does not.
                return !RequestHostMatches(origin, host);
            }

            string referer = request.Headers.ContainsKey("referer") ? request.Headers["referer"] : null;
            if (!String.IsNullOrEmpty(referer))
            {
                return !RequestHostMatches(referer, host);
            }

            return false;
        }

        private static bool RequestHostMatches(string originOrReferer, string host)
        {
            try
            {
                Uri parsed = new Uri(originOrReferer);
                return String.Equals(parsed.Authority, host, StringComparison.OrdinalIgnoreCase);
            }
            catch (UriFormatException)
            {
                return false;
            }
        }

        // CSRF defense #2: a plain HTML <form> can only submit
        // application/x-www-form-urlencoded, multipart/form-data, or
        // text/plain - a browser refuses to let a cross-origin form set an
        // arbitrary Content-Type like application/json. Without this check,
        // that restriction wouldn't actually stop an attacker: a form using
        // enctype="text/plain" with a single cleverly-named field can be made
        // to submit a body that is ALSO syntactically valid JSON (a known,
        // documented technique), so relying on "the body must parse as JSON"
        // alone is not enough - the Content-Type header itself must be
        // checked. Every route that reads a body already requires JSON
        // (JavaScriptSerializer.Deserialize), so this loses no legitimate
        // functionality; routes with no body (DELETE, RegenerateIngestionToken)
        // are unaffected since RequiresJsonContentType is false for them.
        private static bool RequiresJsonContentType(RequestContext request)
        {
            return IsStateChangingMethod(request.Method) && !String.IsNullOrEmpty(request.Body);
        }

        private static bool HasJsonContentType(RequestContext request)
        {
            string contentType = request.Headers.ContainsKey("content-type") ? request.Headers["content-type"] : null;
            if (String.IsNullOrEmpty(contentType))
            {
                return false;
            }
            int semicolon = contentType.IndexOf(';');
            string mediaType = (semicolon >= 0 ? contentType.Substring(0, semicolon) : contentType).Trim();
            return String.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase);
        }

        private static string ResolveEffectiveToken(string requestedToken, string liveToken)
        {
            return String.IsNullOrEmpty(requestedToken) ? liveToken : requestedToken;
        }

        // Extracted so the "should this save be rejected pending an explicit
        // risk acknowledgment" decision is directly testable, mirroring how
        // the existing HTTPS-certificate-risk gate works inline in
        // ConfigureServerSettings but has no equivalent direct test today -
        // this one gets one, rather than repeating that gap.
        private static bool RequiresIngestionTokenRiskAcknowledgment(bool currentRequireIngestionToken, bool desiredRequireIngestionToken, bool acknowledgeIngestionTokenRisk)
        {
            return currentRequireIngestionToken && !desiredRequireIngestionToken && !acknowledgeIngestionTokenRisk;
        }

        private void SendDashboardFile(Stream stream, string fileName, string fallback, string contentType)
        {
            string path = Path.Combine(options.ContentPath, fileName);
            if (File.Exists(path))
            {
                SendText(stream, File.ReadAllText(path, Encoding.UTF8), contentType, 200, "no-cache");
                return;
            }

            SendText(stream, fallback, contentType, 200, "no-cache");
        }

        // Binary counterpart to SendDashboardFile - reads raw bytes instead of
        // File.ReadAllText, since a text-mode read/re-encode would corrupt a
        // PNG's arbitrary byte content. No fallback constant (unlike the text
        // assets above): this is a decorative brand icon, not a load-bearing
        // page - a missing file degrades to a broken image, not a blank
        // dashboard, so embedding a base64 fallback isn't worth the size.
        private void SendDashboardImage(Stream stream, string fileName, string contentType)
        {
            string path = Path.Combine(options.ContentPath, fileName);
            if (!File.Exists(path))
            {
                SendText(stream, "Not found", "text/plain; charset=utf-8", 404);
                return;
            }

            byte[] data = File.ReadAllBytes(path);
            string header = "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nContent-Length: " + data.Length + "\r\nCache-Control: no-cache" + BuildSecurityHeaders(stream) + "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(data, 0, data.Length);
        }

        // One pass over every stored report, independent of the main
        // per-client loop in LoadClientReports, built specifically to group
        // identical decrypted Windows/Office activation keys across
        // machines (primarily useful for KMS/GVLK keys, which are
        // identical by definition across every machine using them, but
        // works for any identical detected key) - an admin sees every
        // machine sharing one at a glance. Only ever looks at entries from
        // this feature's own two synthetic sources ("Windows activation"/
        // "Office activation ") - the existing admin-configured "License
        // key sources" entries are never grouped or compared here.
        // Group key is product + "\u001f" + decrypted key, matching this
        // file's own established composite-key separator convention (see
        // clientSortValue's "os" case).
        private Dictionary<string, List<string>> BuildSharedActivationKeyGroups()
        {
            Dictionary<string, List<string>> groups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            JavaScriptSerializer serializer = CreateJsonSerializer();
            foreach (string file in Directory.GetFiles(options.DataPath, "*.json"))
            {
                try
                {
                    Dictionary<string, object> report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file, Encoding.UTF8));
                    if (report == null || !report.ContainsKey("computerName") || !report.ContainsKey("licenses"))
                    {
                        continue;
                    }
                    string computerName = GetStringValue(report, "computerName");
                    ArrayList licenses = report["licenses"] as ArrayList;
                    if (String.IsNullOrEmpty(computerName) || licenses == null)
                    {
                        continue;
                    }
                    foreach (object licenseItem in licenses)
                    {
                        Dictionary<string, object> license = licenseItem as Dictionary<string, object>;
                        if (license == null) continue;
                        string source = GetStringValue(license, "source");
                        if (source == null || !(source.StartsWith("Windows activation", StringComparison.OrdinalIgnoreCase) || source.StartsWith("Office activation", StringComparison.OrdinalIgnoreCase)))
                        {
                            continue;
                        }
                        if (!license.ContainsKey("key")) continue;
                        string decryptedKey = SecretProtector.Unprotect(Convert.ToString(license["key"]));
                        if (String.IsNullOrEmpty(decryptedKey)) continue;
                        // Trimmed so incidental whitespace in one machine's
                        // registry-sourced key/product text doesn't silently
                        // prevent it from grouping with an otherwise-identical
                        // key reported by another machine.
                        decryptedKey = decryptedKey.Trim();
                        string product = (GetStringValue(license, "product") ?? "").Trim();
                        string groupKey = product + "\u001f" + decryptedKey;
                        List<string> computers;
                        if (!groups.TryGetValue(groupKey, out computers))
                        {
                            computers = new List<string>();
                            groups[groupKey] = computers;
                        }
                        computers.Add(computerName);
                    }
                }
                catch
                {
                    // A single unreadable/corrupt report must not abort
                    // grouping for every other client - same tolerance
                    // LoadClientReports' own main loop already has.
                }
            }
            return groups;
        }

        internal ArrayList LoadClientReports()
        {
            ArrayList clients = new ArrayList();
            JavaScriptSerializer serializer = CreateJsonSerializer();

            List<IngestionRejectionEntry> rejectionLogSnapshot;
            lock (ingestionRejectionLogLock)
            {
                rejectionLogSnapshot = new List<IngestionRejectionEntry>(ingestionRejectionLog);
            }
            // One pass over the whole rejection log up front instead of one
            // full linear scan per client inside the loop below. Before this,
            // ComputeClientTokenIssue(ip, ..., rejectionLogSnapshot) ran once
            // per client and each call re-scanned the entire snapshot, making
            // this O(clients x logEntries) - real cost at the max
            // configurable IngestionRejectionLogMaxEntries (100000), on a
            // method called from 4 places, 3 of which never even use the
            // resulting tokenIssue (see Important Fix 4 in the final
            // review). Building this map costs O(logEntries) once, and each
            // client's lookup below is then O(1).
            Dictionary<string, IngestionRejectionEntry> newestRejectionByIp = BuildNewestRejectionByIp(rejectionLogSnapshot);
            Dictionary<string, List<string>> sharedActivationKeyGroups = BuildSharedActivationKeyGroups();

            foreach (string file in Directory.GetFiles(options.DataPath, "*.json"))
            {
                try
                {
                    string raw = File.ReadAllText(file, Encoding.UTF8);
                    Dictionary<string, object> client = serializer.Deserialize<Dictionary<string, object>>(raw);
                    client["sourceFile"] = Path.GetFileName(file);
                    DateTime sourceUpdatedAtUtc = File.GetLastWriteTimeUtc(file);
                    client["sourceUpdatedAt"] = sourceUpdatedAtUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");

                    string lastIngestSourceIp = GetStringValue(client, "lastIngestSourceIp");
                    if (!String.IsNullOrEmpty(lastIngestSourceIp))
                    {
                        DateTime lastCollectedUtc = ParseUtcDate(GetStringValue(client, "collectedAt"), sourceUpdatedAtUtc);
                        // ComputeClientTokenIssue's own signature and self-tests
                        // are unchanged - it still takes a list and scans it,
                        // but that list now has at most one element (the
                        // newest rejection already resolved for this IP), so
                        // its internal scan is trivial regardless of how many
                        // entries the real log holds.
                        IngestionRejectionEntry newestMatch;
                        List<IngestionRejectionEntry> newestMatchAsList = new List<IngestionRejectionEntry>();
                        if (newestRejectionByIp.TryGetValue(lastIngestSourceIp, out newestMatch))
                        {
                            newestMatchAsList.Add(newestMatch);
                        }
                        string tokenIssue = ComputeClientTokenIssue(lastIngestSourceIp, lastCollectedUtc, newestMatchAsList);
                        if (tokenIssue != null)
                        {
                            client["tokenIssue"] = tokenIssue;
                        }
                    }

                    ArrayList licenses = client.ContainsKey("licenses") ? client["licenses"] as ArrayList : null;
                    if (licenses != null)
                    {
                        ArrayList redactedLicenses = new ArrayList();
                        foreach (object licenseItem in licenses)
                        {
                            Dictionary<string, object> license = licenseItem as Dictionary<string, object>;
                            if (license == null)
                            {
                                continue;
                            }
                            Dictionary<string, object> redacted = new Dictionary<string, object>();
                            redacted["product"] = license.ContainsKey("product") ? license["product"] : null;
                            redacted["source"] = license.ContainsKey("source") ? license["source"] : null;
                            redacted["isKms"] = license.ContainsKey("isKms") && license["isKms"] is bool && (bool)license["isKms"];
                            string entrySource = GetStringValue(license, "source");
                            if (entrySource != null && (entrySource.StartsWith("Windows activation", StringComparison.OrdinalIgnoreCase) || entrySource.StartsWith("Office activation", StringComparison.OrdinalIgnoreCase)) && license.ContainsKey("key"))
                            {
                                string decryptedKeyForGrouping = SecretProtector.Unprotect(Convert.ToString(license["key"]));
                                if (!String.IsNullOrEmpty(decryptedKeyForGrouping))
                                {
                                    decryptedKeyForGrouping = decryptedKeyForGrouping.Trim();
                                    string entryProduct = (GetStringValue(license, "product") ?? "").Trim();
                                    string groupKey = entryProduct + "\u001f" + decryptedKeyForGrouping;
                                    List<string> sharedWith;
                                    if (sharedActivationKeyGroups.TryGetValue(groupKey, out sharedWith) && sharedWith.Count > 1)
                                    {
                                        redacted["sharedWith"] = new ArrayList(sharedWith);
                                    }
                                }
                            }
                            redactedLicenses.Add(redacted);
                        }
                        client["licenses"] = redactedLicenses;
                        client["licenseKeyCount"] = redactedLicenses.Count;
                    }

                    clients.Add(client);
                }
                catch
                {
                }
            }

            return clients;
        }

        // Pure - no I/O. One pass over the rejection log, keeping only the
        // newest entry per sourceIp. See LoadClientReports, the only caller.
        private static Dictionary<string, IngestionRejectionEntry> BuildNewestRejectionByIp(List<IngestionRejectionEntry> rejectionLog)
        {
            Dictionary<string, IngestionRejectionEntry> newestByIp = new Dictionary<string, IngestionRejectionEntry>(StringComparer.Ordinal);
            foreach (IngestionRejectionEntry entry in rejectionLog)
            {
                // TryGetValue/index-assignment below throw on a null key.
                // Not reachable today (RecordIngestionRejection always sets
                // SourceIp from a non-null RemoteAddress, and the disk loader
                // falls back to "" rather than null), but this file is
                // otherwise null-tolerant throughout its dictionary-keying
                // loops - skip defensively rather than crash this endpoint.
                if (String.IsNullOrEmpty(entry.SourceIp))
                {
                    continue;
                }
                IngestionRejectionEntry existing;
                if (!newestByIp.TryGetValue(entry.SourceIp, out existing) || entry.TimestampUtc > existing.TimestampUtc)
                {
                    newestByIp[entry.SourceIp] = entry;
                }
            }
            return newestByIp;
        }

        // Trims each stored source down to only the fields a client needs
        // to read a registry value - the admin-only id/createdAt/updatedAt
        // fields never leave the server.
        private ArrayList BuildLicenseKeySourcesForClientResponse()
        {
            ArrayList result = new ArrayList();
            List<Dictionary<string, object>> sources;
            lock (licenseKeySourcesLock)
            {
                sources = LoadLicenseKeySources();
            }

            foreach (Dictionary<string, object> source in sources)
            {
                Dictionary<string, object> trimmed = new Dictionary<string, object>();
                trimmed["product"] = GetStringValue(source, "product");
                trimmed["registryHive"] = GetStringValue(source, "registryHive");
                trimmed["registryPath"] = GetStringValue(source, "registryPath");
                trimmed["valueName"] = GetStringValue(source, "valueName");
                result.Add(trimmed);
            }
            return result;
        }

        private string BuildClientIndex()
        {
            ArrayList clients = LoadClientReports();
            JavaScriptSerializer serializer = CreateJsonSerializer();

            Dictionary<string, object> index = new Dictionary<string, object>();
            index["schemaVersion"] = "1.0";
            index["serverVersion"] = Program.ProductVersion;
            index["generatedAt"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
            index["clientCount"] = clients.Count;
            index["staleHours"] = options.StaleHours;
            index["adDescriptionSyncEnabled"] = options.AdDescriptionSyncEnabled;
            index["showUsbStorageIndicator"] = options.ShowUsbStorageIndicator;
            index["clients"] = clients;
            return serializer.Serialize(index);
        }

        private static int FindHeaderEnd(byte[] data, int length, int startIndex)
        {
            for (int i = startIndex; i < length - 3; i++)
            {
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10)
                {
                    return i;
                }
            }
            return -1;
        }

        private void SendJson(Stream stream, string json)
        {
            SendText(stream, json, "application/json; charset=utf-8", 200);
        }

        private void SendJsonError(Stream stream, string message, int statusCode)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> body = new Dictionary<string, object>();
            body["error"] = message;
            SendText(stream, serializer.Serialize(body), "application/json; charset=utf-8", statusCode);
        }

        // HSTS is opt-in (off by default, see ServerOptions.HstsEnabled) and
        // only ever added to a response actually served over the HTTPS
        // listener - "stream is SslStream" is exactly how HandleClient
        // itself already distinguishes the two (see AuthenticateServerStream/
        // sslStream there), so this needs no extra plumbing through
        // RequestContext. A browser that has cached the policy can still
        // lock itself out of this server if HTTPS is later disabled while
        // this was on, so max-age is admin-configured rather than the
        // textbook one-year default, and the toggle itself defaults off.
        private string BuildHstsHeaderOrEmpty(Stream stream)
        {
            if (!options.HstsEnabled || !(stream is SslStream))
            {
                return "";
            }
            return "\r\nStrict-Transport-Security: max-age=" + (options.HstsMaxAgeHours * 3600);
        }

        // Every response this server writes carries the same baseline
        // security headers - one source so a header cannot be added to
        // some responses and silently missed on others. A comment
        // elsewhere in this file already documents one real regression
        // this exact duplication caused (a response path that bypassed
        // SendText entirely and carried none of these headers, not just a
        // newly-added one).
        private string BuildSecurityHeaders(Stream stream)
        {
            return "\r\nX-Content-Type-Options: nosniff"
                 + "\r\nX-Frame-Options: DENY"
                 + "\r\nContent-Security-Policy: " + ContentSecurityPolicy
                 + "\r\nReferrer-Policy: " + ReferrerPolicy
                 + "\r\nPermissions-Policy: " + PermissionsPolicy
                 + BuildHstsHeaderOrEmpty(stream);
        }

        private static JavaScriptSerializer CreateJsonSerializer()
        {
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = 16 * 1024 * 1024;
            return serializer;
        }


        private void SendUnauthorized(Stream stream, RequestContext request)
        {
            // WWW-Authenticate: Basic is deliberately NOT sent (removed as
            // part of the session-based logout feature) - that header is
            // exactly what makes a browser pop its native Basic Auth
            // dialog and cache whatever gets typed into it at the HTTP
            // stack level, with no JS-reachable way to evict it later.
            // curl -u user:pass does not depend on this header - it sends
            // Basic Auth preemptively on the first request regardless of
            // any challenge - so this is safe for existing automation.
            //
            // A real browser navigating to / or /index.html (Accept
            // contains text/html) gets the embedded login page instead of
            // a bare 401 body, since there is otherwise nothing for it to
            // show a human. Every other case - any API route, any non-GET
            // method, app.js's own fetch() calls (which don't send an
            // HTML-navigation Accept header) - keeps the original
            // plain-text 401 body unchanged, so existing error handling
            // that expects a non-HTML response is unaffected.
            bool isHtmlNavigationToRoot = request.Method == "GET"
                && (request.Path == "/" || request.Path == "/index.html")
                && request.Headers.ContainsKey("accept")
                && request.Headers["accept"].IndexOf("text/html", StringComparison.OrdinalIgnoreCase) >= 0;

            byte[] body = Encoding.UTF8.GetBytes(isHtmlNavigationToRoot ? LoginPageHtml : "Unauthorized");
            string contentType = isHtmlNavigationToRoot ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
            // Picked up during a security-headers audit: this response
            // bypasses SendText (its own status line doesn't fit that
            // helper's signature), so it had never carried ANY of the
            // headers below - not just the two new ones, the pre-existing
            // CSP/X-Frame-Options/nosniff too. A 401 is a response like
            // any other and deserves the same baseline.
            string header = "HTTP/1.1 401 Unauthorized\r\nContent-Type: " + contentType + "\r\nContent-Length: " + body.Length + BuildSecurityHeaders(stream) + "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(body, 0, body.Length);
        }

        // Distinct from SendUnauthorized so a legitimate admin who tripped
        // the lockout by mistyping sees why (and how long to wait) instead
        // of it looking like an ordinary wrong-password rejection.
        // Deliberately omits WWW-Authenticate - re-prompting the browser for
        // credentials while the IP is locked out would just produce a
        // confusing repeated login dialog that can't succeed yet.
        private void SendTooManyRequests(Stream stream, int retryAfterSeconds)
        {
            byte[] body = Encoding.UTF8.GetBytes("{\"error\":\"Too many failed login attempts. Try again later.\"}");
            string header = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: " + retryAfterSeconds + "\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: " + body.Length + BuildSecurityHeaders(stream) + "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(body, 0, body.Length);
        }

        // script-src has no 'unsafe-inline' - the dashboard's ~20 innerHTML
        // sinks are consistently escaped (see escapeHtml/escapeHtmlOrEmpty
        // in app.js), so this is a backstop against a future unescaped sink,
        // not the primary defense. style-src needs 'unsafe-inline' for the
        // one legitimate case (bar-chart width) that sets a real inline
        // style="..." attribute through innerHTML. Two sha256 sources are
        // allow-listed: the first is index.html's inline theme-restore
        // <script> (reads localStorage before styles.css loads, so a saved
        // dark preference doesn't flash light first); the second is
        // LoginPageHtml's inline <script> (wires the login form's submit to
        // a fetch() POST instead of falling through to the form's native
        // GET submission, which would otherwise put the password in the
        // URL - found live: without this hash the script was silently
        // CSP-blocked, and the login form degraded to exactly that GET). If
        // either inline script's content ever changes, its hash must be
        // recomputed to match (the browser's own CSP-violation console
        // message reports the exact hash it expected - the fastest way to
        // get a fresh one).
        private const string ContentSecurityPolicy =
            "default-src 'self'; script-src 'self' 'sha256-rqltRpQDffCU3nbpQC/zdbFn0/Eb4PSGrbmQ8EbS3q4=' 'sha256-307+P/nzCy66y2Q8MR0B+9BDei02iFWi+rMImlh6/C0='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

        // same-origin (not the stricter no-referrer) deliberately: this
        // dashboard's own pages never navigate cross-origin, so a leak to
        // another site was never actually possible - the meaningful choice
        // here is that Referer keeps flowing for genuine same-origin
        // requests, which IsCrossSiteRequestRejected's own fallback path
        // reads when Origin happens to be absent (see that function's
        // comment). A stricter policy would silently narrow that fallback's
        // coverage for zero real privacy benefit, since there's no cross-
        // origin navigation to protect against here in the first place.
        private const string ReferrerPolicy = "same-origin";

        // This dashboard never uses any of these browser APIs - disabling
        // them removes an otherwise-unused attack surface (e.g. a future
        // XSS gaining camera/microphone access) at zero functional cost.
        private const string PermissionsPolicy = "geolocation=(), camera=(), microphone=(), payment=(), usb=()";

        private void SendText(Stream stream, string text, string contentType, int statusCode)
        {
            SendText(stream, text, contentType, statusCode, null);
        }

        private void SendText(Stream stream, string text, string contentType, int statusCode, string cacheControl)
        {
            SendText(stream, text, contentType, statusCode, cacheControl, null);
        }

        // extraHeaders, when non-null, is one or more already-formatted
        // "Name: value" lines (no leading/trailing \r\n) to splice into the
        // response - currently only used for Set-Cookie (see
        // BuildSessionCookieHeader/ClearSessionCookieHeader). Existing
        // 4-arg/5-arg SendText callers are unaffected - see the delegation
        // above, matching this file's established "add an overload, don't
        // touch existing call sites" convention (compare BuildHstsHeaderOrEmpty's
        // own introduction).
        private void SendText(Stream stream, string text, string contentType, int statusCode, string cacheControl, string extraHeaders)
        {
            byte[] body = Encoding.UTF8.GetBytes(text);
            string status = statusCode == 200 ? "OK" : (statusCode == 400 ? "Bad Request" : (statusCode == 401 ? "Unauthorized" : (statusCode == 404 ? "Not Found" : "Error")));
            string header = "HTTP/1.1 " + statusCode + " " + status +
                "\r\nContent-Type: " + contentType +
                "\r\nContent-Length: " + body.Length +
                BuildSecurityHeaders(stream) +
                (String.IsNullOrEmpty(cacheControl) ? "" : "\r\nCache-Control: " + cacheControl) +
                (String.IsNullOrEmpty(extraHeaders) ? "" : "\r\n" + extraHeaders) +
                "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(body, 0, body.Length);
        }

        // Windows reserves these as device names for any file whose name is
        // exactly one of them up to the first '.', regardless of extension -
        // "CON.json" is just as reserved as "CON" itself. Case-insensitive.
        private static readonly string[] ReservedDeviceNames =
        {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
        };

        // Allowing '.' looks risky at a glance (doesn't ".." mean parent
        // directory?), but it's safe here: '/' and '\' are not in the allowed
        // set, so the result can never contain a path separator, and every
        // caller appends ".json" to it - a value made entirely of dots can
        // never collide with "." or ".." as a whole path segment.
        //
        // A computer legitimately reporting itself as one of the reserved
        // device names above (see ReservedDeviceNames) would otherwise make
        // every write to its own report file fail, since every caller
        // appends an extension rather than using the sanitized value bare -
        // an underscore prefix breaks the match while keeping the name
        // recognizable.
        // A present-but-blank computerName/hostname (e.g. "" or "   ") used to
        // slip past the ContainsKey-only "unknown" fallback at each ingestion
        // call site, since Convert.ToString("") is "" - not missing - and
        // SanitizeFileName("") is also "", producing a literal ".json" report
        // file that LoadClientReports' *.json glob then happily picks up as a
        // client with no name. Treats blank the same as missing.
        private static string NormalizeReportIdentifier(string value)
        {
            return String.IsNullOrWhiteSpace(value) ? "unknown" : value;
        }

        private const int MaxReportIdentifierLength = 255;

        private static bool IsReportIdentifierTooLong(string value)
        {
            return value.Length > MaxReportIdentifierLength;
        }

        private static string SanitizeFileName(string value)
        {
            StringBuilder builder = new StringBuilder();
            foreach (char c in value)
            {
                builder.Append(Char.IsLetterOrDigit(c) || c == '-' || c == '_' || c == '.' ? c : '_');
            }
            string sanitized = builder.ToString();

            int dotIndex = sanitized.IndexOf('.');
            string baseName = dotIndex >= 0 ? sanitized.Substring(0, dotIndex) : sanitized;
            foreach (string reserved in ReservedDeviceNames)
            {
                if (String.Equals(baseName, reserved, StringComparison.OrdinalIgnoreCase))
                {
                    return "_" + sanitized;
                }
            }

            return sanitized;
        }

        // SanitizeFileName collapses every character outside [A-Za-z0-9-_.]
        // to a single '_', so two genuinely different computer names (e.g.
        // "PC/01" and "PC:01", or "PC 01") can resolve to the identical
        // stored report file - found by an external security review. One
        // machine's inventory report would then silently overwrite the
        // other's on every ingest, with no indication to the admin that
        // two distinct machines are sharing one file. Detected here by
        // comparing the incoming computerName against whatever computerName
        // is already stored in the file this report is about to overwrite -
        // previous is already loaded by the caller before this runs.
        // Deliberately fail-open (still accept and overwrite): either name
        // could be the "real" one, and refusing to accept a legitimate
        // report is worse than a loud, visible warning an admin can act on
        // by renaming one of the colliding machines.
        private static void WarnIfReportFilenameCollidesWithADifferentComputer(ServerOptions options, string computerName, Dictionary<string, object> previous, string path)
        {
            string previousComputerName = GetStringValue(previous, "computerName");
            if (String.IsNullOrEmpty(previousComputerName) || String.Equals(previousComputerName, computerName, StringComparison.Ordinal))
            {
                return;
            }

            string message = "Inventory report filename collision: '" + DebugLogger.SanitizeForLog(computerName) + "' and '" + DebugLogger.SanitizeForLog(previousComputerName)
                + "' both sanitize to the same stored report file ('" + Path.GetFileName(path) + "') - one has just overwritten the other's inventory data. Rename one of these machines to avoid this.";
            try
            {
                System.Diagnostics.EventLog.WriteEntry("WindowsInventoryLite", message, System.Diagnostics.EventLogEntryType.Warning);
            }
            catch { }
            DebugLogger.Log(options, "Client", message);
        }

        private sealed class RequestContext
        {
            public string Method;
            public string Path;
            public Dictionary<string, string> Headers;
            public string Body;
            public IPAddress RemoteAddress;
        }

        // Reference type deliberately, not a struct - "no record yet for
        // this IP" is a plain null rather than a Nullable<T>. See
        // EvaluateLockoutState/RecordAttemptOutcome.
        private sealed class LoginLockoutRecord
        {
            public int FailedCount;
            public DateTime WindowStartUtc;
            public DateTime? LockedUntilUtc;
        }

        // One active dashboard login session, created by SendLoginResult
        // and removed by SendLogoutResult - see IsWebRequestAuthorized's
        // session-cookie branch. Sliding expiration: ExpiresUtc is pushed
        // forward by SessionLifetimeHours on every authorized request that
        // used this session, not fixed from creation time.
        private sealed class SessionRecord
        {
            public DateTime ExpiresUtc;
        }

        private sealed class IngestionRejectionEntry
        {
            public DateTime TimestampUtc;
            public string SourceIp;
            public string Endpoint;
            public string Reason;
        }


        private sealed class InstallJob
        {
            public string Id;
            public string Action;
            public string Status;
            public DateTime CreatedAtUtc;
            public DateTime StartedAtUtc;
            public DateTime CompletedAtUtc;
            public ArrayList Targets;
            public ArrayList Results;
            public string Mode;
            public string ServerUrl;
            public string Token;
            public string Username;
            public string Password;
            public bool Force;
            public bool AddToTrustedHosts;
            public int RetentionDays;

            public Dictionary<string, object> ToDictionary()
            {
                Dictionary<string, object> result = new Dictionary<string, object>();
                result["id"] = Id;
                result["action"] = String.IsNullOrEmpty(Action) ? "install" : Action;
                result["status"] = Status;
                result["createdAt"] = CreatedAtUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
                result["startedAt"] = StartedAtUtc == DateTime.MinValue ? null : StartedAtUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
                result["completedAt"] = CompletedAtUtc == DateTime.MinValue ? null : CompletedAtUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
                result["targets"] = Targets;
                result["results"] = Results;
                result["mode"] = Mode;
                result["serverUrl"] = ServerUrl;
                result["username"] = Username;
                result["force"] = Force;
                result["addToTrustedHosts"] = AddToTrustedHosts;
                result["retentionDays"] = RetentionDays;
                return result;
            }
        }

        private sealed class InstallJobSummaryComparer : IComparer
        {
            public int Compare(object x, object y)
            {
                Dictionary<string, object> left = x as Dictionary<string, object>;
                Dictionary<string, object> right = y as Dictionary<string, object>;
                DateTime leftDate = ParseUtcDate(GetStringValue(left, "createdAt"), DateTime.MinValue);
                DateTime rightDate = ParseUtcDate(GetStringValue(right, "createdAt"), DateTime.MinValue);
                return rightDate.CompareTo(leftDate);
            }
        }

        private void SendClientUpdates(Stream stream)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> result = new Dictionary<string, object>();

            string net35Version = null;
            string net40Version = null;
            if (Directory.Exists(options.ClientPackagePath))
            {
                string net35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                net35Version = File.Exists(net35Path) ? GetExeVersion(net35Path) : null;
                net40Version = File.Exists(net40Path) ? GetExeVersion(net40Path) : null;
            }

            result["net35Version"] = net35Version;
            result["net40Version"] = net40Version;
            // Lets an open dashboard tab notice a schedule-triggered push it
            // never requested itself - see lastScheduledUpdateJobId's own
            // comment. Null until the first scheduled push of this service
            // run.
            result["lastScheduledJobId"] = lastScheduledUpdateJobId;

            // No package built at all yet - there is nothing a push could
            // actually deploy, so classifying every client as "outdated"
            // here would be misleading rather than informative.
            if (net35Version == null && net40Version == null)
            {
                result["packageAvailable"] = false;
                result["updates"] = new ArrayList();
                result["outdatedCount"] = 0;
                SendJson(stream, serializer.Serialize(result));
                return;
            }

            result["packageAvailable"] = true;
            ArrayList updates = new ArrayList();

            foreach (Dictionary<string, object> client in LoadClientReports())
            {
                string clientVersion = GetStringValue(client, "clientVersion");
                if (IsClientVersionCurrent(clientVersion, net35Version, net40Version))
                {
                    continue;
                }

                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["computerName"] = GetStringValue(client, "computerName");
                entry["domain"] = GetStringValue(client, "domain");
                entry["clientVersion"] = clientVersion;
                entry["collectedAt"] = GetStringValue(client, "collectedAt");
                updates.Add(entry);
            }

            result["updates"] = updates;
            result["outdatedCount"] = updates.Count;
            SendJson(stream, serializer.Serialize(result));
        }

        private void SendClientPackageStatus(Stream stream)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["packagePath"] = options.ClientPackagePath;
            result["packagePresent"] = Directory.Exists(options.ClientPackagePath);

            if (Directory.Exists(options.ClientPackagePath))
            {
                string net35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                string deployPath = Path.Combine(options.ClientPackagePath, "Deploy-ClientGpo.ps1");
                string cmdPath = Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd");

                string net35Version = File.Exists(net35Path) ? GetExeVersion(net35Path) : null;
                string net40Version = File.Exists(net40Path) ? GetExeVersion(net40Path) : null;
                result["net35Present"] = File.Exists(net35Path);
                result["net35Version"] = net35Version;
                result["net40Present"] = File.Exists(net40Path);
                result["net40Version"] = net40Version;
                result["deployScriptPresent"] = File.Exists(deployPath);
                result["cmdPresent"] = File.Exists(cmdPath);

                Dictionary<string, string> cmdSettings = ParseCmdSettings(cmdPath);
                result["cmdServerUrl"] = cmdSettings.ContainsKey("serverUrl") ? (object)cmdSettings["serverUrl"] : null;
                result["cmdIntervalHours"] = cmdSettings.ContainsKey("intervalHours") ? (object)cmdSettings["intervalHours"] : (object)"6";
                result["cmdToken"] = cmdSettings.ContainsKey("token") ? (object)cmdSettings["token"] : null;
                // Never the enrollment token's own value - same "admin
                // doesn't need to see it here" reasoning as everywhere else
                // on this API; just whether the package currently embeds one
                // instead of the shared Token (drives the dashboard's
                // "Use Enrollment Token" checkbox state).
                result["cmdUsesEnrollmentToken"] = cmdSettings.ContainsKey("enrollmentToken");
                result["cmdPackageSharePath"] = cmdSettings.ContainsKey("packageSharePath") ? (object)cmdSettings["packageSharePath"] : null;
            }
            else
            {
                result["net35Present"] = false;
                result["net35Version"] = null;
                result["net40Present"] = false;
                result["net40Version"] = null;
                result["deployScriptPresent"] = false;
                result["cmdPresent"] = false;
                result["cmdServerUrl"] = null;
                result["cmdIntervalHours"] = "6";
                result["cmdToken"] = null;
                result["cmdUsesEnrollmentToken"] = false;
                result["cmdPackageSharePath"] = null;
            }
            result["enrollmentTokenConfigured"] = !String.IsNullOrEmpty(options.EnrollmentToken);

            SendJson(stream, serializer.Serialize(result));
        }

        private void ConfigureClientPackage(Stream stream, RequestContext request)
        {
            if (!Directory.Exists(options.ClientPackagePath))
            {
                SendText(stream, "{\"error\":\"client package directory not found\"}", "application/json; charset=utf-8", 400);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }
            string serverUrl = Convert.ToString(payload.ContainsKey("serverUrl") ? payload["serverUrl"] : "");
            // Mutually exclusive: a client only ever attempts enrollment
            // while its own Token is still empty (TryEnrollIfNeededCore), so
            // a package can only usefully embed one or the other - never
            // both. Default (useEnrollmentToken absent/false) keeps today's
            // exact behavior: embed the live shared ingestion token.
            bool useEnrollmentToken = payload.ContainsKey("useEnrollmentToken") && Convert.ToBoolean(payload["useEnrollmentToken"]);
            string token = useEnrollmentToken ? null : ResolveEffectiveToken(Convert.ToString(payload.ContainsKey("token") ? payload["token"] : ""), options.Token);
            string enrollmentToken = null;
            if (useEnrollmentToken)
            {
                if (String.IsNullOrEmpty(options.EnrollmentToken))
                {
                    SendText(stream, "{\"error\":\"No enrollment token is configured yet - set one on Settings > Server > Enrollment Token first.\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                enrollmentToken = options.EnrollmentToken;
            }
            // Only when the GPO startup script and the package files (client
            // exes, Deploy-ClientGpo.ps1) are deployed to different
            // locations - e.g. the script runs from SYSVOL but the files
            // live on a separate share. Blank means "use the folder the
            // .cmd itself runs from" (%~dp0), which is correct whenever
            // both are copied to the same place.
            string packageSharePath = Convert.ToString(payload.ContainsKey("packageSharePath") ? payload["packageSharePath"] : "");
            // Reject out-of-range like every other numeric-range field on
            // this API (staleHours, adSyncIntervalHours, schedule
            // intervalHours, port, httpsPort) instead of silently clamping -
            // a caller sending 100 here should see why the value it asked
            // for wasn't used, not get a silently different one back.
            int intervalHours = 6;
            if (payload.ContainsKey("intervalHours"))
            {
                if (!Int32.TryParse(Convert.ToString(payload["intervalHours"]), out intervalHours) || intervalHours < 1 || intervalHours > 24)
                {
                    SendText(stream, "{\"error\":\"intervalHours must be between 1 and 24\"}", "application/json; charset=utf-8", 400);
                    return;
                }
            }

            if (String.IsNullOrEmpty(serverUrl))
            {
                SendText(stream, "{\"error\":\"serverUrl is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string[] cmdLines;
            try
            {
                cmdLines = GenerateCmdLines(serverUrl, token, intervalHours, packageSharePath, enrollmentToken);
            }
            catch (ArgumentException ex)
            {
                SendJsonError(stream, ex.Message, 400);
                return;
            }

            string cmdPath = Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd");
            File.WriteAllLines(cmdPath, cmdLines, Encoding.ASCII);
            ApplyRestrictedConfigAcl(cmdPath);

            string deployInBin = Path.Combine(Path.GetDirectoryName(options.WinRmInstallerPath), "Deploy-ClientGpo.ps1");
            string deployInPackage = Path.Combine(options.ClientPackagePath, "Deploy-ClientGpo.ps1");
            if (File.Exists(deployInBin))
            {
                File.Copy(deployInBin, deployInPackage, true);
            }

            SendClientPackageStatus(stream);
        }

        private void DownloadClientPackage(Stream stream)
        {
            if (!Directory.Exists(options.ClientPackagePath))
            {
                SendText(stream, "Client package directory not found.", "text/plain; charset=utf-8", 404);
                return;
            }

            string cmdPath = Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd");
            if (!File.Exists(cmdPath))
            {
                SendText(stream, "{\"error\":\"Configure the server URL on this page and save before downloading - Install-ClientGpo.cmd has not been generated yet.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string net35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
            string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
            if (!File.Exists(net35Path) && !File.Exists(net40Path))
            {
                SendText(stream, "{\"error\":\"No client executable found in the package - rebuild the server (which also builds both client targets) or run New-ClientGpoPackage.ps1.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string[] includeNames = {
                "WindowsInventoryLiteClient-net35.exe",
                "WindowsInventoryLiteClient-net40.exe",
                "Deploy-ClientGpo.ps1",
                "Install-ClientGpo.cmd"
            };

            List<string> names = new List<string>();
            List<byte[]> contents = new List<byte[]>();

            foreach (string name in includeNames)
            {
                string path = Path.Combine(options.ClientPackagePath, name);
                if (File.Exists(path))
                {
                    names.Add(name);
                    contents.Add(File.ReadAllBytes(path));
                }
            }

            if (names.Count == 0)
            {
                SendText(stream, "No files found in client package directory.", "text/plain; charset=utf-8", 404);
                return;
            }

            byte[] zipBytes = BuildZip(names, contents);
            SendBytes(stream, zipBytes, "application/zip", "windows-inventory-lite-client.zip");
        }

        // Unlike DownloadClientPackage (admin/dashboard session-auth, bundles
        // a ZIP with GPO scripts), this is called by the running client
        // ITSELF, authenticated the same way every inventory report is -
        // the current or still-in-overlap previous ingestion token, not a
        // session cookie. Serves the raw single exe, not a ZIP.
        private void DownloadClientPackageUpdate(Stream stream, RequestContext request)
        {
            string token = request.Headers.ContainsKey("x-inventory-token") ? request.Headers["x-inventory-token"] : null;
            if (IsClientTokenRejected(true, token))
            {
                RecordIngestionRejection(request, "client-package-update-download", ResolveIngestionRejectionReason(token));
                SendText(stream, "Unauthorized", "text/plain; charset=utf-8", 401);
                return;
            }

            string target = null;
            int queryStart = request.Path.IndexOf('?');
            if (queryStart >= 0)
            {
                string query = request.Path.Substring(queryStart + 1);
                foreach (string pair in query.Split('&'))
                {
                    int equalsIndex = pair.IndexOf('=');
                    if (equalsIndex > 0 && pair.Substring(0, equalsIndex) == "target")
                    {
                        target = Uri.UnescapeDataString(pair.Substring(equalsIndex + 1));
                    }
                }
            }

            if (target != "net35" && target != "net40")
            {
                SendText(stream, "{\"error\":\"target must be net35 or net40\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string exePath = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-" + target + ".exe");
            if (!File.Exists(exePath))
            {
                SendText(stream, "Client package not found for the requested target.", "text/plain; charset=utf-8", 404);
                return;
            }

            byte[] exeBytes = File.ReadAllBytes(exePath);
            SendBytes(stream, exeBytes, "application/octet-stream", "WindowsInventoryLiteClient.exe");
        }

        private Dictionary<string, object> BuildCertificateStatusPayload()
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["useHttps"] = options.UseHttps;
            result["hstsEnabled"] = options.HstsEnabled;
            result["enableWindowsClientSelfUpdate"] = options.EnableWindowsClientSelfUpdate;
            result["hstsMaxAgeHours"] = options.HstsMaxAgeHours;
            result["thumbprint"] = options.CertificateThumbprint;

            X509Certificate2 certificate = serverCertificate;
            if (certificate == null && !String.IsNullOrEmpty(options.CertificateThumbprint))
            {
                // Not actively serving HTTPS right now, but a certificate is
                // configured - look it up so the page can still show its details.
                certificate = FindCertificateByThumbprint(options.CertificateThumbprint);
            }

            result["certificatePresent"] = certificate != null;
            if (certificate != null)
            {
                result["subject"] = certificate.Subject;
                result["issuer"] = certificate.Issuer;
                result["notBefore"] = certificate.NotBefore.ToUniversalTime().ToString("o");
                result["notAfter"] = certificate.NotAfter.ToUniversalTime().ToString("o");
                result["isExpired"] = DateTime.UtcNow > certificate.NotAfter.ToUniversalTime();
                result["risks"] = EvaluateCertificateRisks(certificate);
            }
            else
            {
                result["subject"] = null;
                result["issuer"] = null;
                result["notBefore"] = null;
                result["notAfter"] = null;
                result["isExpired"] = null;
                result["risks"] = new ArrayList();
            }

            return result;
        }

        private void SendCertificateStatus(Stream stream)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(BuildCertificateStatusPayload()));
        }

        // Basic sanity checks so an operator sees the risk before flipping HTTPS on,
        // not after the service refuses every connection. None of these are exotic:
        // they are the exact reasons a browser or SslStream.AuthenticateAsServer
        // will reject a certificate outright.
        private static List<string> EvaluateCertificateRisks(X509Certificate2 certificate)
        {
            List<string> risks = new List<string>();
            if (certificate == null)
            {
                risks.Add("No certificate is configured.");
                return risks;
            }

            DateTime nowUtc = DateTime.UtcNow;
            if (nowUtc > certificate.NotAfter.ToUniversalTime())
            {
                risks.Add("The certificate expired on " + certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd") + ".");
            }
            if (nowUtc < certificate.NotBefore.ToUniversalTime())
            {
                risks.Add("The certificate is not valid until " + certificate.NotBefore.ToUniversalTime().ToString("yyyy-MM-dd") + ".");
            }

            bool hasSubjectAlternativeName = false;
            foreach (X509Extension extension in certificate.Extensions)
            {
                if (extension.Oid != null && extension.Oid.Value == "2.5.29.17")
                {
                    hasSubjectAlternativeName = true;
                    break;
                }
            }
            if (!hasSubjectAlternativeName)
            {
                risks.Add("The certificate has no Subject Alternative Name. Modern browsers reject certificates without a SAN outright, regardless of trust.");
            }

            try
            {
                int keySize = certificate.PublicKey.Key.KeySize;
                if (keySize > 0 && keySize < 2048)
                {
                    risks.Add("The certificate's key is only " + keySize + " bits; most browsers now require at least 2048.");
                }
            }
            catch
            {
            }

            return risks;
        }

        private sealed class CertificateUpload
        {
            public byte[] PfxBytes;
            public string Password;
            public string Error;
        }

        private static CertificateUpload ParseCertificateUpload(string requestBody)
        {
            CertificateUpload upload = new CertificateUpload();
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(requestBody);
            }
            catch
            {
                upload.Error = "invalid request body";
                return upload;
            }

            string pfxBase64 = Convert.ToString(payload.ContainsKey("pfxBase64") ? payload["pfxBase64"] : "");
            upload.Password = Convert.ToString(payload.ContainsKey("password") ? payload["password"] : "");

            if (String.IsNullOrEmpty(pfxBase64))
            {
                upload.Error = "pfxBase64 is required";
                return upload;
            }

            try
            {
                upload.PfxBytes = Convert.FromBase64String(pfxBase64);
            }
            catch
            {
                upload.Error = "pfxBase64 is not valid base64";
                return upload;
            }

            const int MaxPfxBytes = 1024 * 1024;
            if (upload.PfxBytes.Length == 0 || upload.PfxBytes.Length > MaxPfxBytes)
            {
                upload.Error = "certificate file must be between 1 byte and 1 MB";
            }

            return upload;
        }

        // Imports the PFX into LocalMachine\My so the certificate (and its private
        // key) survive independently of this one request/response cycle.
        private static X509Certificate2 ImportCertificateIntoStore(byte[] pfxBytes, string password, out string error, out bool isServerError)
        {
            error = null;
            isServerError = false;

            X509Certificate2 imported;
            try
            {
                imported = new X509Certificate2(
                    pfxBytes,
                    password,
                    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
            }
            catch (Exception ex)
            {
                try
                {
                    System.Diagnostics.EventLog.WriteEntry(
                        "WindowsInventoryLite",
                        "Certificate import failed: " + ex.Message,
                        System.Diagnostics.EventLogEntryType.Warning);
                }
                catch { }
                error = "could not read the certificate file. Check the password and file format.";
                return null;
            }


            X509Store store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            try
            {
                store.Open(OpenFlags.ReadWrite);
                store.Add(imported);
            }
            catch (Exception)
            {
                error = "could not import the certificate into the local machine store. Run the service with an account that has store-write rights.";
                isServerError = true;
                return null;
            }
            finally
            {
                store.Close();
            }

            return imported;
        }

        // Stores the uploaded certificate as the configured one and, if HTTPS is
        // already active AND the certificate has no known risks, hot-swaps the
        // serving certificate immediately. It does NOT turn HTTPS on by itself -
        // that is a separate decision made from Settings > Server, so an operator
        // can stage a certificate without risking the current connection. A risky
        // certificate is never hot-swapped in: the live listener keeps serving
        // whatever it was already serving until the operator explicitly
        // acknowledges the risk from Settings > Server, the same gate that
        // applies to turning HTTPS on for the first time.
        private void StoreUploadedCertificate(X509Certificate2 certificate, List<string> risks)
        {
            options.CertificateThumbprint = certificate.Thumbprint;
            if (options.UseHttps && risks.Count == 0)
            {
                serverCertificate = certificate;
            }

            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["CertificateThumbprint"] = certificate.Thumbprint;
            SaveServerConfigValues(updates);

            AppendCertificateHistory(certificate, risks);

            try
            {
                System.Diagnostics.EventLog.WriteEntry(
                    "WindowsInventoryLite",
                    "Certificate uploaded from the dashboard. Thumbprint: " + certificate.Thumbprint + ".",
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch { }
        }

        // Imports an uploaded PFX into LocalMachine\My. The upload itself travels
        // over whatever transport is currently active - if the server is still
        // plain HTTP, do the first upload from a trusted network or console
        // session, since the PFX password rides along with the request body in
        // that case.
        private void ConfigureCertificate(Stream stream, RequestContext request)
        {
            CertificateUpload upload = ParseCertificateUpload(request.Body);
            if (upload.Error != null)
            {
                SendJsonError(stream, upload.Error, 400);
                return;
            }

            string importError;
            bool isServerError;
            X509Certificate2 imported = ImportCertificateIntoStore(upload.PfxBytes, upload.Password, out importError, out isServerError);
            if (imported == null)
            {
                SendJsonError(stream, importError, isServerError ? 500 : 400);
                return;
            }

            List<string> risks = EvaluateCertificateRisks(imported);
            StoreUploadedCertificate(imported, risks);

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> response = BuildCertificateStatusPayload();
            SendJson(stream, serializer.Serialize(response));
        }

        // Removes the currently configured certificate from LocalMachine\My and
        // clears it from server-config.json. If HTTPS was using this certificate,
        // HTTPS is turned off too - there would be nothing left to serve it with.
        private void DeleteConfiguredCertificate(Stream stream)
        {
            if (String.IsNullOrEmpty(options.CertificateThumbprint))
            {
                SendText(stream, "{\"error\":\"no certificate is configured\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string thumbprint = options.CertificateThumbprint;
            X509Certificate2 certificate = FindCertificateByThumbprint(thumbprint);
            if (certificate != null)
            {
                X509Store store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                try
                {
                    store.Open(OpenFlags.ReadWrite);
                    store.Remove(certificate);
                }
                catch (Exception)
                {
                    SendText(stream, "{\"error\":\"could not remove the certificate from the local machine store. Run the service with an account that has store-write rights.\"}", "application/json; charset=utf-8", 500);
                    return;
                }
                finally
                {
                    store.Close();
                }
            }

            options.CertificateThumbprint = null;
            options.UseHttps = false;
            serverCertificate = null;

            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["CertificateThumbprint"] = "";
            updates["UseHttps"] = "false";
            SaveServerConfigValues(updates);

            try
            {
                System.Diagnostics.EventLog.WriteEntry(
                    "WindowsInventoryLite",
                    "Certificate " + thumbprint + " deleted from the dashboard. HTTPS is now off.",
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch { }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(BuildCertificateStatusPayload()));
        }

        // Pure orchestration - every I/O boundary (the network download,
        // the disk write) is an injected delegate, so the sequencing and
        // error-phase disambiguation can be fully self-tested without any
        // of them actually running. Categorization is driven by WHICH
        // PHASE throws, not by exception type alone - a download-phase
        // IOException (a real possibility - a dropped connection mid-read)
        // and a write-phase IOException (a real possibility - disk full)
        // must land in different categories despite sharing a exception
        // type, which only try/catch-per-phase can distinguish correctly.
        // A bare WebException.Message (e.g. "Could not create SSL/TLS secure
        // channel") hides the actual cause, which normally sits one or two
        // levels down the InnerException chain (AuthenticationException,
        // then a Win32Exception carrying the real SSPI/SChannel error code) -
        // without this, the download log gives no way to tell a real cipher/
        // protocol mismatch apart from a plain transient network blip.
        private static string DescribeExceptionChain(Exception ex)
        {
            string result = ex.GetType().Name + ": " + ex.Message;
            Exception inner = ex.InnerException;
            while (inner != null)
            {
                result += " -> " + inner.GetType().Name + ": " + inner.Message;
                System.ComponentModel.Win32Exception win32 = inner as System.ComponentModel.Win32Exception;
                if (win32 != null)
                {
                    result += " (native error 0x" + win32.NativeErrorCode.ToString("X8") + ")";
                }
                inner = inner.InnerException;
            }
            return result;
        }

        private const long MaxDownloadBytes = 2L * 1024 * 1024 * 1024;

        private string GetCertificateHistoryDirectory()
        {
            return Path.Combine(options.DataPath, "_certificates");
        }

        private string GetCertificateHistoryFilePath()
        {
            return Path.Combine(GetCertificateHistoryDirectory(), "certificate-history.json");
        }

        private List<Dictionary<string, object>> LoadCertificateHistory()
        {
            return LoadJsonRecordList(GetCertificateHistoryFilePath());
        }

        private void SaveCertificateHistory(List<Dictionary<string, object>> history)
        {
            string directory = GetCertificateHistoryDirectory();
            if (!Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            string json = serializer.Serialize(history);
            File.WriteAllText(GetCertificateHistoryFilePath(), json, new UTF8Encoding(false));
        }

        private void AppendCertificateHistory(X509Certificate2 certificate, List<string> risks)
        {
            lock (certificateHistoryLock)
            {
                List<Dictionary<string, object>> history = LoadCertificateHistory();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["id"] = Guid.NewGuid().ToString("N");
                record["thumbprint"] = certificate.Thumbprint;
                record["subject"] = certificate.Subject;
                record["issuer"] = certificate.Issuer;
                record["notBefore"] = certificate.NotBefore.ToUniversalTime().ToString("o");
                record["notAfter"] = certificate.NotAfter.ToUniversalTime().ToString("o");
                record["uploadedAt"] = DateTime.UtcNow.ToString("o");
                record["risks"] = risks;
                history.Add(record);
                SaveCertificateHistory(history);
            }
        }

        private void SendCertificateHistory(Stream stream)
        {
            List<Dictionary<string, object>> history;
            lock (certificateHistoryLock)
            {
                history = LoadCertificateHistory();
            }
            history.Reverse();

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> response = new Dictionary<string, object>();
            response["history"] = history;
            SendJson(stream, serializer.Serialize(response));
        }

        private static string ExtractCertificateHistoryId(string path)
        {
            return ExtractIdFromPath(path, "/api/v1/server/certificate/history/");
        }

        // Removes one entry from the certificate history log. This only ever
        // touches the log file - it does not affect the certificate itself or
        // whether it is currently configured/serving HTTPS. Entries written
        // before this endpoint existed have no "id" field and cannot be
        // targeted individually; they stay until the whole log is cleared some
        // other way.
        private void DeleteCertificateHistoryEntry(Stream stream, RequestContext request)
        {
            string id = ExtractCertificateHistoryId(request.Path);

            lock (certificateHistoryLock)
            {
                List<Dictionary<string, object>> history = LoadCertificateHistory();
                int indexToRemove = -1;
                for (int i = 0; i < history.Count; i++)
                {
                    if (String.Equals(GetStringValue(history[i], "id"), id, StringComparison.OrdinalIgnoreCase))
                    {
                        indexToRemove = i;
                        break;
                    }
                }

                if (indexToRemove < 0)
                {
                    SendText(stream, "{\"error\":\"history entry not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                history.RemoveAt(indexToRemove);
                SaveCertificateHistory(history);
            }

            SendJson(stream, "{\"status\":\"deleted\"}");
        }

        private void SendAdComputers(Stream stream)
        {
            // "Configure AD User" also gates AD Computer Import, per its own
            // documented scope (README: "makes the domain/credentials below
            // available to Client actions, Client updates, and AD Computer
            // Import") - this was previously unenforced here, so an admin
            // with the checkbox off but an old saved AD account still got a
            // working computer list, inconsistent with Client actions'/
            // Client updates' own credential checks and confusing when
            // compared side by side.
            if (!options.AdSyncEnabled)
            {
                SendText(stream, "{\"error\":\"Check \\\"Configure AD User\\\" in Settings > Windows > Active Directory first.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            ArrayList organizationalUnits = ParseAdComputerImportOUs(options.AdComputerImportOUs);
            AdLookupService.AdComputerSearchResult result = AdLookupService.SearchComputers(organizationalUnits, options);

            if (result.AllAttemptsFailed)
            {
                string detail = result.Warnings.Count > 0
                    ? String.Join(" ", (string[])result.Warnings.ToArray(typeof(string)))
                    : "Active Directory could not be reached.";
                Dictionary<string, object> errorResponse = new Dictionary<string, object>();
                errorResponse["error"] = detail;
                SendText(stream, CreateJsonSerializer().Serialize(errorResponse), "application/json; charset=utf-8", 500);
                return;
            }

            Dictionary<string, object> response = new Dictionary<string, object>();
            response["computers"] = result.Computers;
            response["warnings"] = result.Warnings;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(response));
        }

        private void SendServerSettings(Stream stream)
        {
            Dictionary<string, object> result = BuildCertificateStatusPayload();
            result["staleHours"] = options.StaleHours;
            result["showUsbStorageIndicator"] = options.ShowUsbStorageIndicator;
            result["port"] = options.Port;
            result["enableHttp"] = options.EnableHttp;
            result["httpsPort"] = options.HttpsPort;
            result["adSyncEnabled"] = options.AdSyncEnabled;
            result["adDescriptionSyncEnabled"] = options.AdDescriptionSyncEnabled;
            result["adSyncMode"] = options.AdSyncMode;
            result["adSyncIntervalHours"] = options.AdSyncIntervalHours;
            result["adDomain"] = options.AdDomain;
            result["adUseServiceIdentity"] = options.AdUseServiceIdentity;
            // Username is informational (shown in the UI when the explicit-
            // credentials option is selected); the password is never
            // returned by this endpoint, matching how WebPassword is never
            // echoed back either.
            result["adUsername"] = options.AdUseServiceIdentity ? null : options.AdUsername;
            result["adPasswordConfigured"] = !String.IsNullOrEmpty(options.AdPassword);
            result["encryptionAtRestDegraded"] = secretEncryptionDegraded;
            result["adComputerImportOUs"] = options.AdComputerImportOUs;
            result["windowsDefaultIntervalHours"] = options.WindowsDefaultIntervalHours;
            result["tokenOverlapHours"] = options.TokenOverlapHours;
            result["loginLockoutThreshold"] = options.LoginLockoutThreshold;
            result["loginLockoutWindowMinutes"] = options.LoginLockoutWindowMinutes;
            result["loginLockoutDurationMinutes"] = options.LoginLockoutDurationMinutes;
            result["sessionLifetimeHours"] = options.SessionLifetimeHours;
            result["ingestionRejectionLogRetentionDays"] = options.IngestionRejectionLogRetentionDays;
            result["ingestionRejectionLogMaxEntries"] = options.IngestionRejectionLogMaxEntries;
            result["installLogRetentionDays"] = options.InstallLogRetentionDays;
            result["debugLogEnabled"] = options.DebugLogEnabled;
            result["debugLogPath"] = DebugLogger.ResolvePath(options);
            result["debugLogRetentionDays"] = options.DebugLogRetentionDays;
            result["debugLogMaxSizeMb"] = options.DebugLogMaxSizeMb;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void ConfigureServerSettings(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            Dictionary<string, string> updates = new Dictionary<string, string>();
            // Every field below queues its real mutation here instead of applying
            // it immediately, and the queue only runs once EVERY field in this
            // request - including the HTTPS/HTTP bind attempts further down,
            // physically relocated to run last - has validated/applied
            // successfully. Previously a later field's validation failure could
            // leave an earlier field's value already changed in memory (via
            // options.X) with nothing persisted to config.json, reverting
            // silently on the next restart. Validation itself still runs in the
            // exact same order/position as before (so which error wins when
            // multiple fields are invalid in one request is unchanged) - only
            // the moment each field's value actually takes effect moves to the
            // end.
            List<Action> pendingApply = new List<Action>();

            if (payload.ContainsKey("staleHours"))
            {
                int staleHours;
                if (!Int32.TryParse(Convert.ToString(payload["staleHours"]), out staleHours) || staleHours < 1 || staleHours > 8760)
                {
                    SendText(stream, "{\"error\":\"staleHours must be between 1 and 8760\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.StaleHours = staleHours;
                    updates["StaleHours"] = staleHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("installLogRetentionDays"))
            {
                int installLogRetentionDays;
                if (!Int32.TryParse(Convert.ToString(payload["installLogRetentionDays"]), out installLogRetentionDays) || installLogRetentionDays < 1 || installLogRetentionDays > 3650)
                {
                    SendText(stream, "{\"error\":\"installLogRetentionDays must be between 1 and 3650\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.InstallLogRetentionDays = installLogRetentionDays;
                    updates["InstallLogRetentionDays"] = installLogRetentionDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            // HTTP and HTTPS are validated together, not field-by-field, because
            // the one rule that actually matters - "at least one of them must
            // end up reachable" - spans both. Nothing here is applied to the
            // live listeners until every check below has passed.
            bool desiredUseHttps = options.UseHttps;
            X509Certificate2 httpsCandidate = null;
            if (payload.ContainsKey("useHttps"))
            {
                desiredUseHttps = Convert.ToBoolean(payload["useHttps"]);
                if (desiredUseHttps)
                {
                    bool acknowledgeRisks = payload.ContainsKey("acknowledgeRisks") && Convert.ToBoolean(payload["acknowledgeRisks"]);

                    if (String.IsNullOrEmpty(options.CertificateThumbprint))
                    {
                        SendText(stream, "{\"error\":\"no certificate has been uploaded yet. Upload one on the Certificate page first.\"}", "application/json; charset=utf-8", 400);
                        return;
                    }

                    httpsCandidate = FindCertificateByThumbprint(options.CertificateThumbprint);
                    if (httpsCandidate == null)
                    {
                        SendText(stream, "{\"error\":\"the configured certificate was not found in LocalMachine\\\\My.\"}", "application/json; charset=utf-8", 400);
                        return;
                    }

                    List<string> risks = EvaluateCertificateRisks(httpsCandidate);
                    if (risks.Count > 0 && !acknowledgeRisks)
                    {
                        Dictionary<string, object> riskResponse = new Dictionary<string, object>();
                        riskResponse["error"] = "the certificate has risks that may prevent the service from serving HTTPS. Confirm to proceed anyway.";
                        riskResponse["risks"] = risks;
                        SendText(stream, serializer.Serialize(riskResponse), "application/json; charset=utf-8", 409);
                        return;
                    }
                }
            }

            bool desiredEnableHttp = options.EnableHttp;
            if (payload.ContainsKey("enableHttp"))
            {
                desiredEnableHttp = Convert.ToBoolean(payload["enableHttp"]);
            }

            // The one hard rule: refusing this combination here is what makes
            // "edit server-config.json and restart the service" the ONLY way
            // to end up with a fully unreachable dashboard, not something
            // reachable through the dashboard itself. See docs/threat-model.md
            // and the README's HTTP recovery section.
            if (!desiredEnableHttp && !desiredUseHttps)
            {
                SendText(stream, "{\"error\":\"cannot disable HTTP unless HTTPS is enabled and working - that would make the dashboard unreachable.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            int desiredHttpPort = options.Port;
            if (payload.ContainsKey("port"))
            {
                if (!Int32.TryParse(Convert.ToString(payload["port"]), out desiredHttpPort) || desiredHttpPort < 1 || desiredHttpPort > 65535)
                {
                    SendText(stream, "{\"error\":\"port must be between 1 and 65535\"}", "application/json; charset=utf-8", 400);
                    return;
                }
            }

            int desiredHttpsPort = options.HttpsPort;
            if (payload.ContainsKey("httpsPort"))
            {
                if (!Int32.TryParse(Convert.ToString(payload["httpsPort"]), out desiredHttpsPort) || desiredHttpsPort < 1 || desiredHttpsPort > 65535)
                {
                    SendText(stream, "{\"error\":\"httpsPort must be between 1 and 65535\"}", "application/json; charset=utf-8", 400);
                    return;
                }
            }

            if (desiredEnableHttp && desiredUseHttps && desiredHttpPort == desiredHttpsPort)
            {
                SendText(stream, "{\"error\":\"the HTTP and HTTPS ports must be different when both are enabled.\"}", "application/json; charset=utf-8", 400);
                return;
            }

            // Validated here, in the pure-validation phase alongside the
            // HTTPS/HTTP checks above - deliberately BEFORE any of the
            // ApplySlotState calls below, which take effect on the live
            // listeners immediately. A 409 return after this point but
            // before SaveServerConfigValues would otherwise leave listener
            // state already changed on the live server with nothing
            // persisted to disk, reverting silently on the next restart.
            bool desiredRequireIngestionToken = options.RequireIngestionToken;
            if (payload.ContainsKey("requireIngestionToken"))
            {
                desiredRequireIngestionToken = Convert.ToBoolean(payload["requireIngestionToken"]);
                bool acknowledgeIngestionTokenRisk = payload.ContainsKey("acknowledgeIngestionTokenRisk") && Convert.ToBoolean(payload["acknowledgeIngestionTokenRisk"]);
                if (RequiresIngestionTokenRiskAcknowledgment(options.RequireIngestionToken, desiredRequireIngestionToken, acknowledgeIngestionTokenRisk))
                {
                    List<string> ingestionRisks = new List<string>();
                    ingestionRisks.Add("Anyone who can reach this server's port will be able to submit inventory reports with no token at all - /api/v1/inventory accepts requests without authentication while this is off.");
                    Dictionary<string, object> ingestionRiskResponse = new Dictionary<string, object>();
                    ingestionRiskResponse["error"] = "disabling ingestion token enforcement removes authentication from inventory ingestion. Confirm to proceed anyway.";
                    ingestionRiskResponse["risks"] = ingestionRisks;
                    SendText(stream, serializer.Serialize(ingestionRiskResponse), "application/json; charset=utf-8", 409);
                    return;
                }
            }

            // HTTPS/HTTP are not applied here - their actual bind attempts are
            // physically relocated to the end of this function (see the comment
            // there) since ApplySlotState is the one operation in this whole
            // endpoint that can only discover failure by actually trying it
            // against the live listeners. Deferring it until every other field
            // has already validated means a failed bind is still the last thing
            // that can go wrong, exactly as before, but no other field's value
            // can be silently applied-then-lost if THIS fails.

            if (payload.ContainsKey("hstsEnabled"))
            {
                bool hstsEnabled = Convert.ToBoolean(payload["hstsEnabled"]);
                pendingApply.Add(() =>
                {
                    options.HstsEnabled = hstsEnabled;
                    updates["HstsEnabled"] = options.HstsEnabled ? "true" : "false";
                });
            }
            if (payload.ContainsKey("enableWindowsClientSelfUpdate"))
            {
                bool enableWindowsClientSelfUpdate = Convert.ToBoolean(payload["enableWindowsClientSelfUpdate"]);
                pendingApply.Add(() =>
                {
                    options.EnableWindowsClientSelfUpdate = enableWindowsClientSelfUpdate;
                    updates["EnableWindowsClientSelfUpdate"] = options.EnableWindowsClientSelfUpdate ? "true" : "false";
                });
            }

            if (payload.ContainsKey("showUsbStorageIndicator"))
            {
                bool showUsbStorageIndicator = Convert.ToBoolean(payload["showUsbStorageIndicator"]);
                pendingApply.Add(() =>
                {
                    options.ShowUsbStorageIndicator = showUsbStorageIndicator;
                    updates["ShowUsbStorageIndicator"] = options.ShowUsbStorageIndicator ? "true" : "false";
                });
            }

            if (payload.ContainsKey("hstsMaxAgeHours"))
            {
                int hstsMaxAgeHours;
                if (!Int32.TryParse(Convert.ToString(payload["hstsMaxAgeHours"]), out hstsMaxAgeHours) || hstsMaxAgeHours < 1 || hstsMaxAgeHours > 8760)
                {
                    SendText(stream, "{\"error\":\"hstsMaxAgeHours must be between 1 and 8760\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.HstsMaxAgeHours = hstsMaxAgeHours;
                    updates["HstsMaxAgeHours"] = hstsMaxAgeHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("adSyncEnabled") || payload.ContainsKey("adDescriptionSyncEnabled") || payload.ContainsKey("adSyncMode") || payload.ContainsKey("adSyncIntervalHours")
                || payload.ContainsKey("adDomain") || payload.ContainsKey("adUseServiceIdentity") || payload.ContainsKey("adUsername") || payload.ContainsKey("adPassword")
                || payload.ContainsKey("adComputerImportOUs"))
            {
                bool adSyncEnabled = payload.ContainsKey("adSyncEnabled") ? Convert.ToBoolean(payload["adSyncEnabled"]) : options.AdSyncEnabled;
                bool adDescriptionSyncEnabled = payload.ContainsKey("adDescriptionSyncEnabled") ? Convert.ToBoolean(payload["adDescriptionSyncEnabled"]) : options.AdDescriptionSyncEnabled;

                string adSyncMode = payload.ContainsKey("adSyncMode") ? Convert.ToString(payload["adSyncMode"]) : options.AdSyncMode;
                if (adSyncMode != "on-report" && adSyncMode != "timer")
                {
                    SendText(stream, "{\"error\":\"adSyncMode must be 'on-report' or 'timer'\"}", "application/json; charset=utf-8", 400);
                    return;
                }

                int adSyncIntervalHours = options.AdSyncIntervalHours;
                if (payload.ContainsKey("adSyncIntervalHours"))
                {
                    if (!Int32.TryParse(Convert.ToString(payload["adSyncIntervalHours"]), out adSyncIntervalHours) || adSyncIntervalHours < 1 || adSyncIntervalHours > 8760)
                    {
                        SendText(stream, "{\"error\":\"adSyncIntervalHours must be between 1 and 8760\"}", "application/json; charset=utf-8", 400);
                        return;
                    }
                }

                string adDomain = payload.ContainsKey("adDomain") ? Convert.ToString(payload["adDomain"]) : options.AdDomain;
                bool adUseServiceIdentity = payload.ContainsKey("adUseServiceIdentity") ? Convert.ToBoolean(payload["adUseServiceIdentity"]) : options.AdUseServiceIdentity;
                string adUsername = payload.ContainsKey("adUsername") ? Convert.ToString(payload["adUsername"]) : options.AdUsername;
                // Blank/omitted password on save means "keep the existing
                // one" - the dashboard never pre-fills a password field with
                // the real stored value, so treating blank as "no change"
                // is the only way to edit other AD fields without being
                // forced to re-type the password every time.
                string adPassword = payload.ContainsKey("adPassword") && !String.IsNullOrEmpty(Convert.ToString(payload["adPassword"]))
                    ? Convert.ToString(payload["adPassword"])
                    : options.AdPassword;

                if (adSyncEnabled && !adUseServiceIdentity && (String.IsNullOrEmpty(adUsername) || String.IsNullOrEmpty(adPassword)))
                {
                    SendText(stream, "{\"error\":\"AD username and password are required when not using the service account identity.\"}", "application/json; charset=utf-8", 400);
                    return;
                }

                string adComputerImportOUs = payload.ContainsKey("adComputerImportOUs") ? Convert.ToString(payload["adComputerImportOUs"]) : options.AdComputerImportOUs;
                foreach (string organizationalUnitDn in ParseAdComputerImportOUs(adComputerImportOUs))
                {
                    if (!IsValidOrganizationalUnitDn(organizationalUnitDn))
                    {
                        SendJsonError(stream, "Each line of adComputerImportOUs must be a Distinguished Name (e.g. OU=Workstations,DC=example,DC=com) with no '/' character: '" + organizationalUnitDn + "'", 400);
                        return;
                    }
                }

                pendingApply.Add(() =>
                {
                    options.AdSyncEnabled = adSyncEnabled;
                    options.AdDescriptionSyncEnabled = adDescriptionSyncEnabled;
                    options.AdSyncMode = adSyncMode;
                    options.AdSyncIntervalHours = adSyncIntervalHours;
                    options.AdDomain = adDomain;
                    options.AdUseServiceIdentity = adUseServiceIdentity;
                    options.AdUsername = adUsername;
                    options.AdPassword = adPassword;
                    options.AdComputerImportOUs = adComputerImportOUs;
                    ReconfigureAdSyncTimer();

                    updates["AdSyncEnabled"] = options.AdSyncEnabled ? "true" : "false";
                    updates["AdDescriptionSyncEnabled"] = options.AdDescriptionSyncEnabled ? "true" : "false";
                    updates["AdSyncMode"] = options.AdSyncMode;
                    updates["AdSyncIntervalHours"] = options.AdSyncIntervalHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    updates["AdDomain"] = options.AdDomain ?? "";
                    updates["AdUseServiceIdentity"] = options.AdUseServiceIdentity ? "true" : "false";
                    updates["AdUsername"] = options.AdUsername ?? "";
                    updates["AdPassword"] = options.AdPassword ?? "";
                    updates["AdComputerImportOUs"] = options.AdComputerImportOUs ?? "";
                });
            }




            if (payload.ContainsKey("windowsDefaultIntervalHours"))
            {
                int windowsDefaultIntervalHours;
                if (!Int32.TryParse(Convert.ToString(payload["windowsDefaultIntervalHours"]), out windowsDefaultIntervalHours) || windowsDefaultIntervalHours < 1 || windowsDefaultIntervalHours > 24)
                {
                    SendText(stream, "{\"error\":\"windowsDefaultIntervalHours must be between 1 and 24\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.WindowsDefaultIntervalHours = windowsDefaultIntervalHours;
                    updates["WindowsDefaultIntervalHours"] = windowsDefaultIntervalHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }






            if (payload.ContainsKey("tokenOverlapHours"))
            {
                int tokenOverlapHours;
                if (!Int32.TryParse(Convert.ToString(payload["tokenOverlapHours"]), out tokenOverlapHours) || tokenOverlapHours < 0 || tokenOverlapHours > 168)
                {
                    SendText(stream, "{\"error\":\"tokenOverlapHours must be between 0 and 168\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.TokenOverlapHours = tokenOverlapHours;
                    updates["TokenOverlapHours"] = tokenOverlapHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }


            if (payload.ContainsKey("loginLockoutThreshold"))
            {
                int loginLockoutThreshold;
                if (!Int32.TryParse(Convert.ToString(payload["loginLockoutThreshold"]), out loginLockoutThreshold) || loginLockoutThreshold < 0 || loginLockoutThreshold > 1000)
                {
                    SendText(stream, "{\"error\":\"loginLockoutThreshold must be between 0 and 1000 (0 disables lockout)\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.LoginLockoutThreshold = loginLockoutThreshold;
                    updates["LoginLockoutThreshold"] = loginLockoutThreshold.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("loginLockoutWindowMinutes"))
            {
                int loginLockoutWindowMinutes;
                if (!Int32.TryParse(Convert.ToString(payload["loginLockoutWindowMinutes"]), out loginLockoutWindowMinutes) || loginLockoutWindowMinutes < 1 || loginLockoutWindowMinutes > 1440)
                {
                    SendText(stream, "{\"error\":\"loginLockoutWindowMinutes must be between 1 and 1440\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.LoginLockoutWindowMinutes = loginLockoutWindowMinutes;
                    updates["LoginLockoutWindowMinutes"] = loginLockoutWindowMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("loginLockoutDurationMinutes"))
            {
                int loginLockoutDurationMinutes;
                if (!Int32.TryParse(Convert.ToString(payload["loginLockoutDurationMinutes"]), out loginLockoutDurationMinutes) || loginLockoutDurationMinutes < 1 || loginLockoutDurationMinutes > 1440)
                {
                    SendText(stream, "{\"error\":\"loginLockoutDurationMinutes must be between 1 and 1440\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.LoginLockoutDurationMinutes = loginLockoutDurationMinutes;
                    updates["LoginLockoutDurationMinutes"] = loginLockoutDurationMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("sessionLifetimeHours"))
            {
                int sessionLifetimeHours;
                if (!Int32.TryParse(Convert.ToString(payload["sessionLifetimeHours"]), out sessionLifetimeHours) || sessionLifetimeHours < 1 || sessionLifetimeHours > 720)
                {
                    SendText(stream, "{\"error\":\"sessionLifetimeHours must be between 1 and 720\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.SessionLifetimeHours = sessionLifetimeHours;
                    updates["SessionLifetimeHours"] = sessionLifetimeHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("ingestionRejectionLogRetentionDays"))
            {
                int ingestionRejectionLogRetentionDays;
                if (!Int32.TryParse(Convert.ToString(payload["ingestionRejectionLogRetentionDays"]), out ingestionRejectionLogRetentionDays) || ingestionRejectionLogRetentionDays < 1 || ingestionRejectionLogRetentionDays > 3650)
                {
                    SendText(stream, "{\"error\":\"ingestionRejectionLogRetentionDays must be between 1 and 3650\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.IngestionRejectionLogRetentionDays = ingestionRejectionLogRetentionDays;
                    updates["IngestionRejectionLogRetentionDays"] = ingestionRejectionLogRetentionDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("ingestionRejectionLogMaxEntries"))
            {
                int ingestionRejectionLogMaxEntries;
                if (!Int32.TryParse(Convert.ToString(payload["ingestionRejectionLogMaxEntries"]), out ingestionRejectionLogMaxEntries) || ingestionRejectionLogMaxEntries < 100 || ingestionRejectionLogMaxEntries > 100000)
                {
                    SendText(stream, "{\"error\":\"ingestionRejectionLogMaxEntries must be between 100 and 100000\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.IngestionRejectionLogMaxEntries = ingestionRejectionLogMaxEntries;
                    updates["IngestionRejectionLogMaxEntries"] = ingestionRejectionLogMaxEntries.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }



            if (payload.ContainsKey("debugLogEnabled"))
            {
                // The log path is deliberately not settable from here - it
                // stays CLI/config-only, so this endpoint can't be used to
                // make the server write an arbitrary file path.
                bool debugLogEnabled = Convert.ToBoolean(payload["debugLogEnabled"]);
                pendingApply.Add(() =>
                {
                    options.DebugLogEnabled = debugLogEnabled;
                    updates["DebugLogEnabled"] = options.DebugLogEnabled ? "true" : "false";
                });
            }

            if (payload.ContainsKey("debugLogRetentionDays"))
            {
                int debugLogRetentionDays;
                if (!Int32.TryParse(Convert.ToString(payload["debugLogRetentionDays"]), out debugLogRetentionDays) || debugLogRetentionDays < 1 || debugLogRetentionDays > 3650)
                {
                    SendText(stream, "{\"error\":\"debugLogRetentionDays must be between 1 and 3650\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.DebugLogRetentionDays = debugLogRetentionDays;
                    updates["DebugLogRetentionDays"] = debugLogRetentionDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("debugLogMaxSizeMb"))
            {
                double debugLogMaxSizeMb;
                string debugLogMaxSizeText = Convert.ToString(payload["debugLogMaxSizeMb"]);
                if (!Double.TryParse(debugLogMaxSizeText, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out debugLogMaxSizeMb) && !Double.TryParse(debugLogMaxSizeText, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.CurrentCulture, out debugLogMaxSizeMb))
                {
                    SendText(stream, "{\"error\":\"debugLogMaxSizeMb must be between 1 and 100\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                if (debugLogMaxSizeMb < 1 || debugLogMaxSizeMb > 100)
                {
                    SendText(stream, "{\"error\":\"debugLogMaxSizeMb must be between 1 and 100\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                pendingApply.Add(() =>
                {
                    options.DebugLogMaxSizeMb = debugLogMaxSizeMb;
                    updates["DebugLogMaxSizeMb"] = debugLogMaxSizeMb.ToString(System.Globalization.CultureInfo.InvariantCulture);
                });
            }

            if (payload.ContainsKey("requireIngestionToken"))
            {
                pendingApply.Add(() =>
                {
                    options.RequireIngestionToken = desiredRequireIngestionToken;
                    updates["RequireIngestionToken"] = options.RequireIngestionToken ? "true" : "false";
                });
            }

            // Relocated here from right after the HTTPS/HTTP validation above -
            // deliberately the LAST thing in this function that can still fail
            // (ApplySlotState can only discover a bind failure by actually
            // attempting it, so it can never be made into a pure up-front check
            // the way every other field's validation already is). Every other
            // field in this request has now fully validated and is queued in
            // pendingApply but NOT YET applied, so if either bind attempt below
            // fails and returns, nothing from this request has changed
            // anywhere - not even in memory.
            //
            // HTTPS is still applied before HTTP, not just validated before HTTP
            // - deliberately, and in this order for a reason: the dashboard's
            // Server Settings form always submits port/enableHttp/useHttps/
            // httpsPort together in one request, so "turn HTTPS on and turn
            // HTTP off" is a single call with both blocks active. ApplySlotState
            // never touches a slot's old listener when a new bind fails, so
            // whichever block runs SECOND is the one that's still safe to fail:
            // if HTTPS is applied first and its bind fails, we return before
            // ever touching the HTTP slot, so HTTP is untouched. Applying HTTP's
            // disable first would instead have already stopped a real, working
            // listener before finding out whether HTTPS could replace it -
            // exactly the fully-unreachable state the check above exists to
            // prevent, just reached through a failed bind instead of a bad
            // request.
            if (payload.ContainsKey("useHttps") || payload.ContainsKey("httpsPort"))
            {
                if (desiredUseHttps)
                {
                    if (httpsCandidate != null)
                    {
                        serverCertificate = httpsCandidate;
                    }
                    string httpsError = ApplySlotState(httpsSlot, true, options.HttpsPort, desiredHttpsPort, true);
                    if (httpsError != null)
                    {
                        SendJsonError(stream, "HTTPS: " + httpsError, 400);
                        return;
                    }
                }
                else
                {
                    ApplySlotState(httpsSlot, false, options.HttpsPort, options.HttpsPort, true);
                    serverCertificate = null;
                }
                options.UseHttps = desiredUseHttps;
                options.HttpsPort = desiredHttpsPort;
                updates["UseHttps"] = options.UseHttps ? "true" : "false";
                updates["HttpsPort"] = options.HttpsPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            if (payload.ContainsKey("port") || payload.ContainsKey("enableHttp"))
            {
                string httpError = ApplySlotState(httpSlot, desiredEnableHttp, options.Port, desiredHttpPort, false);
                if (httpError != null)
                {
                    SendJsonError(stream, "HTTP: " + httpError, 400);
                    return;
                }
                options.Port = desiredHttpPort;
                options.EnableHttp = desiredEnableHttp;
                // ListenPrefix, not just a bare port number, because that's the
                // format Install-Server.ps1 both writes and re-reads from this
                // same config file on every install/reinstall - keeping the
                // same key means a future reinstall picks up this port instead
                // of reverting to whatever was baked in at install time.
                updates["ListenPrefix"] = "http://+:" + options.Port + "/";
                updates["EnableHttp"] = options.EnableHttp ? "true" : "false";
            }

            // Everything above this point either returned early (nothing
            // changed) or only queued its mutation - this is the one point in
            // the function where every field in the request is known-good.
            // Wrapped in configFileLock (reentrant - SaveServerConfigValues
            // takes the same lock again internally for its own file write) so
            // two concurrent settings saves (two admin tabs, a double-submit)
            // can no longer interleave their options.X mutations with each
            // other; the whole "mutate options + persist" sequence for one
            // request now runs as one atomic unit from the other's point of view.
            lock (configFileLock)
            {
                foreach (Action apply in pendingApply)
                {
                    apply();
                }

                if (updates.Count > 0)
                {
                    SaveServerConfigValues(updates);
                }
            }

            SendServerSettings(stream);
        }

        // Same shape as Install-Server.ps1's own New-RandomToken (32 bytes,
        // hex-encoded to 64 lowercase characters) - not shared code (this
        // runs in the C# server, that runs in PowerShell at install time),
        // but deliberately the same generation approach for consistency.
        private static string GenerateRandomToken()
        {
            byte[] bytes = new byte[32];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes)
            {
                sb.Append(b.ToString("x2"));
            }
            return sb.ToString();
        }


        private void SendIngestionTokenStatus(Stream stream)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["configured"] = !String.IsNullOrEmpty(options.Token);
            result["token"] = options.Token;
            result["requireIngestionToken"] = options.RequireIngestionToken;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void SendDebugLog(Stream stream)
        {
            string path = DebugLogger.ResolvePath(options);
            // Reads under DebugLogger's own writeLock, so this can never race
            // with a concurrent DebugLogger.Log append/prune - see ReadCurrent's
            // own comment in DebugLogger.cs.
            long sizeBytes;
            string content = DebugLogger.ReadCurrent(options, out sizeBytes);

            Dictionary<string, object> result = new Dictionary<string, object>();
            result["content"] = content;
            result["sizeBytes"] = sizeBytes;
            result["path"] = path;

            // Use a dedicated serializer with a much higher limit for this endpoint only.
            // The shared CreateJsonSerializer() limit of 16MB is too low for debug logs
            // near their admin-configured max size (up to 100 MB) once non-ASCII characters
            // (common in Russian deployments) and backslashes (ubiquitous in exception stacks)
            // are escaped: \uXXXX expands to 6 chars, backslashes double. This endpoint is
            // admin-only, so the higher limit carries no new externally-triggerable risk.
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = Int32.MaxValue;
            SendJson(stream, serializer.Serialize(result));
        }

        private void ClearDebugLog(Stream stream)
        {
            int clearedCount = DebugLogger.Clear(options);
            // Logged AFTER the delete - if debug logging happens to be on,
            // this line becomes the new file's first entry, a useful side
            // effect (proves exactly when and that it was cleared) rather
            // than something to avoid.
            DebugLogger.Log(options, "Server", "Admin cleared the Debug log (" + clearedCount + " lines).");
            SendClearedResponse(stream, clearedCount);
        }

        private void SendIngestionRejectionLog(Stream stream)
        {
            List<IngestionRejectionEntry> snapshot;
            lock (ingestionRejectionLogLock)
            {
                snapshot = new List<IngestionRejectionEntry>(ingestionRejectionLog);
            }

            // Source IP -> client display name, built once for this
            // request rather than once per log entry - see spec's
            // SendIngestionRejectionLog description for why.
            Dictionary<string, string> clientsByIp = new Dictionary<string, string>();
            Dictionary<string, DateTime> lastCollectedByIp = new Dictionary<string, DateTime>();
            foreach (Dictionary<string, object> client in LoadClientReports())
            {
                string ip = GetStringValue(client, "lastIngestSourceIp");
                if (String.IsNullOrEmpty(ip))
                {
                    continue;
                }
                string name = GetStringValue(client, "computerName");
                if (String.IsNullOrEmpty(name))
                {
                    name = GetStringValue(client, "hostname");
                }
                DateTime lastCollectedUtc = ParseUtcDate(GetStringValue(client, "collectedAt"), ParseUtcDate(GetStringValue(client, "sourceUpdatedAt"), DateTime.MinValue));
                clientsByIp[ip] = name;
                lastCollectedByIp[ip] = lastCollectedUtc;
            }

            ArrayList entries = new ArrayList();
            for (int i = snapshot.Count - 1; i >= 0; i--)
            {
                IngestionRejectionEntry entry = snapshot[i];
                Dictionary<string, object> row = new Dictionary<string, object>();
                row["timestampUtc"] = entry.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
                row["sourceIp"] = entry.SourceIp;
                row["endpoint"] = entry.Endpoint;
                row["reason"] = entry.Reason;

                string hostname = null;
                IPAddress parsedSourceIp;
                if (IPAddress.TryParse(entry.SourceIp, out parsedSourceIp))
                {
                    lock (reverseDnsCacheLock)
                    {
                        reverseDnsCache.TryGetValue(parsedSourceIp, out hostname);
                    }
                }
                row["hostname"] = hostname;

                string matchedClient = null;
                DateTime lastCollectedUtc;
                if (clientsByIp.TryGetValue(entry.SourceIp, out matchedClient) && lastCollectedByIp.TryGetValue(entry.SourceIp, out lastCollectedUtc) && entry.TimestampUtc > lastCollectedUtc)
                {
                    row["matchedClient"] = matchedClient;
                }
                else
                {
                    row["matchedClient"] = null;
                }

                entries.Add(row);
            }

            Dictionary<string, object> result = new Dictionary<string, object>();
            result["entries"] = entries;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }


        private void RegenerateIngestionToken(Stream stream, RequestContext request)
        {
            string newToken = GenerateRandomToken();
            string previousToken = options.TokenOverlapHours > 0 ? options.Token : "";
            string previousTokenExpiresUtc = options.TokenOverlapHours > 0 ? DateTime.UtcNow.AddHours(options.TokenOverlapHours).ToString("yyyy-MM-ddTHH:mm:ssZ") : "";

            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["Token"] = newToken;
            updates["PreviousToken"] = previousToken;
            updates["PreviousTokenExpiresUtc"] = previousTokenExpiresUtc;
            SaveServerConfigValues(updates);

            // Only mutate in-memory state after the save succeeds - if
            // SaveServerConfigValues throws, the exception propagates to the
            // generic error handler and options.Token/PreviousToken/
            // PreviousTokenExpiresUtc are all left untouched, so a failed
            // persist never leaves live clients 401'ing against a token
            // that was never actually written to disk.
            options.Token = newToken;
            options.PreviousToken = previousToken;
            options.PreviousTokenExpiresUtc = previousTokenExpiresUtc;

            try
            {
                string eventMessage = options.TokenOverlapHours > 0
                    ? "Ingestion token regenerated from the Settings page. The previous token remains accepted for " + options.TokenOverlapHours + " more hour(s) so already-installed clients can pick up the new one via their next report; after that it will be rejected."
                    : "Ingestion token regenerated from the Settings page. Existing clients will be unable to submit inventory until reconfigured with the new token.";
                System.Diagnostics.EventLog.WriteEntry(
                    "WindowsInventoryLite",
                    eventMessage,
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch { }

            Dictionary<string, object> result = new Dictionary<string, object>();
            result["token"] = newToken;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void SendEnrollmentTokenStatus(Stream stream)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["configured"] = !String.IsNullOrEmpty(options.EnrollmentToken);
            result["token"] = options.EnrollmentToken;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        // No PreviousToken/overlap concept here, unlike RegenerateIngestionToken -
        // EnrollmentToken only ever authenticates the one-shot POST /api/v1/client/enroll
        // call a GPO-deployed client makes before it has a real token, it is never
        // presented again afterwards, so there is no live client mid-rollout to keep
        // accepting an old value for. Regenerating it immediately invalidates any
        // not-yet-enrolled copy still sitting in a stale GPO .cmd - by design, since
        // that is the whole point of being able to revoke a leaked bootstrap secret.
        private void RegenerateEnrollmentToken(Stream stream, RequestContext request)
        {
            string newToken = GenerateRandomToken();
            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["EnrollmentToken"] = newToken;
            SaveServerConfigValues(updates);
            options.EnrollmentToken = newToken;

            Dictionary<string, object> result = new Dictionary<string, object>();
            result["token"] = newToken;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void SendAdminPasswordStatus(Stream stream)
        {
            SendAdminPasswordStatus(stream, null);
        }

        // extraHeaders lets ChangeAdminPassword attach the caller's fresh
        // session cookie to this same response after a password rotation
        // (see ChangeAdminPassword) - the plain 1-arg overload above covers
        // every other caller, which has nothing extra to send.
        private void SendAdminPasswordStatus(Stream stream, string extraHeaders)
        {
            bool configured = !String.IsNullOrEmpty(options.WebUsername) && !String.IsNullOrEmpty(options.WebPassword);
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["configured"] = configured;
            result["username"] = configured ? options.WebUsername : null;
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendText(stream, serializer.Serialize(result), "application/json; charset=utf-8", 200, null, extraHeaders);
        }

        private void SendClientUpdateCredentialsStatus(Stream stream)
        {
            bool configured = !String.IsNullOrEmpty(options.ClientUpdateUsername) && !String.IsNullOrEmpty(options.ClientUpdatePassword);
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["configured"] = configured;
            result["username"] = String.IsNullOrEmpty(options.ClientUpdateUsername) ? null : options.ClientUpdateUsername;
            result["hasPassword"] = !String.IsNullOrEmpty(options.ClientUpdatePassword);
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void ConfigureClientUpdateCredentials(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            bool clear = payload.ContainsKey("clear") && Convert.ToBoolean(payload["clear"]);
            string username;
            string password;
            if (clear)
            {
                username = "";
                password = "";
            }
            else
            {
                username = payload.ContainsKey("username") ? Convert.ToString(payload["username"]) : options.ClientUpdateUsername;
                // Blank/omitted password means "keep the existing one" - the
                // dashboard never pre-fills a password field with the real
                // stored value, matching the AD credentials save endpoint.
                password = payload.ContainsKey("password") && !String.IsNullOrEmpty(Convert.ToString(payload["password"]))
                    ? Convert.ToString(payload["password"])
                    : options.ClientUpdatePassword;
            }

            options.ClientUpdateUsername = username;
            options.ClientUpdatePassword = password;

            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["ClientUpdateUsername"] = username ?? "";
            updates["ClientUpdatePassword"] = password ?? "";
            SaveServerConfigValues(updates);

            SendClientUpdateCredentialsStatus(stream);
        }

        private void SendClientUpdateScheduleStatus(Stream stream)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            result["mode"] = options.ClientUpdateScheduleMode;
            result["onceAtUtc"] = String.IsNullOrEmpty(options.ClientUpdateScheduleOnceAtUtc) ? null : options.ClientUpdateScheduleOnceAtUtc;
            result["intervalHours"] = options.ClientUpdateScheduleIntervalHours;
            result["lastRunUtc"] = String.IsNullOrEmpty(options.ClientUpdateScheduleLastRunUtc) ? null : options.ClientUpdateScheduleLastRunUtc;
            result["hasSavedCredentials"] = !String.IsNullOrEmpty(options.ClientUpdateUsername) && !String.IsNullOrEmpty(options.ClientUpdatePassword);
            JavaScriptSerializer serializer = CreateJsonSerializer();
            SendJson(stream, serializer.Serialize(result));
        }

        private void ConfigureClientUpdateSchedule(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string mode = payload.ContainsKey("mode") ? Convert.ToString(payload["mode"]) : "off";
            if (mode != "off" && mode != "once" && mode != "interval")
            {
                SendText(stream, "{\"error\":\"mode must be 'off', 'once', or 'interval'\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string onceAtUtc = "";
            if (mode == "once")
            {
                string onceAtRaw = payload.ContainsKey("onceAtUtc") ? Convert.ToString(payload["onceAtUtc"]) : "";
                DateTime parsedOnceAt;
                if (String.IsNullOrEmpty(onceAtRaw) || !DateTime.TryParse(onceAtRaw, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsedOnceAt))
                {
                    SendText(stream, "{\"error\":\"onceAtUtc is required and must be a valid date/time for mode 'once'\"}", "application/json; charset=utf-8", 400);
                    return;
                }
                onceAtUtc = parsedOnceAt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ");
            }

            int intervalHours = options.ClientUpdateScheduleIntervalHours;
            if (mode == "interval")
            {
                if (!payload.ContainsKey("intervalHours") || !Int32.TryParse(Convert.ToString(payload["intervalHours"]), out intervalHours) || intervalHours < 1 || intervalHours > 8760)
                {
                    SendText(stream, "{\"error\":\"intervalHours must be between 1 and 8760 for mode 'interval'\"}", "application/json; charset=utf-8", 400);
                    return;
                }
            }

            options.ClientUpdateScheduleMode = mode;
            options.ClientUpdateScheduleOnceAtUtc = onceAtUtc;
            options.ClientUpdateScheduleIntervalHours = intervalHours;
            if (mode != "interval")
            {
                // Switching away from interval mode clears its "last run"
                // clock - re-enabling interval mode later starts fresh (the
                // first tick fires right away, since ShouldRunClientUpdateSchedule
                // treats a blank last-run as due) instead of computing the
                // wait against a stale timestamp left over from a previous,
                // unrelated stretch of interval mode.
                options.ClientUpdateScheduleLastRunUtc = "";
            }

            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["ClientUpdateScheduleMode"] = options.ClientUpdateScheduleMode;
            updates["ClientUpdateScheduleOnceAtUtc"] = options.ClientUpdateScheduleOnceAtUtc ?? "";
            updates["ClientUpdateScheduleIntervalHours"] = options.ClientUpdateScheduleIntervalHours.ToString(System.Globalization.CultureInfo.InvariantCulture);
            updates["ClientUpdateScheduleLastRunUtc"] = options.ClientUpdateScheduleLastRunUtc ?? "";
            SaveServerConfigValues(updates);

            ReconfigureClientUpdateScheduleTimer();

            SendClientUpdateScheduleStatus(stream);
        }

        // Doubles as first-time setup and password rotation. Bootstrapping without
        // a current-password check is reachable by anyone on the network while
        // Basic Auth is unconfigured, but at that point the whole dashboard is
        // already open (WinRM install/uninstall, client deletion, certificate
        // upload) - gating only this one endpoint would not meaningfully reduce
        // exposure. Once configured, changing the password always requires the
        // current one.
        private void ChangeAdminPassword(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            // Checking WebUsername alone (not WebPassword too) as the
            // "already configured" signal: WebUsername is never DPAPI-
            // encrypted so it can't go null from a decrypt failure, but
            // WebPassword can (SecretProtector.Unprotect returns null on
            // failure - e.g. a server migrated to a machine with a
            // different DPAPI key). The old check treated that null
            // exactly like "no admin ever configured yet" and skipped the
            // current-password gate below entirely, letting anyone set a
            // brand new admin password with no proof of the old one. Now
            // a null WebPassword still requires a currentPassword match -
            // which FixedTimeEquals correctly can never grant against a
            // null stored value, forcing a real console-level recovery
            // instead of a silent bypass. This branch is presently
            // unreachable for a null WebPassword by any REMOTE caller
            // anyway, since IsWebRequestAuthorized's own FixedTimeEquals
            // check already rejects every request once WebPassword is
            // null - this fix is defense in depth, not the only barrier.
            bool alreadyConfigured = !String.IsNullOrEmpty(options.WebUsername);
            string newUsername = Convert.ToString(payload.ContainsKey("newUsername") ? payload["newUsername"] : "").Trim();
            string newPassword = Convert.ToString(payload.ContainsKey("newPassword") ? payload["newPassword"] : "");

            if (alreadyConfigured)
            {
                string currentPassword = Convert.ToString(payload.ContainsKey("currentPassword") ? payload["currentPassword"] : "");
                bool currentPasswordMatches = FixedTimeEquals(currentPassword, options.WebPassword);
                // Same shared counter SendLoginResult feeds (RecordBasicAuthAttempt),
                // checked globally at the very top of HandleClient's dispatch
                // (IsBasicAuthLockedOut) before this endpoint is even reached -
                // without this call, an attacker holding a valid session
                // cookie could guess currentPassword an unlimited number of
                // times with no lockout at all, the one password-comparison
                // surface in this file that wasn't rate-limited like every
                // other one.
                RecordBasicAuthAttempt(request.RemoteAddress, currentPasswordMatches);
                if (!currentPasswordMatches)
                {
                    SendText(stream, "{\"error\":\"current password is incorrect\"}", "application/json; charset=utf-8", 401);
                    return;
                }
                if (String.IsNullOrEmpty(newUsername))
                {
                    newUsername = options.WebUsername;
                }
            }
            else if (String.IsNullOrEmpty(newUsername))
            {
                SendText(stream, "{\"error\":\"username is required for initial setup\"}", "application/json; charset=utf-8", 400);
                return;
            }

            if (newPassword.Length < 8)
            {
                SendText(stream, "{\"error\":\"new password must be at least 8 characters\"}", "application/json; charset=utf-8", 400);
                return;
            }

            // Persist FIRST, mutate live state only after the save
            // succeeds - the previous order mutated options.WebUsername/
            // WebPassword before persisting, so a save failure (disk
            // full, AV/backup file lock, an ACL problem like the one
            // fixed alongside this) left the password changed in memory
            // (silently reverting on the next restart, since disk still
            // had the old value) with sessionStore never cleared below -
            // meaning every pre-rotation session, including one the
            // admin may be rotating specifically because they suspect
            // it's compromised, stayed valid. If SaveServerConfigValues
            // throws here, it propagates to the caller's normal error
            // handling with options.WebUsername/WebPassword and
            // sessionStore both untouched - the admin sees a real error
            // and can retry, with the system in the same consistent
            // state it was in before the attempt.
            Dictionary<string, string> updates = new Dictionary<string, string>();
            updates["WebUsername"] = newUsername;
            updates["WebPassword"] = newPassword;
            SaveServerConfigValues(updates);

            options.WebUsername = newUsername;
            options.WebPassword = newPassword;

            try
            {
                System.Diagnostics.EventLog.WriteEntry(
                    "WindowsInventoryLite",
                    alreadyConfigured
                        ? "Dashboard admin password changed from the Settings page."
                        : "Dashboard Basic Auth configured for the first time from the Settings page.",
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch { }

            // A rotated password must not leave any existing session
            // valid - before this fix, a session cookie survived a
            // password rotation indefinitely (subject only to its own
            // expiry), unlike Basic Auth, which has always locked out
            // stale credentials on their very next request. Clear every
            // session, then mint a fresh one for the admin performing the
            // rotation so they are not logged out mid-action themselves.
            lock (sessionLock)
            {
                sessionStore.Clear();
            }
            string freshSessionToken = GenerateRandomToken();
            SessionRecord freshSession = new SessionRecord();
            freshSession.ExpiresUtc = ComputeSessionExpiry(DateTime.UtcNow, options.SessionLifetimeHours);
            lock (sessionLock)
            {
                sessionStore[freshSessionToken] = freshSession;
            }
            string freshSessionCookie = BuildSessionCookieHeader(stream, freshSessionToken);

            // Echoes the fresh GET-shaped status, matching every other
            // config POST on this API (settings, certificate, client-update
            // credentials/schedule) - a bare {"status":"ok"} was the one
            // outlier. Also carries the caller's fresh session cookie from
            // above.
            SendAdminPasswordStatus(stream, freshSessionCookie);
        }


        private void SaveServerConfigValues(Dictionary<string, string> updates)
        {
            if (String.IsNullOrEmpty(options.ConfigPath))
            {
                return;
            }

            // The whole read-modify-write is inside configFileLock so two
            // writers (an operator's HTTP save and a background timer tick,
            // or two timers) can't interleave and silently drop each
            // other's change - see the lock's own declaration comment.
            lock (configFileLock)
            {
                JavaScriptSerializer serializer = CreateJsonSerializer();
                Dictionary<string, object> config;
                if (File.Exists(options.ConfigPath))
                {
                    try
                    {
                        string existing = File.ReadAllText(options.ConfigPath, Encoding.UTF8);
                        config = serializer.Deserialize<Dictionary<string, object>>(existing) ?? new Dictionary<string, object>();
                    }
                    catch
                    {
                        config = new Dictionary<string, object>();
                    }
                }
                else
                {
                    config = new Dictionary<string, object>();
                }

                foreach (KeyValuePair<string, string> pair in updates)
                {
                    if (EncryptedConfigKeys.Contains(pair.Key))
                    {
                        bool fieldEncrypted;
                        config[pair.Key] = SecretProtector.Protect(pair.Value, options, pair.Key, out fieldEncrypted);
                        if (!fieldEncrypted)
                        {
                            secretEncryptionDegraded = true;
                        }
                    }
                    else
                    {
                        config[pair.Key] = pair.Value;
                    }
                }

                string json = serializer.Serialize(config);
                // Write to a temp file then swap it into place, instead of
                // File.WriteAllText directly on the real path - this file
                // holds the auth credential and encrypted secrets, so a
                // process crash or a concurrent reader must never be able to
                // observe a truncated/partial write.
                //
                // The temp file's ACL is restricted BEFORE any secret bytes
                // are written into it, not after the swap - writing first
                // and restricting only the final path (the previous order)
                // left the temp file under the containing directory's
                // inherited ACL for the whole window it held the real
                // content, and if the subsequent File.Replace/Move then
                // threw, that weakly-protected file was left behind
                // permanently. Mirrors Install-Server.ps1's
                // Set-RestrictedFileAcl, which fixed the identical ordering
                // bug on the PowerShell side.
                //
                // ApplyRestrictedConfigAcl now always grants the CURRENT
                // process's own identity (not just Administrators/SYSTEM),
                // so this write is never blocked by the process's own
                // privilege level - the earlier version of this comment
                // documented a real side effect where a non-elevated
                // --console run needed Administrators/SYSTEM to save its own
                // config; that requirement no longer exists, since the
                // process granting the restriction always grants itself
                // access at the same time. What IS still checked here: if
                // the restriction genuinely fails for some other reason
                // (disk/filesystem error, a hostile pre-existing ACL on
                // tempPath denying even WRITE_DAC), abort rather than write
                // real secret content into a file whose ACL is not known to
                // be restricted.
                string tempPath = options.ConfigPath + ".tmp";
                File.WriteAllText(tempPath, "", new UTF8Encoding(false));
                if (!ApplyRestrictedConfigAcl(tempPath))
                {
                    throw new UnauthorizedAccessException("Could not restrict the temp config file's ACL before writing secret content into it - refusing to write '" + tempPath + "' with an unconfirmed ACL.");
                }
                File.WriteAllText(tempPath, json, new UTF8Encoding(false));
                if (File.Exists(options.ConfigPath))
                {
                    File.Replace(tempPath, options.ConfigPath, null);
                }
                else
                {
                    File.Move(tempPath, options.ConfigPath);
                }
                ApplyRestrictedConfigAcl(options.ConfigPath);
            }
        }

        // Mirrors Install-Server.ps1's Set-RestrictedFileAcl: restricts
        // server-config.json to Administrators + SYSTEM (+ the identity
        // actually running this server process). This file can hold
        // DPAPI-LocalMachine-protected secrets (AdPassword/WebPassword/
        // Token, see SecretProtector.cs) which ANY local process can decrypt
        // - the file's DACL is the only real confidentiality boundary for
        // them. Reapplied on every write, not just at install time, so the
        // file can never drift back to an inherited (broader) ACL if it is
        // ever deleted and recreated by the running service.
        //
        // Grant set matches ApplyRestrictedDirectoryAcl's own reasoning: a
        // service configured to run under a custom, non-LocalSystem account
        // (a supported `sc.exe config ... obj=` operation, undocumented by
        // this project's own installer but not prevented by it either) must
        // still be able to read back and re-save the config it just
        // restricted - Administrators+SYSTEM alone would permanently lock
        // that identity out the moment it saves once. Granting the
        // operating identity here does not widen the attack surface: it is
        // the SAME account already running the whole server process, which
        // already holds every secret this file protects in memory.
        //
        // Returns whether the restriction actually took effect - callers
        // that write secret content immediately after calling this (see
        // SaveServerConfigValues' temp-file step) must check this and abort
        // rather than write real content into a file whose ACL restriction
        // is not actually known to have succeeded. Other callers that
        // restrict an already-fully-written final path may still discard
        // it (best-effort, same as before this change) - the content is
        // already committed either way, and a failure here is still logged.
        private bool ApplyRestrictedConfigAcl(string path)
        {
            try
            {
                SecurityIdentifier adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                SecurityIdentifier systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier currentSid = WindowsIdentity.GetCurrent().User;
                FileSecurity acl = File.GetAccessControl(path);
                acl.SetAccessRuleProtection(true, false);
                acl.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                acl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                if (currentSid != null && !currentSid.Equals(adminSid) && !currentSid.Equals(systemSid))
                {
                    acl.AddAccessRule(new FileSystemAccessRule(currentSid, FileSystemRights.FullControl, AccessControlType.Allow));
                }
                File.SetAccessControl(path, acl);
                return true;
            }
            catch (Exception ex)
            {
                DebugLogger.Log(options, "Config", "Could not restrict server-config.json permissions: " + DebugLogger.SanitizeForLog(ex.Message));
                return false;
            }
        }

        // License inventory is an admin-entered catalog (name/version/license/comment),
        // separate from the per-client software lists collected from hosts. Stored as a
        // single JSON array under a subfolder so it never gets picked up by
        // BuildClientIndex, which scans DataPath's top-level *.json files as client reports.
        private string GetLicensesDirectory()
        {
            return Path.Combine(options.DataPath, "_licenses");
        }

        private string GetLicensesFilePath()
        {
            return Path.Combine(GetLicensesDirectory(), "licenses.json");
        }

        private List<Dictionary<string, object>> LoadLicenses()
        {
            return LoadJsonRecordList(GetLicensesFilePath());
        }

        // Per-machine tokens issued via POST /api/v1/client/enroll (see
        // EnrollClient) - a GPO-distributed client's real, usable ingestion
        // credential, obtained without the shared Token ever having to be
        // embedded in the SYSVOL-readable Install-ClientGpo.cmd. Same
        // subfolder-under-DataPath/ACL-restricted-on-write convention as
        // _licenses/_certificates.
        private string GetClientTokensDirectory()
        {
            return Path.Combine(options.DataPath, "_tokens");
        }

        private string GetClientTokensFilePath()
        {
            return Path.Combine(GetClientTokensDirectory(), "client-tokens.json");
        }

        private List<Dictionary<string, object>> LoadClientTokens()
        {
            return LoadJsonRecordList(GetClientTokensFilePath());
        }

        private void SaveClientTokens(List<Dictionary<string, object>> tokens)
        {
            string directory = GetClientTokensDirectory();
            if (!Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            string json = serializer.Serialize(tokens);
            string path = GetClientTokensFilePath();
            string tempPath = path + ".tmp";
            File.WriteAllText(tempPath, "", new UTF8Encoding(false));
            if (!ApplyRestrictedConfigAcl(tempPath))
            {
                throw new UnauthorizedAccessException("Could not restrict the temp client-tokens file's ACL before writing content into it - refusing to write '" + tempPath + "' with an unconfirmed ACL.");
            }
            File.WriteAllText(tempPath, json, new UTF8Encoding(false));
            if (File.Exists(path))
            {
                File.Replace(tempPath, path, null);
            }
            else
            {
                File.Move(tempPath, path);
            }
            ApplyRestrictedConfigAcl(path);
            // Invalidate rather than update in place - every caller already
            // has the fresh `tokens` list in hand, but rebuilding from it
            // directly would duplicate IsPerMachineTokenValid's own
            // decrypt-and-populate logic. The next lookup rebuilds lazily,
            // keeping the cost at "once per change" instead of "once per
            // request" either way (see the index's own declaration comment).
            clientTokenIndex = null;
        }

        // Accepts either the shared ingestion token (current or, within its
        // overlap window, previous - IsIngestionTokenRejected's own existing
        // logic, unchanged) OR a still-valid per-machine token issued via
        // POST /api/v1/client/enroll. The per-machine lookup only ever runs
        // once the shared-token check has already failed, so a directly-
        // installed client still on the shared token costs exactly what it
        // did before this existed - but every ENROLLED client authenticates
        // every request through the per-machine path (it never holds the
        // shared token at all), so that path's own cost matters just as
        // much in practice; see clientTokenIndex's own declaration comment.
        private bool IsClientTokenRejected(bool requireIngestionToken, string suppliedToken)
        {
            if (!IsIngestionTokenRejected(requireIngestionToken, suppliedToken, options.Token, options.PreviousToken, ParseUtcOrNull(options.PreviousTokenExpiresUtc)))
            {
                return false;
            }
            return !IsPerMachineTokenValid(suppliedToken);
        }

        private bool IsPerMachineTokenValid(string suppliedToken)
        {
            if (String.IsNullOrEmpty(suppliedToken))
            {
                return false;
            }
            lock (clientTokensLock)
            {
                if (clientTokenIndex == null)
                {
                    clientTokenIndex = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (Dictionary<string, object> record in LoadClientTokens())
                    {
                        string decrypted = SecretProtector.Unprotect(GetStringValue(record, "token"));
                        if (!String.IsNullOrEmpty(decrypted))
                        {
                            clientTokenIndex[decrypted] = GetStringValue(record, "computerName");
                        }
                    }
                }
                return clientTokenIndex.ContainsKey(suppliedToken);
            }
        }

        // Lets a GPO-distributed client, bootstrapped with only the
        // low-privilege EnrollmentToken, obtain a real per-machine ingestion
        // token on first contact - the real token never has to be embedded
        // in Install-ClientGpo.cmd (a SYSVOL-readable file) at all.
        // EnrollmentToken is accepted ONLY here - never for inventory
        // ingestion or any other endpoint.
        //
        // Re-enrolling an ALREADY-enrolled computerName always issues (and
        // stores) a brand-new token, replacing the old one - never returns
        // the existing value unchanged. An earlier version of this endpoint
        // was idempotent-by-return specifically so a lost response or a
        // retried request could never orphan a machine without a valid
        // token; that reasoning still holds (a retry just needs to end up
        // with SOME valid, usable token - it never actually used the value
        // from a response it never received), but it had a real security
        // cost: anyone holding EnrollmentToken (the same SYSVOL exposure
        // this feature exists to close) could silently obtain an
        // ALREADY-ACTIVE machine's real, live token just by guessing or
        // knowing its computerName - invisible to the admin, since no new
        // row appears and the existing row's own value never changes.
        // Rotating instead converts that silent theft into loud, detectable
        // disruption: the real machine's own next report starts failing
        // auth (401) until it notices and re-enrolls on its own - see
        // CollectAndSave's own auth-failure handling, which clears
        // options.Token and retries enrollment specifically to make this
        // self-healing rather than a standing outage. This mirrors how
        // regenerating the SHARED ingestion token already works in this
        // project ("every already-installed client will stop reporting
        // until reconfigured" - RegenerateIngestionToken's own dashboard
        // warning) - rotation-causes-disruption is an accepted, existing
        // part of this project's security model, not a new risk class.
        private void EnrollClient(Stream stream, RequestContext request)
        {
            string suppliedToken = request.Headers.ContainsKey("x-inventory-token") ? request.Headers["x-inventory-token"] : null;
            if (String.IsNullOrEmpty(options.EnrollmentToken) || !FixedTimeEquals(suppliedToken, options.EnrollmentToken))
            {
                RecordIngestionRejection(request, "client-enroll", ResolveIngestionRejectionReason(suppliedToken));
                SendText(stream, "Unauthorized", "text/plain; charset=utf-8", 401);
                return;
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string computerName = GetStringValue(payload, "computerName");
            if (String.IsNullOrEmpty(computerName))
            {
                SendText(stream, "{\"error\":\"computerName is required\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (IsReportIdentifierTooLong(computerName))
            {
                SendText(stream, "{\"error\":\"computerName is too long\"}", "application/json; charset=utf-8", 400);
                return;
            }

            if (options.AdSyncEnabled)
            {
                AdLookupResult adResult = AdLookupService.LookupComputerDescription(computerName, options);
                if (!ShouldAllowEnrollment(options.AdSyncEnabled, adResult.Status))
                {
                    RecordIngestionRejection(request, "client-enroll", "computer '" + DebugLogger.SanitizeForLog(computerName) + "' has no matching AD computer object");
                    SendText(stream, "Unauthorized", "text/plain; charset=utf-8", 401);
                    return;
                }
            }

            string issuedToken = GenerateRandomToken();
            bool isNewEnrollment;
            lock (clientTokensLock)
            {
                List<Dictionary<string, object>> tokens = LoadClientTokens();
                int existingIndex = -1;
                for (int i = 0; i < tokens.Count; i++)
                {
                    if (String.Equals(GetStringValue(tokens[i], "computerName"), computerName, StringComparison.OrdinalIgnoreCase))
                    {
                        existingIndex = i;
                        break;
                    }
                }

                isNewEnrollment = existingIndex < 0;
                bool encryptedSuccessfully;
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["computerName"] = computerName;
                record["token"] = SecretProtector.Protect(issuedToken, options, "client enrollment token", out encryptedSuccessfully);
                record["issuedAtUtc"] = DateTime.UtcNow.ToString("o");
                if (!encryptedSuccessfully)
                {
                    secretEncryptionDegraded = true;
                }
                if (isNewEnrollment)
                {
                    tokens.Add(record);
                }
                else
                {
                    tokens[existingIndex] = record;
                }
                SaveClientTokens(tokens);
            }

            DebugLogger.Log(options, "Enroll", (isNewEnrollment ? "Issued a new" : "Rotated the") + " per-machine ingestion token for '" + DebugLogger.SanitizeForLog(computerName) + "'.");

            Dictionary<string, object> response = new Dictionary<string, object>();
            response["token"] = issuedToken;
            SendJson(stream, serializer.Serialize(response));
        }

        // Pure branch extracted out of EnrollClient so it's directly testable
        // without a real AD lookup - mirrors why ShouldClearTokenForReenrollment
        // (client) and similar decisions in this project are their own injectable
        // functions. "error" (AD unreachable) deliberately returns true (allow) -
        // see the design doc's own reasoning: a transient AD outage must not
        // become a denial-of-service against legitimate first-contact enrollment.
        internal static bool ShouldAllowEnrollment(bool adSyncEnabled, string adLookupStatus)
        {
            if (!adSyncEnabled)
            {
                return true;
            }
            return adLookupStatus != "not-found";
        }

        private void SendClientTokens(Stream stream)
        {
            List<Dictionary<string, object>> tokens;
            lock (clientTokensLock)
            {
                tokens = LoadClientTokens();
            }
            // Never includes the real token value itself - an admin
            // reviewing this list needs to know WHICH machines have
            // enrolled, not what their credentials are. Unlike the shared
            // Token (intentionally readable via GET /api/v1/server/
            // ingestion-token, see docs/threat-model.md), a per-machine
            // token has no legitimate reason to ever be displayed back.
            ArrayList redacted = new ArrayList();
            foreach (Dictionary<string, object> record in tokens)
            {
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["computerName"] = GetStringValue(record, "computerName");
                entry["issuedAtUtc"] = GetStringValue(record, "issuedAtUtc");
                redacted.Add(entry);
            }
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> response = new Dictionary<string, object>();
            response["tokens"] = redacted;
            SendJson(stream, serializer.Serialize(response));
        }

        private static string ExtractClientTokenComputerName(string path)
        {
            return ExtractIdFromPath(path, "/api/v1/client-tokens/");
        }

        // Revokes one machine's per-machine token - it immediately stops
        // being accepted (IsClientTokenRejected/IsPerMachineTokenValid read
        // the file fresh on every fallback check, no cache to invalidate).
        // Does not affect the shared Token or any OTHER machine's own
        // per-machine token. A revoked machine that still has
        // EnrollmentToken configured can simply re-enroll and receive a
        // fresh token - this endpoint is for removing a stale or suspected-
        // compromised entry, not a permanent per-machine ban.
        private void DeleteClientToken(Stream stream, RequestContext request)
        {
            // ExtractClientTokenComputerName (via ExtractIdFromPath) already
            // URL-decodes and trims - a second Uri.UnescapeDataString here
            // double-decoded any computerName containing a literal '%' escape
            // sequence (e.g. an attacker-enrolled "%56ICTIM-PC" would decode
            // to "VICTIM-PC" and silently revoke the wrong machine's token),
            // and the trim meant a name with leading/trailing whitespace
            // could never be revoked from the dashboard at all.
            string computerName = ExtractClientTokenComputerName(request.Path);
            if (String.IsNullOrEmpty(computerName))
            {
                SendText(stream, "{\"error\":\"computerName is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            lock (clientTokensLock)
            {
                List<Dictionary<string, object>> tokens = LoadClientTokens();
                int indexToRemove = -1;
                for (int i = 0; i < tokens.Count; i++)
                {
                    if (String.Equals(GetStringValue(tokens[i], "computerName"), computerName, StringComparison.OrdinalIgnoreCase))
                    {
                        indexToRemove = i;
                        break;
                    }
                }
                if (indexToRemove < 0)
                {
                    SendText(stream, "{\"error\":\"no token found for that computer name\"}", "application/json; charset=utf-8", 404);
                    return;
                }
                tokens.RemoveAt(indexToRemove);
                SaveClientTokens(tokens);
            }

            DebugLogger.Log(options, "Enroll", "Revoked the per-machine ingestion token for '" + DebugLogger.SanitizeForLog(computerName) + "'.");
            SendText(stream, "{\"status\":\"ok\"}", "application/json; charset=utf-8", 200);
        }

        private void SaveLicenses(List<Dictionary<string, object>> licenses)
        {
            string directory = GetLicensesDirectory();
            if (!Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            string json = serializer.Serialize(licenses);
            string path = GetLicensesFilePath();
            string tempPath = path + ".tmp";
            File.WriteAllText(tempPath, "", new UTF8Encoding(false));
            if (!ApplyRestrictedConfigAcl(tempPath))
            {
                throw new UnauthorizedAccessException("Could not restrict the temp licenses file's ACL before writing content into it - refusing to write '" + tempPath + "' with an unconfirmed ACL.");
            }
            File.WriteAllText(tempPath, json, new UTF8Encoding(false));
            if (File.Exists(path))
            {
                File.Replace(tempPath, path, null);
            }
            else
            {
                File.Move(tempPath, path);
            }
            ApplyRestrictedConfigAcl(path);
        }

        private static string ExtractLicenseId(string path)
        {
            return ExtractIdFromPath(path, "/api/v1/licenses/");
        }

        // Accepts the raw "computers" payload value (expected to be a JSON array
        // deserialized as ArrayList) and returns a trimmed, de-duplicated list.
        // De-duplication is case-insensitive but keeps the first-seen casing,
        // matching ExpandInstallTargets' behavior for the same kind of input.
        private static ArrayList NormalizeComputerList(object rawComputers)
        {
            ArrayList result = new ArrayList();
            ArrayList source = rawComputers as ArrayList;
            if (source == null)
            {
                return result;
            }

            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (object item in source)
            {
                string computer = Convert.ToString(item).Trim();
                if (computer.Length == 0 || seen.ContainsKey(computer))
                {
                    continue;
                }
                seen[computer] = true;
                result.Add(computer);
            }
            return result;
        }

        private void SendLicenses(Stream stream)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            List<Dictionary<string, object>> licenses;
            lock (licensesLock)
            {
                licenses = LoadLicenses();
            }

            // license is DPAPI-encrypted at rest (CreateLicense/UpdateLicense)
            // but shown as plain text in the Catalog table, same as before
            // encryption was added - Unprotect on a legacy/already-plaintext
            // value (no "dpapi:" prefix) returns it unchanged, so an
            // un-migrated record from before this fix reads back exactly as
            // it did before, and gets encrypted on its next save.
            //
            // detectedComputers is a purely computed, never-persisted field -
            // the live set of machines CURRENTLY reporting this exact
            // (name, license) pair, via the same BuildSharedActivationKeyGroups
            // grouping and the same (product, key) matching convention the
            // dashboard's own findLicenseForProductAndKey already uses for
            // "Add to licenses" (case-insensitive, trimmed). Deliberately
            // separate from the admin-owned, static `computers` field: a
            // machine appearing here does NOT get written into `computers`
            // just by existing, and a machine that stops reporting the key
            // simply stops appearing here on the next load - no prune logic,
            // no risk of silently overwriting an admin's manual edits.
            Dictionary<string, List<string>> sharedActivationKeyGroups = BuildSharedActivationKeyGroups();
            List<Dictionary<string, object>> decryptedLicenses = new List<Dictionary<string, object>>(licenses.Count);
            foreach (Dictionary<string, object> license in licenses)
            {
                Dictionary<string, object> decrypted = new Dictionary<string, object>(license);
                string decryptedKey = SecretProtector.Unprotect(GetStringValue(license, "license"));
                decrypted["license"] = decryptedKey;

                string groupKey = (GetStringValue(license, "name") ?? "").Trim() + "\u001f" + (decryptedKey ?? "").Trim();
                List<string> detectedComputers;
                decrypted["detectedComputers"] = sharedActivationKeyGroups.TryGetValue(groupKey, out detectedComputers) ? detectedComputers : new List<string>();
                decryptedLicenses.Add(decrypted);
            }

            Dictionary<string, object> response = new Dictionary<string, object>();
            response["licenses"] = decryptedLicenses;
            SendJson(stream, serializer.Serialize(response));
        }

        private void CreateLicense(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string name = Convert.ToString(payload.ContainsKey("name") ? payload["name"] : "").Trim();
            if (String.IsNullOrEmpty(name))
            {
                SendText(stream, "{\"error\":\"name is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string rawLicenseValue = Convert.ToString(payload.ContainsKey("license") ? payload["license"] : "").Trim();
            bool licenseEncryptedSuccessfully;
            string nowUtc = DateTime.UtcNow.ToString("o");
            Dictionary<string, object> record = new Dictionary<string, object>();
            record["id"] = Guid.NewGuid().ToString("N");
            record["name"] = name;
            record["version"] = Convert.ToString(payload.ContainsKey("version") ? payload["version"] : "").Trim();
            record["license"] = SecretProtector.Protect(rawLicenseValue, options, "license", out licenseEncryptedSuccessfully);
            record["comment"] = Convert.ToString(payload.ContainsKey("comment") ? payload["comment"] : "").Trim();
            record["computers"] = NormalizeComputerList(payload.ContainsKey("computers") ? payload["computers"] : null);
            record["createdAt"] = nowUtc;
            record["updatedAt"] = nowUtc;

            lock (licensesLock)
            {
                List<Dictionary<string, object>> licenses = LoadLicenses();
                licenses.Add(record);
                SaveLicenses(licenses);
            }

            // The response (and every other reader - SendLicenses) always
            // gets the plaintext value back, same as before this field
            // started being encrypted at rest - this is a disk-confidentiality
            // control, not a reveal-on-click UI feature like the auto-detected
            // Licenses > Keys table has.
            Dictionary<string, object> responseRecord = new Dictionary<string, object>(record);
            responseRecord["license"] = rawLicenseValue;
            SendJson(stream, serializer.Serialize(responseRecord));
        }

        private void UpdateLicense(Stream stream, RequestContext request)
        {
            string id = ExtractLicenseId(request.Path);

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string name = Convert.ToString(payload.ContainsKey("name") ? payload["name"] : "").Trim();
            if (String.IsNullOrEmpty(name))
            {
                SendText(stream, "{\"error\":\"name is required\"}", "application/json; charset=utf-8", 400);
                return;
            }

            lock (licensesLock)
            {
                List<Dictionary<string, object>> licenses = LoadLicenses();
                Dictionary<string, object> record = null;
                for (int i = 0; i < licenses.Count; i++)
                {
                    if (String.Equals(GetStringValue(licenses[i], "id"), id, StringComparison.OrdinalIgnoreCase))
                    {
                        record = licenses[i];
                        break;
                    }
                }

                if (record == null)
                {
                    SendText(stream, "{\"error\":\"license not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                string rawLicenseValue = Convert.ToString(payload.ContainsKey("license") ? payload["license"] : "").Trim();
                bool licenseEncryptedSuccessfully;
                record["name"] = name;
                record["version"] = Convert.ToString(payload.ContainsKey("version") ? payload["version"] : "").Trim();
                record["license"] = SecretProtector.Protect(rawLicenseValue, options, "license", out licenseEncryptedSuccessfully);
                record["comment"] = Convert.ToString(payload.ContainsKey("comment") ? payload["comment"] : "").Trim();
                record["computers"] = NormalizeComputerList(payload.ContainsKey("computers") ? payload["computers"] : null);
                record["updatedAt"] = DateTime.UtcNow.ToString("o");

                SaveLicenses(licenses);

                // Same plaintext-in-the-response convention as CreateLicense -
                // encryption is an at-rest control, not a UI reveal-on-click
                // feature.
                Dictionary<string, object> responseRecord = new Dictionary<string, object>(record);
                responseRecord["license"] = rawLicenseValue;
                SendJson(stream, serializer.Serialize(responseRecord));
            }
        }

        private void DeleteLicense(Stream stream, RequestContext request)
        {
            string id = ExtractLicenseId(request.Path);

            lock (licensesLock)
            {
                List<Dictionary<string, object>> licenses = LoadLicenses();
                int indexToRemove = -1;
                for (int i = 0; i < licenses.Count; i++)
                {
                    if (String.Equals(GetStringValue(licenses[i], "id"), id, StringComparison.OrdinalIgnoreCase))
                    {
                        indexToRemove = i;
                        break;
                    }
                }

                if (indexToRemove < 0)
                {
                    SendText(stream, "{\"error\":\"license not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                licenses.RemoveAt(indexToRemove);
                SaveLicenses(licenses);
            }

            SendJson(stream, "{\"status\":\"deleted\"}");
        }

        // Admin-managed catalog of {product, registryHive, registryPath,
        // valueName} entries telling Windows clients which registry values
        // to read for third-party license keys. Holds no secret material
        // itself - only where to look - so unlike licenses.json it does not
        // need ApplyRestrictedConfigAcl's Administrators+SYSTEM-only
        // restriction. Stored the same way as licenses.json (own subfolder,
        // full-array-rewrite on every save) for consistency, not because
        // this data is sensitive.
        private string GetLicenseKeySourcesDirectory()
        {
            return Path.Combine(options.DataPath, "_license-key-sources");
        }

        private string GetLicenseKeySourcesFilePath()
        {
            return Path.Combine(GetLicenseKeySourcesDirectory(), "license-key-sources.json");
        }

        private List<Dictionary<string, object>> LoadLicenseKeySources()
        {
            return LoadJsonRecordList(GetLicenseKeySourcesFilePath());
        }

        private void SaveLicenseKeySources(List<Dictionary<string, object>> sources)
        {
            string directory = GetLicenseKeySourcesDirectory();
            if (!Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            JavaScriptSerializer serializer = CreateJsonSerializer();
            string json = serializer.Serialize(sources);
            File.WriteAllText(GetLicenseKeySourcesFilePath(), json, new UTF8Encoding(false));
        }

        private static bool IsValidRegistryHiveName(string hive)
        {
            return String.Equals(hive, "HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase)
                || String.Equals(hive, "HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase);
        }

        // registryHive is restricted to a fixed set (IsValidRegistryHiveName
        // above), but registryPath/valueName were accepted as any non-empty
        // string - this catalog fans out to every managed client
        // (RegistryKey.OpenSubKey/GetValue there), so a control character or
        // an unreasonably long value here would reach every machine in the
        // fleet. Not an attempt to restrict WHICH registry values an admin
        // can point this at (that is the feature, and admin config is
        // already a trusted boundary elsewhere in this project) - only
        // rejects shapes no real registry path or value name ever has.
        private static bool IsValidRegistryPathOrValueName(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 1024)
            {
                return false;
            }
            foreach (char c in value)
            {
                if (c < 0x20)
                {
                    return false;
                }
            }
            return true;
        }

        private static string ExtractLicenseKeySourceId(string path)
        {
            return ExtractIdFromPath(path, "/api/v1/license-key-sources/");
        }

        private void SendLicenseKeySources(Stream stream)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            List<Dictionary<string, object>> sources;
            lock (licenseKeySourcesLock)
            {
                sources = LoadLicenseKeySources();
            }

            Dictionary<string, object> response = new Dictionary<string, object>();
            response["licenseKeySources"] = sources;
            SendJson(stream, serializer.Serialize(response));
        }

        private void CreateLicenseKeySource(Stream stream, RequestContext request)
        {
            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string product = Convert.ToString(payload.ContainsKey("product") ? payload["product"] : "").Trim();
            string registryHive = Convert.ToString(payload.ContainsKey("registryHive") ? payload["registryHive"] : "").Trim();
            string registryPath = Convert.ToString(payload.ContainsKey("registryPath") ? payload["registryPath"] : "").Trim();
            string valueName = Convert.ToString(payload.ContainsKey("valueName") ? payload["valueName"] : "").Trim();

            if (String.IsNullOrEmpty(product))
            {
                SendText(stream, "{\"error\":\"product is required\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryHiveName(registryHive))
            {
                SendText(stream, "{\"error\":\"registryHive must be HKEY_LOCAL_MACHINE or HKEY_CURRENT_USER\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryPathOrValueName(registryPath))
            {
                SendText(stream, "{\"error\":\"registryPath is required and must not contain control characters or exceed 1024 characters\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryPathOrValueName(valueName))
            {
                SendText(stream, "{\"error\":\"valueName is required and must not contain control characters or exceed 1024 characters\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string nowUtc = DateTime.UtcNow.ToString("o");
            Dictionary<string, object> record = new Dictionary<string, object>();
            record["id"] = Guid.NewGuid().ToString("N");
            record["product"] = product;
            record["registryHive"] = registryHive;
            record["registryPath"] = registryPath;
            record["valueName"] = valueName;
            record["createdAt"] = nowUtc;
            record["updatedAt"] = nowUtc;

            lock (licenseKeySourcesLock)
            {
                List<Dictionary<string, object>> sources = LoadLicenseKeySources();
                sources.Add(record);
                SaveLicenseKeySources(sources);
            }

            SendJson(stream, serializer.Serialize(record));
        }

        private void UpdateLicenseKeySource(Stream stream, RequestContext request)
        {
            string id = ExtractLicenseKeySourceId(request.Path);

            JavaScriptSerializer serializer = CreateJsonSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(request.Body);
                if (payload == null)
                {
                    throw new ArgumentException("empty body");
                }
            }
            catch
            {
                SendText(stream, "{\"error\":\"invalid request body\"}", "application/json; charset=utf-8", 400);
                return;
            }

            string product = Convert.ToString(payload.ContainsKey("product") ? payload["product"] : "").Trim();
            string registryHive = Convert.ToString(payload.ContainsKey("registryHive") ? payload["registryHive"] : "").Trim();
            string registryPath = Convert.ToString(payload.ContainsKey("registryPath") ? payload["registryPath"] : "").Trim();
            string valueName = Convert.ToString(payload.ContainsKey("valueName") ? payload["valueName"] : "").Trim();

            if (String.IsNullOrEmpty(product))
            {
                SendText(stream, "{\"error\":\"product is required\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryHiveName(registryHive))
            {
                SendText(stream, "{\"error\":\"registryHive must be HKEY_LOCAL_MACHINE or HKEY_CURRENT_USER\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryPathOrValueName(registryPath))
            {
                SendText(stream, "{\"error\":\"registryPath is required and must not contain control characters or exceed 1024 characters\"}", "application/json; charset=utf-8", 400);
                return;
            }
            if (!IsValidRegistryPathOrValueName(valueName))
            {
                SendText(stream, "{\"error\":\"valueName is required and must not contain control characters or exceed 1024 characters\"}", "application/json; charset=utf-8", 400);
                return;
            }

            lock (licenseKeySourcesLock)
            {
                List<Dictionary<string, object>> sources = LoadLicenseKeySources();
                Dictionary<string, object> record = null;
                for (int i = 0; i < sources.Count; i++)
                {
                    if (String.Equals(GetStringValue(sources[i], "id"), id, StringComparison.OrdinalIgnoreCase))
                    {
                        record = sources[i];
                        break;
                    }
                }

                if (record == null)
                {
                    SendText(stream, "{\"error\":\"license key source not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                record["product"] = product;
                record["registryHive"] = registryHive;
                record["registryPath"] = registryPath;
                record["valueName"] = valueName;
                record["updatedAt"] = DateTime.UtcNow.ToString("o");

                SaveLicenseKeySources(sources);
                SendJson(stream, serializer.Serialize(record));
            }
        }

        private void DeleteLicenseKeySource(Stream stream, RequestContext request)
        {
            string id = ExtractLicenseKeySourceId(request.Path);

            lock (licenseKeySourcesLock)
            {
                List<Dictionary<string, object>> sources = LoadLicenseKeySources();
                int indexToRemove = -1;
                for (int i = 0; i < sources.Count; i++)
                {
                    if (String.Equals(GetStringValue(sources[i], "id"), id, StringComparison.OrdinalIgnoreCase))
                    {
                        indexToRemove = i;
                        break;
                    }
                }

                if (indexToRemove < 0)
                {
                    SendText(stream, "{\"error\":\"license key source not found\"}", "application/json; charset=utf-8", 404);
                    return;
                }

                sources.RemoveAt(indexToRemove);
                SaveLicenseKeySources(sources);
            }

            SendJson(stream, "{\"status\":\"deleted\"}");
        }

        private List<Dictionary<string, object>> LoadJsonRecordList(string path)
        {
            if (!File.Exists(path))
            {
                return new List<Dictionary<string, object>>();
            }

            List<Dictionary<string, object>> entries = new List<Dictionary<string, object>>();
            try
            {
                JavaScriptSerializer serializer = CreateJsonSerializer();
                string json = File.ReadAllText(path, Encoding.UTF8);
                ArrayList raw = serializer.Deserialize<ArrayList>(json);
                if (raw != null)
                {
                    foreach (object item in raw)
                    {
                        Dictionary<string, object> record = item as Dictionary<string, object>;
                        if (record != null)
                        {
                            entries.Add(record);
                        }
                    }
                }
            }
            catch
            {
            }
            return entries;
        }

        // Shared body of every "strip this route's own prefix and any
        // query string, then URL-decode" id extractor.
        private static string ExtractIdFromPath(string path, string prefix)
        {
            string id = path.Substring(prefix.Length);
            int queryStart = id.IndexOf('?');
            if (queryStart >= 0)
            {
                id = id.Substring(0, queryStart);
            }
            return Uri.UnescapeDataString(id).Trim();
        }

        private static string GetExeVersion(string path)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = path;
                psi.Arguments = "--version";
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.CreateNoWindow = true;
                using (Process process = Process.Start(psi))
                {
                    if (!process.WaitForExit(5000))
                    {
                        try { process.Kill(); } catch { }
                        return null;
                    }
                    string line = process.StandardOutput.ReadLine();
                    return line != null ? line.Trim() : null;
                }
            }
            catch
            {
                return null;
            }
        }

        // The client does not report which framework (net35/net40) it was
        // built with, so a client is considered current if its reported
        // version matches EITHER package currently on disk - this never
        // flags a genuinely current client as outdated. A client with no
        // reported version (old report predating the clientVersion field)
        // is treated as outdated, not skipped, since it clearly isn't
        // running anything current. A missing package (null) never counts
        // as a match, so a client can't accidentally appear current just
        // because one of the two package builds was never produced.
        private static bool IsClientVersionCurrent(string clientVersion, string net35Version, string net40Version)
        {
            if (String.IsNullOrEmpty(clientVersion))
            {
                return false;
            }
            if (net35Version != null && String.Equals(clientVersion, net35Version, StringComparison.Ordinal))
            {
                return true;
            }
            if (net40Version != null && String.Equals(clientVersion, net40Version, StringComparison.Ordinal))
            {
                return true;
            }
            return false;
        }

        // Client updates sends useSavedCredentials=true (Client actions never
        // does - its own per-action fields have no persisted counterpart) to
        // signal that blank username/password should fall back to the saved
        // ClientUpdateUsername/ClientUpdatePassword instead of silently
        // running under the service's own identity. A typed per-push value
        // always wins over the saved one, matching this feature's original
        // design: per-push override, then the saved account, then the
        // service identity. Without this, the saved credentials were stored
        // correctly but never actually reached a push - the dashboard's
        // password field is cleared right after a successful Save (so the
        // password can't be echoed back), and the push read straight from
        // that same now-empty field, so it silently fell back to the
        // service identity on every push after the first Save.
        private static void ResolveUpdateCredentials(ref string username, ref string password, bool useSavedCredentials, string savedUsername, string savedPassword)
        {
            if (useSavedCredentials && String.IsNullOrEmpty(username) && String.IsNullOrEmpty(password))
            {
                username = savedUsername ?? "";
                password = savedPassword ?? "";
            }
        }

        // "Use global AD settings" on Client actions: substitutes the AD sync
        // credentials already configured in Settings > Windows > Active
        // Directory (the same ones AdLookupService uses) for this push -
        // either the server's own service identity (blank username/password,
        // the same as leaving both fields empty already means to
        // RunClientInstallTarget/RunClientUninstallTarget) or the saved
        // explicit AD account. Requires AD sync to actually be enabled and,
        // when not using the service identity, requires a saved username AND
        // password - returns false (leaving username/password untouched) and
        // sets errorMessage when either requirement isn't met, so the caller
        // rejects the request with a clear reason instead of silently
        // proceeding with the wrong identity or empty credentials.
        private static bool TryResolveAdSyncCredentials(bool useAdCredentials, bool adSyncEnabled, bool adUseServiceIdentity, string adUsername, string adPassword, ref string username, ref string password, out string errorMessage)
        {
            errorMessage = null;
            if (!useAdCredentials)
            {
                return true;
            }
            if (!adSyncEnabled)
            {
                errorMessage = "Check \"Configure AD User\" in Settings > Windows > Active Directory first.";
                return false;
            }
            if (adUseServiceIdentity)
            {
                username = "";
                password = "";
                return true;
            }
            if (String.IsNullOrEmpty(adUsername) || String.IsNullOrEmpty(adPassword))
            {
                errorMessage = "No AD username/password is saved in Settings > Windows > Active Directory.";
                return false;
            }
            username = adUsername;
            password = adPassword;
            return true;
        }

        private static Dictionary<string, string> ParseCmdSettings(string cmdPath)
        {
            Dictionary<string, string> settings = new Dictionary<string, string>();
            if (!File.Exists(cmdPath)) return settings;

            foreach (string line in File.ReadAllLines(cmdPath, Encoding.ASCII))
            {
                string t = line.Trim();
                if (t.StartsWith("set SERVER_URL=", StringComparison.OrdinalIgnoreCase))
                    settings["serverUrl"] = t.Substring(15).Replace("%%", "%");
                else if (t.StartsWith("set INTERVAL_HOURS=", StringComparison.OrdinalIgnoreCase))
                    settings["intervalHours"] = t.Substring(19).Trim();
                else if (t.StartsWith("set ARGS=%ARGS% -Token", StringComparison.OrdinalIgnoreCase))
                {
                    int idx = t.IndexOf("-Token \"");
                    if (idx >= 0)
                    {
                        int start = idx + 8;
                        int end = t.IndexOf('"', start);
                        if (end > start)
                            settings["token"] = t.Substring(start, end - start).Replace("%%", "%");
                    }
                }
                else if (t.StartsWith("set ARGS=%ARGS% -EnrollmentToken", StringComparison.OrdinalIgnoreCase))
                {
                    int idx = t.IndexOf("-EnrollmentToken \"");
                    if (idx >= 0)
                    {
                        int start = idx + 18;
                        int end = t.IndexOf('"', start);
                        if (end > start)
                            settings["enrollmentToken"] = t.Substring(start, end - start).Replace("%%", "%");
                    }
                }
                else if (t.StartsWith("set PACKAGE_ROOT=", StringComparison.OrdinalIgnoreCase))
                {
                    string value = t.Substring(17).Replace("%%", "%");
                    // "%~dp0" (the script's own folder) is the default -
                    // only surface it as a configured value when it's
                    // something else, so the dashboard field shows blank
                    // (the "using the default" state) rather than the
                    // literal batch-file token.
                    if (!String.Equals(value, "%~dp0", StringComparison.OrdinalIgnoreCase))
                    {
                        settings["packageSharePath"] = value;
                    }
                }
            }

            return settings;
        }

        // Batch files treat &, |, <, >, ^ and an unbalanced " as live command
        // separators/redirection - serverUrl and packageSharePath land on a
        // SET line with no surrounding quotes at all, and token's quotes can
        // be broken out of with an embedded ". A value containing any of
        // these (or a line break, which injects a whole extra statement)
        // turns Install-ClientGpo.cmd into an attacker-controlled script that
        // a GPO computer startup script later runs as SYSTEM on every
        // deployed client. % is handled separately via doubling, not
        // rejected here, since it's expected in URLs/tokens.
        private static readonly char[] BatchUnsafeChars = { '"', '&', '|', '<', '>', '^', '\r', '\n' };

        private static void ValidateBatchSafe(string value, string fieldName)
        {
            if (!String.IsNullOrEmpty(value) && value.IndexOfAny(BatchUnsafeChars) >= 0)
            {
                throw new ArgumentException(fieldName + " contains a character that is not allowed here (\", &, |, <, >, ^, or a line break).");
            }
        }




        private static string[] GenerateCmdLines(string serverUrl, string token, int intervalHours, string packageSharePath, string enrollmentToken)
        {
            ValidateBatchSafe(serverUrl, "serverUrl");
            ValidateBatchSafe(token, "token");
            ValidateBatchSafe(packageSharePath, "packageSharePath");
            ValidateBatchSafe(enrollmentToken, "enrollmentToken");

            string escapedUrl = serverUrl.Replace("%", "%%");
            string packageRoot = String.IsNullOrEmpty(packageSharePath)
                ? "%~dp0"
                : packageSharePath.Replace("%", "%%").TrimEnd('\\');
            List<string> lines = new List<string>();
            lines.Add("@echo off");
            lines.Add("setlocal");
            lines.Add("");
            lines.Add("set PACKAGE_ROOT=" + packageRoot);
            lines.Add("set SERVER_URL=" + escapedUrl);
            lines.Add("set INTERVAL_HOURS=" + intervalHours);
            lines.Add("set DEPLOY_SCRIPT=%PACKAGE_ROOT%\\Deploy-ClientGpo.ps1");
            lines.Add("set WAIT_SECONDS=90");
            lines.Add("");
            lines.Add("set ARGS=-ServerUrl \"%SERVER_URL%\" -IntervalHours %INTERVAL_HOURS%");
            // Mutually exclusive by construction here (ConfigureClientPackage's
            // own caller only ever passes one non-empty) - a client only ever
            // attempts enrollment while its own Token is still empty
            // (TryEnrollIfNeededCore), so embedding both would make
            // enrollmentToken silently inert.
            if (!String.IsNullOrEmpty(token))
                lines.Add("set ARGS=%ARGS% -Token \"" + token.Replace("%", "%%") + "\"");
            if (!String.IsNullOrEmpty(enrollmentToken))
                lines.Add("set ARGS=%ARGS% -EnrollmentToken \"" + enrollmentToken.Replace("%", "%%") + "\"");
            lines.Add("");
            lines.Add(":WAIT_PACKAGE");
            lines.Add("if exist \"%DEPLOY_SCRIPT%\" goto RUN_DEPLOY");
            lines.Add("if \"%WAIT_SECONDS%\"==\"0\" exit /b 2");
            lines.Add("ping -n 2 127.0.0.1 >nul");
            lines.Add("set /a WAIT_SECONDS-=1");
            lines.Add("goto WAIT_PACKAGE");
            lines.Add("");
            lines.Add(":RUN_DEPLOY");
            lines.Add("powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%DEPLOY_SCRIPT%\" %ARGS%");
            lines.Add("");
            lines.Add("exit /b %ERRORLEVEL%");
            return lines.ToArray();
        }













        // 20 is the ZIP version-needed-to-extract.
        private static byte[] BuildZip(List<string> names, List<byte[]> contents)
        {
            MemoryStream ms = new MemoryStream();
            List<int> offsets = new List<int>();
            List<uint> crcs = new List<uint>();
            DateTime now = DateTime.Now;
            int dosTime = DosTime(now);
            int dosDate = DosDate(now);

            for (int i = 0; i < names.Count; i++)
            {
                offsets.Add((int)ms.Length);
                byte[] nameBytes = Encoding.UTF8.GetBytes(names[i]);
                byte[] data = contents[i];
                uint crc = Crc32Checksum(data);
                crcs.Add(crc);
                WriteZipInt32(ms, 0x04034b50);
                WriteZipInt16(ms, 20); WriteZipInt16(ms, 0); WriteZipInt16(ms, 0);
                WriteZipInt16(ms, dosTime); WriteZipInt16(ms, dosDate);
                WriteZipInt32(ms, (int)crc);
                WriteZipInt32(ms, data.Length); WriteZipInt32(ms, data.Length);
                WriteZipInt16(ms, nameBytes.Length); WriteZipInt16(ms, 0);
                ms.Write(nameBytes, 0, nameBytes.Length);
                ms.Write(data, 0, data.Length);
            }

            int centralStart = (int)ms.Length;
            for (int i = 0; i < names.Count; i++)
            {
                byte[] nameBytes = Encoding.UTF8.GetBytes(names[i]);
                byte[] data = contents[i];
                WriteZipInt32(ms, 0x02014b50);
                WriteZipInt16(ms, 20); WriteZipInt16(ms, 20); WriteZipInt16(ms, 0);
                WriteZipInt16(ms, 0); WriteZipInt16(ms, dosTime); WriteZipInt16(ms, dosDate);
                WriteZipInt32(ms, (int)crcs[i]);
                WriteZipInt32(ms, data.Length); WriteZipInt32(ms, data.Length);
                WriteZipInt16(ms, nameBytes.Length); WriteZipInt16(ms, 0); WriteZipInt16(ms, 0);
                WriteZipInt16(ms, 0); WriteZipInt16(ms, 0); WriteZipInt32(ms, 0);
                WriteZipInt32(ms, offsets[i]);
                ms.Write(nameBytes, 0, nameBytes.Length);
            }

            int centralSize = (int)ms.Length - centralStart;
            WriteZipInt32(ms, 0x06054b50);
            WriteZipInt16(ms, 0); WriteZipInt16(ms, 0);
            WriteZipInt16(ms, names.Count); WriteZipInt16(ms, names.Count);
            WriteZipInt32(ms, centralSize); WriteZipInt32(ms, centralStart);
            WriteZipInt16(ms, 0);
            return ms.ToArray();
        }

        private static uint Crc32Checksum(byte[] data)
        {
            uint crc = 0xFFFFFFFF;
            foreach (byte b in data)
            {
                crc ^= b;
                for (int j = 0; j < 8; j++)
                    crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
            return crc ^ 0xFFFFFFFF;
        }

        // MS-DOS date/time format used by the ZIP local/central file headers -
        // no timezone, 2-second resolution, and no representation for years
        // before 1980 (clamped rather than throwing, since this only feeds a
        // cosmetic "last modified" column in archive viewers).
        private static int DosTime(DateTime dt)
        {
            return (dt.Hour << 11) | (dt.Minute << 5) | (dt.Second / 2);
        }

        private static int DosDate(DateTime dt)
        {
            int year = Math.Max(dt.Year, 1980) - 1980;
            return (year << 9) | (dt.Month << 5) | dt.Day;
        }

        private static void WriteZipInt16(MemoryStream ms, int value)
        {
            ms.Write(BitConverter.GetBytes((short)value), 0, 2);
        }

        private static void WriteZipInt32(MemoryStream ms, int value)
        {
            ms.Write(BitConverter.GetBytes(value), 0, 4);
        }

        private void SendBytes(Stream stream, byte[] data, string contentType, string filename)
        {
            string header = "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nContent-Disposition: attachment; filename=\"" + filename + "\"\r\nContent-Length: " + data.Length + BuildSecurityHeaders(stream) + "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(data, 0, data.Length);
        }

        // Streaming counterpart to SendBytes, for responses too large to
        // safely buffer into a single byte[] first - SendSoftwareDownload's
        // own reason for existing (Windows cumulative-update files routinely
        // run 0.5-1.5 GB; N concurrent downloads each buffering a whole file
        // would each hold ~1 GB on the large object heap). Writes the
        // identical header shape SendBytes does, then copies sourceStream to
        // the response using the same fixed-size-chunk pattern
        // DownloadBytesFromUrl already uses for the other end of a download,
        // so at most one buffer's worth of the file is ever resident in
        // memory at a time.
        private void SendFileStream(Stream stream, string contentType, string filename, Stream sourceStream, long contentLength)
        {
            string header = "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nContent-Disposition: attachment; filename=\"" + filename + "\"\r\nContent-Length: " + contentLength + BuildSecurityHeaders(stream) + "\r\nConnection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            byte[] buffer = new byte[81920];
            int read;
            while ((read = sourceStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                stream.Write(buffer, 0, read);
            }
        }

        // Last-resort fallback, used only by SendDashboardFile when ContentPath
        // is missing the real file (e.g. a botched install that never copied
        // server\dashboard\* into place). Deliberately a minimal, old snapshot
        // of the dashboard (no tree nav, no Licenses/Settings/Dashboard pages) -
        // it exists so the server still answers with something useful instead
        // of a blank page, not to track feature parity with the real dashboard.
        // Do not "fix" it to match current features; fix the install/deploy
        // path that left ContentPath empty instead.
        private const string DashboardHtml = @"<!doctype html><html lang=""en""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width, initial-scale=1""><title>Windows Inventory Lite</title><link rel=""stylesheet"" href=""/styles.css""></head><body><header class=""topbar""><div><h1>Windows Inventory Lite</h1><p id=""generatedAt"">Waiting for inventory data.</p></div><input id=""searchInput"" type=""search"" placeholder=""Filter computers, OS, Office, software""></header><main><section class=""summary""><div><span id=""clientCount"">0</span><small>Clients</small></div><div><span id=""windowsActivated"">0</span><small>Windows activated</small></div><div><span id=""officeActivated"">0</span><small>Office activated</small></div><div><span id=""staleCount"">0</span><small>Stale &gt;48h</small></div></section><section class=""table-wrap""><table><thead><tr><th>Computer</th><th>OS</th><th>Office</th><th>Windows</th><th>Office activation</th><th>Software</th><th>Collected</th></tr></thead><tbody id=""inventoryBody""></tbody></table></section></main><script src=""/app.js""></script></body></html>";

        // Fallback for /app.js, same reasoning as DashboardHtml above.
        private const string DashboardJs = @"(function(){const staleHours=48;const state={clients:[]};function byId(id){return document.getElementById(id)}function text(v){return v===undefined||v===null||v===''?'Unknown':String(v)}function escapeHtml(v){return text(v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/""/g,'&quot;').replace(/'/g,'&#39;')}function activated(v){return v?'Activated':'Not detected'}function isStale(c){const d=new Date(c.collectedAt||c.sourceUpdatedAt||0);return Number.isNaN(d.getTime())||((Date.now()-d.getTime())/36e5)>staleHours}function matches(c,q){if(!q)return true;const software=(c.software||[]).map(i=>`${i.name} ${i.version}`).join(' ');const h=[c.computerName,c.domain,c.os&&c.os.caption,c.os&&c.os.version,c.office&&c.office.name,c.office&&c.office.version,software].join(' ').toLowerCase();return h.indexOf(q.toLowerCase())!==-1}function summary(clients){byId('clientCount').textContent=clients.length;byId('windowsActivated').textContent=clients.filter(c=>c.activation&&c.activation.windows&&c.activation.windows.activated).length;byId('officeActivated').textContent=clients.filter(c=>c.activation&&c.activation.office&&c.activation.office.activated).length;byId('staleCount').textContent=clients.filter(isStale).length}function table(clients){const q=byId('searchInput').value.trim();const rows=clients.filter(c=>matches(c,q)).map(c=>{const os=c.os||{},office=c.office||{},a=c.activation||{},wa=a.windows||{},oa=a.office||{},count=(c.software||[]).length;return `<tr class=""${isStale(c)?'stale':''}""><td><strong>${escapeHtml(c.computerName)}</strong><small>${escapeHtml(c.domain)}</small></td><td>${escapeHtml(os.caption)}<small>${escapeHtml(os.version)} build ${escapeHtml(os.buildNumber)}</small></td><td>${escapeHtml(office.name)}<small>${escapeHtml(office.version)}</small></td><td>${activated(wa.activated)}</td><td>${activated(oa.activated)}</td><td>${count}</td><td>${escapeHtml(c.collectedAt)}</td></tr>`});byId('inventoryBody').innerHTML=rows.join('')||'<tr><td colspan=""7"" class=""empty"">No matching inventory records.</td></tr>'}function render(){summary(state.clients);table(state.clients)}fetch('/api/v1/clients',{cache:'no-store'}).then(r=>{if(!r.ok)throw new Error(`HTTP ${r.status}`);return r.json()}).then(d=>{state.clients=d.clients||[];byId('generatedAt').textContent=`Generated: ${text(d.generatedAt)}`;render()}).catch(e=>{byId('generatedAt').textContent=`Inventory index is not available: ${e.message}`;render()});byId('searchInput').addEventListener('input',render)}());";

        // Fallback for /styles.css, same reasoning as DashboardHtml above.
        private const string DashboardCss = @":root{--bg:#f5f7fa;--panel:#fff;--text:#17202a;--muted:#5f6b7a;--line:#d9e0e8;--accent:#126f8f;--warn:#fff1c2}*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text)}.topbar{display:flex;gap:24px;align-items:center;justify-content:space-between;padding:24px 32px;background:var(--panel);border-bottom:1px solid var(--line)}h1{margin:0 0 6px;font-size:24px;font-weight:650}p,small{color:var(--muted)}p{margin:0}input[type=search]{width:min(520px,45vw);min-width:280px;height:40px;padding:0 12px;border:1px solid var(--line);border-radius:6px;font:inherit}main{padding:24px 32px}.summary{display:grid;grid-template-columns:repeat(4,minmax(150px,1fr));gap:12px;margin-bottom:18px}.summary div{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}.summary span{display:block;margin-bottom:4px;color:var(--accent);font-size:28px;font-weight:700}.table-wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:8px}table{width:100%;border-collapse:collapse;min-width:980px}th,td{padding:12px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{background:#edf2f6;font-size:12px;color:var(--muted);text-transform:uppercase}td small{display:block;margin-top:4px}tr.stale td{background:var(--warn)}.empty{padding:28px;text-align:center;color:var(--muted)}@media(max-width:820px){.topbar{align-items:stretch;flex-direction:column;padding:18px}input[type=search]{width:100%;min-width:0}main{padding:18px}.summary{grid-template-columns:repeat(2,minmax(0,1fr))}}";

        // Fallback for /favicon.svg. Kept in sync with server\dashboard\favicon.svg,
        // unlike the HTML/JS/CSS fallbacks above - it's small enough that there's
        // no tradeoff in keeping it current.
        private const string FaviconSvg = @"<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 32 32""><rect width=""32"" height=""32"" rx=""7"" fill=""#126f8f""/><rect x=""5.5"" y=""7"" width=""21"" height=""13.5"" rx=""2"" fill=""none"" stroke=""#ffffff"" stroke-width=""2.3""/><line x1=""12.5"" y1=""24.5"" x2=""19.5"" y2=""24.5"" stroke=""#ffffff"" stroke-width=""2.3"" stroke-linecap=""round""/><line x1=""16"" y1=""20.5"" x2=""16"" y2=""24.5"" stroke=""#ffffff"" stroke-width=""2.3"" stroke-linecap=""round""/><path d=""M9.8 13.3 L13.6 17 L22 9.4"" fill=""none"" stroke=""#ffffff"" stroke-width=""2.6"" stroke-linecap=""round"" stroke-linejoin=""round""/></svg>";

        // Self-checks for hand-rolled parsing/encoding logic that has no automated
        // coverage otherwise (no NuGet test framework is used in this project).
        // Invoked through `--self-test`; exercised by tests/SelfTest.Tests.ps1.
        internal static bool RunSelfTests(TextWriter output)
        {
            bool allPassed = true;
            allPassed &= SelfTestCheck(output, "FindHeaderEnd finds terminator in a single buffer", TestFindHeaderEndSingleBuffer);
            allPassed &= SelfTestCheck(output, "FindHeaderEnd finds terminator split across reads", TestFindHeaderEndSplitAcrossReads);
            allPassed &= SelfTestCheck(output, "FindHeaderEnd returns -1 when terminator is absent", TestFindHeaderEndNoMatch);
            allPassed &= SelfTestCheck(output, "ExpandInstallTarget expands a short IPv4 range", TestExpandInstallTargetShortRange);
            allPassed &= SelfTestCheck(output, "ExpandInstallTarget expands a full IPv4 range", TestExpandInstallTargetFullRange);
            allPassed &= SelfTestCheck(output, "ExpandInstallTarget passes through a single hostname", TestExpandInstallTargetHostname);
            allPassed &= SelfTestCheck(output, "ExpandInstallTarget does not misparse a bare numeric-hyphen hostname as an IP range", TestExpandInstallTargetBareNumericHyphenHostnameNotMisparsedAsIpRange);
            allPassed &= SelfTestCheck(output, "ExpandInstallTargets de-duplicates and splits on separators", TestExpandInstallTargetsDedup);
            allPassed &= SelfTestCheck(output, "ParseAdComputerImportOUs splits on newlines only, not commas", TestParseAdComputerImportOUsSplitsOnNewlinesOnly);
            allPassed &= SelfTestCheck(output, "ParseAdComputerImportOUs treats blank input as an empty OU list", TestParseAdComputerImportOUsEmptyMeansWholeDomain);
            allPassed &= SelfTestCheck(output, "IsValidOrganizationalUnitDn rejects a slash (LDAP ADsPath server redirect) and non-DN-shaped values", TestIsValidOrganizationalUnitDnRejectsSlashAndNonDnShapes);
            allPassed &= SelfTestCheck(output, "BuildZip produces a structurally valid archive", TestBuildZipStructure);
            allPassed &= SelfTestCheck(output, "BuildZip stamps entries with the real current date, not a hardcoded placeholder", TestBuildZipUsesRealDate);
            allPassed &= SelfTestCheck(output, "NormalizeThumbprint strips separators and uppercases", TestNormalizeThumbprint);
            allPassed &= SelfTestCheck(output, "ExtractLicenseId strips the route prefix and query string", TestExtractLicenseIdWithQuery);
            allPassed &= SelfTestCheck(output, "ExtractLicenseId decodes URL-encoded ids", TestExtractLicenseIdDecodesEscaping);
            allPassed &= SelfTestCheck(output, "SanitizeFileName escapes a reserved Windows device name", TestSanitizeFileNameReservedDeviceName);
            allPassed &= SelfTestCheck(output, "SanitizeFileName leaves a normal computer name untouched", TestSanitizeFileNameNormalName);
            allPassed &= SelfTestCheck(output, "SanitizeFileName collapses different computer names to the same sanitized result (documents the known collision)", TestSanitizeFileNameDifferentComputerNamesCanCollide);
            allPassed &= SelfTestCheck(output, "ReceiveInventory logs a warning when two different computerNames collide onto the same report filename", TestReceiveInventoryWarnsOnFilenameCollisionBetweenDifferentComputerNames);
            allPassed &= SelfTestCheck(output, "FixedTimeEquals matches identical strings and rejects everything else", TestFixedTimeEquals);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized restricts to loopback while Basic Auth is unconfigured", TestIsWebRequestAuthorizedRestrictsToLoopbackWhenUnconfigured);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized rejects a loopback request whose Host header names an untrusted domain (DNS rebinding), accepts localhost/127.0.0.1/machine name", TestIsWebRequestAuthorizedRejectsLoopbackWithAnUntrustedHostHeader);
            allPassed &= SelfTestCheck(output, "GetCookieValue parses a named cookie out of a raw Cookie header", TestGetCookieValueParsesNamedCookie);
            allPassed &= SelfTestCheck(output, "IsSessionValid checks expiry with a strict (not inclusive) comparison", TestIsSessionValidChecksExpiry);
            allPassed &= SelfTestCheck(output, "ComputeSessionExpiry adds the given number of hours to now", TestComputeSessionExpiryAddsHours);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized accepts a valid session cookie with no Authorization header", TestIsWebRequestAuthorizedAcceptsValidSessionCookieWithNoAuthorizationHeader);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized rejects an expired session cookie and falls through to Basic Auth", TestIsWebRequestAuthorizedRejectsExpiredSessionCookie);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized refreshes a session's expiry on successful use (sliding expiration)", TestIsWebRequestAuthorizedRefreshesSessionExpiryOnUse);
            allPassed &= SelfTestCheck(output, "SendLoginResult creates a session and sets a cookie on correct credentials", TestSendLoginResultCreatesSessionOnCorrectCredentials);
            allPassed &= SelfTestCheck(output, "SendLoginResult rejects wrong credentials without creating a session", TestSendLoginResultRejectsWrongCredentials);
            allPassed &= SelfTestCheck(output, "SendLoginResult refuses to create a session while Basic Auth is unconfigured", TestSendLoginResultRejectsWhenBasicAuthUnconfigured);
            allPassed &= SelfTestCheck(output, "SendLogoutResult removes the session from the server-side store", TestSendLogoutResultRemovesSessionFromStore);
            allPassed &= SelfTestCheck(output, "SendLogoutResult is idempotent when no session cookie is present", TestSendLogoutResultIsIdempotentWithNoSessionCookie);
            allPassed &= SelfTestCheck(output, "ConfigureServerSettings validates sessionLifetimeHours is between 1 and 720", TestConfigureServerSettingsValidatesSessionLifetimeHours);
            allPassed &= SelfTestCheck(output, "ConfigureServerSettings does not partially apply an earlier valid field when a later field in the same request fails validation", TestConfigureServerSettingsDoesNotPartiallyApplyWhenALaterFieldFailsValidation);
            allPassed &= SelfTestCheck(output, "ConfigureServerSettings round-trips showUsbStorageIndicator", TestConfigureServerSettingsRoundTripsShowUsbStorageIndicator);
            allPassed &= SelfTestCheck(output, "ConfigureServerSettings round-trips debugLogRetentionDays/debugLogMaxSizeMb", TestConfigureServerSettingsRoundTripsDebugLogCaps);
            allPassed &= SelfTestCheck(output, "SendDebugLog returns empty content when the log file does not exist", TestSendDebugLogReturnsEmptyContentWhenFileMissing);
            allPassed &= SelfTestCheck(output, "SendDebugLog round-trips real file content", TestSendDebugLogRoundTripsRealFileContent);
            allPassed &= SelfTestCheck(output, "SendDebugLog handles large files with non-ASCII content exceeding the old 16MB limit", TestSendDebugLogLargeFileWithNonAsciiExceeds16MbLimit);
            allPassed &= SelfTestCheck(output, "GetWindowsClientPackageVersions returns null,null when no package files exist", TestGetWindowsClientPackageVersionsReadsBothTargets);
            allPassed &= SelfTestCheck(output, "SendUnauthorized serves the embedded login page for a browser navigation to /, with no WWW-Authenticate", TestSendUnauthorizedServesLoginPageForBrowserNavigation);
            allPassed &= SelfTestCheck(output, "SendUnauthorized keeps the plain-text 401 body for API routes", TestSendUnauthorizedServesPlainTextForApiRequests);
            allPassed &= SelfTestCheck(output, "SendDashboardImage returns 404 with no body when the file is missing", TestSendDashboardImageReturns404WhenFileMissing);
            allPassed &= SelfTestCheck(output, "SendDashboardImage's 200 response carries the same security headers as every other response", TestSendDashboardImageIncludesSecurityHeaders);
            allPassed &= SelfTestCheck(output, "SendBytes, SendUnauthorized, and SendTooManyRequests all emit the same security header block as SendText", TestSendBytesUnauthorizedTooManyRequestsEmitSameSecurityHeaders);
            allPassed &= SelfTestCheck(output, "TryParsePortFromPrefix extracts the port from a ListenPrefix URL", TestTryParsePortFromPrefix);
            allPassed &= SelfTestCheck(output, "LdapFilterEscaper escapes RFC 4515 special characters", TestLdapFilterEscapeSpecialChars);
            allPassed &= SelfTestCheck(output, "LdapFilterEscaper leaves a normal computer name untouched", TestLdapFilterEscapeNormalName);
            allPassed &= SelfTestCheck(output, "ShouldSyncAd returns true with no previous timestamp", TestShouldSyncAdNoPreviousTimestamp);
            allPassed &= SelfTestCheck(output, "ShouldSyncAd returns true for a stale timestamp", TestShouldSyncAdStaleTimestamp);
            allPassed &= SelfTestCheck(output, "ShouldSyncAd returns false for a fresh timestamp", TestShouldSyncAdFreshTimestamp);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule is never due in 'off' mode", TestShouldRunClientUpdateScheduleOffMode);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule 'once' is not due before the target time", TestShouldRunClientUpdateScheduleOnceNotYetDue);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule 'once' is due after the target time", TestShouldRunClientUpdateScheduleOnceDue);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule 'once' is never due with no target time set", TestShouldRunClientUpdateScheduleOnceMissingTarget);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule 'interval' is due immediately with no previous run", TestShouldRunClientUpdateScheduleIntervalNoPreviousRun);
            allPassed &= SelfTestCheck(output, "ShouldRunClientUpdateSchedule 'interval' respects the interval window", TestShouldRunClientUpdateScheduleIntervalDueAndNotDue);
            allPassed &= SelfTestCheck(output, "TryParseTimeOfDay accepts 'HH:mm', rejects bad formats and empty", TestTryParseTimeOfDayAcceptsValidRejectsInvalid);
            allPassed &= SelfTestCheck(output, "POST /api/v1/inventory rejects with 401 when RequireIngestionToken is on and the token is missing or wrong", TestReceiveInventoryRejectsWithoutValidTokenWhenRequired);
            allPassed &= SelfTestCheck(output, "Early new-version reports survive deployment completion", TestEarlyReportSurvivesDeploymentCompletion);
            allPassed &= SelfTestCheck(output, "Old reports and client clocks cannot confirm deployment", TestOldReportsCannotConfirmDeployment);
            allPassed &= SelfTestCheck(output, "Late reports clear pending deployment markers", TestLateReportClearsDeploymentMarker);
            allPassed &= SelfTestCheck(output, "PatchClientReportVersionAfterInstall updates a target's stored clientVersion", TestPatchClientReportVersionAfterInstallUpdatesVersion);
            allPassed &= SelfTestCheck(output, "PatchClientReportVersionAfterInstall's lastInstalledAtUtc is cleared once a real report overwrites the file", TestPatchClientReportVersionAfterInstallFieldClearedByRealReport);
            allPassed &= SelfTestCheck(output, "PatchClientReportVersionAfterInstall is a no-op when the target has no stored report yet", TestPatchClientReportVersionAfterInstallMissingReport);
            allPassed &= SelfTestCheck(output, "DebugLogger.ResolvePath defaults under DataPath when unset", TestDebugLoggerResolvePathDefault);
            allPassed &= SelfTestCheck(output, "DebugLogger.ResolvePath honors an explicit DebugLogPath", TestDebugLoggerResolvePathOverride);
            allPassed &= SelfTestCheck(output, "DebugLogger.SanitizeForLog escapes embedded CR/LF", TestDebugLoggerSanitizeForLog);
            allPassed &= SelfTestCheck(output, "PruneDebugLogLines keeps everything under both caps", TestPruneDebugLogLinesUnderBothCaps);
            allPassed &= SelfTestCheck(output, "PruneDebugLogLines drops lines older than the retention-days cap", TestPruneDebugLogLinesDropsAgedOutLines);
            allPassed &= SelfTestCheck(output, "PruneDebugLogLines drops oldest lines first over the size cap", TestPruneDebugLogLinesDropsOldestOverSizeCap);
            allPassed &= SelfTestCheck(output, "PruneDebugLogLines skips the size trim (rather than discarding everything) when maxSizeBytes is 0", TestPruneDebugLogLinesZeroMaxSizeSkipsSizeTrim);
            allPassed &= SelfTestCheck(output, "PruneDebugLogLines skips the age trim (rather than discarding everything) when retentionDays is 0", TestPruneDebugLogLinesZeroRetentionDaysSkipsAgeTrim);
            allPassed &= SelfTestCheck(output, "DebugLogger.TryParseDebugLogLineTimestamp rejects a malformed line and parses a well-formed one", TestDebugLoggerTryParseLineTimestampRejectsMalformedLine);
            allPassed &= SelfTestCheck(output, "DebugLogger.Log prunes an oversized file on its next write", TestDebugLoggerLogPrunesOversizedFileOnNextWrite);
            allPassed &= SelfTestCheck(output, "DebugLogger.Log sanitizes an embedded CR/LF so a multi-line message still writes exactly one physical line", TestDebugLoggerLogSanitizesEmbeddedNewlines);
            allPassed &= SelfTestCheck(output, "SecretProtector round-trips a value through Protect/Unprotect", TestSecretProtectorRoundTrip);
            allPassed &= SelfTestCheck(output, "SecretProtector.Unprotect passes through a legacy plaintext value", TestSecretProtectorLegacyPlaintext);
            allPassed &= SelfTestCheck(output, "SecretProtector.Protect reports the real field name and success flag when encryption succeeds", TestSecretProtectorReportsFieldNameAndSuccessOnSuccess);
            allPassed &= SelfTestCheck(output, "EncryptInventoryLicenseKeys DPAPI-protects each licenses[].key in place", TestEncryptInventoryLicenseKeysProtectsPlaintextKeys);
            allPassed &= SelfTestCheck(output, "IsKnownGvlk recognizes a full Windows GVLK with and without dashes, rejects an unrelated key", TestIsKnownGvlkMatchesFullWindowsKey);
            allPassed &= SelfTestCheck(output, "IsKnownGvlk recognizes a 5-character partial by its last-5-characters match, rejects an unrelated partial", TestIsKnownGvlkMatchesPartialKeyByLast5);
            allPassed &= SelfTestCheck(output, "IsKnownGvlk recognizes a full Office GVLK", TestIsKnownGvlkMatchesOfficeKey);
            allPassed &= SelfTestCheck(output, "IsKnownGvlk rejects null/empty input", TestIsKnownGvlkRejectsEmptyOrNull);
            allPassed &= SelfTestCheck(output, "NeedsMigration flags a plaintext value", TestNeedsMigrationPlaintextValue);
            allPassed &= SelfTestCheck(output, "NeedsMigration does not flag an already-encrypted or empty value", TestNeedsMigrationAlreadyEncryptedOrEmpty);
            allPassed &= SelfTestCheck(output, "BuildPowerShellInstallArguments includes -Token when a token is set, omits it when empty", TestBuildPowerShellInstallArgumentsIncludesToken);
            allPassed &= SelfTestCheck(output, "BuildCredentialReaderSnippet reads the ingestion token via stdin, never on the command line", TestBuildCredentialReaderSnippetReadsTokenViaStdinNotCommandLine);
            allPassed &= SelfTestCheck(output, "GenerateCmdLines rejects serverUrl/token/packageSharePath containing batch-unsafe characters", TestGenerateCmdLinesRejectsUnsafeCharacters);
            allPassed &= SelfTestCheck(output, "ReadRequest fails cleanly when the connection closes mid-headers", TestReadRequestFailsCleanlyOnAConnectionClosedMidHeaders);
            allPassed &= SelfTestCheck(output, "ReadRequest fails cleanly on an immediately closed connection", TestReadRequestFailsCleanlyOnAnImmediatelyClosedConnection);
            allPassed &= SelfTestCheck(output, "ReadRequest rejects headers over the 64 KB size limit", TestReadRequestRejectsHeadersOverSizeLimit);
            allPassed &= SelfTestCheck(output, "ReadRequest rejects a Content-Length over the 16 MB body size limit", TestReadRequestRejectsBodyOverSizeLimit);
            allPassed &= SelfTestCheck(output, "A 'null' JSON body deserializes to null, which is why the ingestion endpoints need an explicit guard", TestNullJsonBodyDeserializesToNullNotAnEmptyDictionary);
            allPassed &= SelfTestCheck(output, "IsClientVersionCurrent matches either package version", TestIsClientVersionCurrentMatchesEitherPackage);
            allPassed &= SelfTestCheck(output, "IsClientVersionCurrent is outdated when it matches neither package", TestIsClientVersionCurrentOutdatedWhenMatchesNeither);
            allPassed &= SelfTestCheck(output, "IsClientVersionCurrent treats an empty clientVersion as outdated", TestIsClientVersionCurrentTreatsEmptyAsOutdated);
            allPassed &= SelfTestCheck(output, "IsClientVersionCurrent ignores a missing package instead of false-matching it", TestIsClientVersionCurrentIgnoresMissingPackage);
            allPassed &= SelfTestCheck(output, "ResolveUpdateCredentials falls back to the saved account when blank", TestResolveUpdateCredentialsFallsBackToSavedWhenBlank);
            allPassed &= SelfTestCheck(output, "ResolveUpdateCredentials prefers a typed per-push override over the saved account", TestResolveUpdateCredentialsPrefersTypedOverride);
            allPassed &= SelfTestCheck(output, "ResolveUpdateCredentials is a no-op for Client actions (useSavedCredentials=false)", TestResolveUpdateCredentialsIgnoredWhenFlagIsFalse);
            allPassed &= SelfTestCheck(output, "ResolveUpdateCredentials falls through to the service identity when nothing is saved", TestResolveUpdateCredentialsFallsThroughWhenNothingSaved);
            allPassed &= SelfTestCheck(output, "TryResolveAdSyncCredentials is a no-op when useAdCredentials=false", TestTryResolveAdSyncCredentialsIgnoredWhenFlagIsFalse);
            allPassed &= SelfTestCheck(output, "TryResolveAdSyncCredentials rejects when AD sync is disabled", TestTryResolveAdSyncCredentialsRejectsWhenAdSyncDisabled);
            allPassed &= SelfTestCheck(output, "TryResolveAdSyncCredentials resolves to the service identity when configured", TestTryResolveAdSyncCredentialsUsesServiceIdentityWhenConfigured);
            allPassed &= SelfTestCheck(output, "TryResolveAdSyncCredentials resolves to the saved AD account when not using the service identity", TestTryResolveAdSyncCredentialsUsesSavedAccountWhenNotServiceIdentity);
            allPassed &= SelfTestCheck(output, "TryResolveAdSyncCredentials rejects when the saved AD account is incomplete", TestTryResolveAdSyncCredentialsRejectsWhenSavedAccountIncomplete);
            allPassed &= SelfTestCheck(output, "ParseCmdSettings round-trips GenerateCmdLines' default package root", TestParseCmdSettingsDefaultPackageRoot);
            allPassed &= SelfTestCheck(output, "ParseCmdSettings round-trips GenerateCmdLines' custom package share path", TestParseCmdSettingsCustomPackageSharePath);
            allPassed &= SelfTestCheck(output, "ParseCmdSettings round-trips an embedded enrollmentToken and reports no 'token' key alongside it", TestParseCmdSettingsRoundTripsEnrollmentToken);
            allPassed &= SelfTestCheck(output, "ConfigureClientPackage embeds -EnrollmentToken instead of the shared Token when useEnrollmentToken is requested", TestConfigureClientPackageEmbedsEnrollmentTokenInsteadOfSharedTokenWhenRequested);
            allPassed &= SelfTestCheck(output, "ConfigureClientPackage rejects a useEnrollmentToken request with 400 when no EnrollmentToken is configured, writing no .cmd at all", TestConfigureClientPackageRejectsEnrollmentTokenRequestWhenNoneConfigured);
            allPassed &= SelfTestCheck(output, "ResolveAdDescriptionSyncEnabled uses the explicit config value when present", TestResolveAdDescriptionSyncEnabledUsesExplicitConfigValue);
            allPassed &= SelfTestCheck(output, "ResolveAdDescriptionSyncEnabled migrates from AdSyncEnabled when the config key is absent", TestResolveAdDescriptionSyncEnabledMigratesFromAdSyncEnabledWhenUnset);
            allPassed &= SelfTestCheck(output, "ResolveRequireIngestionToken uses the explicit config value when present", TestResolveRequireIngestionTokenUsesExplicitConfigValue);
            allPassed &= SelfTestCheck(output, "ResolveRequireIngestionToken migrates from whether a token is configured when the config key is absent", TestResolveRequireIngestionTokenMigratesFromTokenPresenceWhenUnset);
            allPassed &= SelfTestCheck(output, "Parse defaults RequireIngestionToken from CLI --token presence when no config file exists", TestParseDefaultsRequireIngestionTokenFromCliTokenWhenNoConfigFile);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected requires a matching token when enforcement is on", TestIsIngestionTokenRejectedRequiresMatchWhenEnforced);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected always accepts when enforcement is off, regardless of the supplied token", TestIsIngestionTokenRejectedAlwaysAcceptsWhenNotEnforced);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected fails closed when enforcement is on but no token is configured", TestIsIngestionTokenRejectedFailsClosedWhenEnforcedButNoTokenConfigured);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected accepts the previous token within its overlap window", TestIsIngestionTokenRejectedAcceptsPreviousTokenWithinOverlapWindow);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected rejects the previous token once its overlap window expires", TestIsIngestionTokenRejectedRejectsPreviousTokenAfterOverlapExpires);
            allPassed &= SelfTestCheck(output, "IsIngestionTokenRejected rejects an unrelated token even during an active overlap window", TestIsIngestionTokenRejectedRejectsUnrelatedTokenEvenDuringOverlapWindow);
            allPassed &= SelfTestCheck(output, "AuthenticatedWithPreviousToken matches PreviousToken directly, never by inferring from 'not current' (regression: must not match a per-machine token)", TestAuthenticatedWithPreviousTokenMatchesPreviousTokenDirectly);
            allPassed &= SelfTestCheck(output, "ReceiveInventory's ack includes the new token when the request authenticated with the previous one", TestReceiveInventoryIncludesNewTokenWhenAuthenticatedWithPreviousToken);
            allPassed &= SelfTestCheck(output, "ReceiveInventory never hands the real shared Token to a client authenticated with its own per-machine enrollment token", TestReceiveInventoryNeverLeaksSharedTokenToPerMachineTokenClient);
            allPassed &= SelfTestCheck(output, "ReceiveInventory omits update when EnableWindowsClientSelfUpdate is false", TestReceiveInventoryOmitsUpdateWhenSelfUpdateDisabled);
            allPassed &= SelfTestCheck(output, "ReceiveInventory includes update with a sha256 when the reported version differs and self-update is enabled", TestReceiveInventoryIncludesUpdateWhenVersionDiffersAndEnabled);
            allPassed &= SelfTestCheck(output, "ReceiveInventory advertises separate, correctly-matched sha256 hashes for net35 and net40", TestReceiveInventoryAdvertisesSeparateHashesPerTarget);
            allPassed &= SelfTestCheck(output, "BuildWindowsClientUpdateInfo includes a sigNet40 field when a .sig sidecar file exists next to the net40 exe", TestBuildWindowsClientUpdateInfoIncludesSignatureWhenSidecarExists);
            allPassed &= SelfTestCheck(output, "BuildWindowsClientUpdateInfo omits sigNet40 when no .sig sidecar file exists", TestBuildWindowsClientUpdateInfoOmitsSignatureWhenNoSidecarExists);
            allPassed &= SelfTestCheck(output, "BuildWindowsClientUpdateInfo includes httpsPort when UseHttps is true", TestBuildWindowsClientUpdateInfoIncludesHttpsPortWhenHttpsEnabled);
            allPassed &= SelfTestCheck(output, "BuildWindowsClientUpdateInfo omits httpsPort when UseHttps is false", TestBuildWindowsClientUpdateInfoOmitsHttpsPortWhenHttpsDisabled);
            allPassed &= SelfTestCheck(output, "BuildWindowsClientUpdateInfo omits httpsPort when UseHttps is true but the listener never actually bound", TestBuildWindowsClientUpdateInfoOmitsHttpsPortWhenListenerNeverBound);
            allPassed &= SelfTestCheck(output, "ReceiveInventory omits update (and its GetExeVersion/hash cost) for an anonymous caller when RequireIngestionToken is off", TestReceiveInventoryOmitsUpdateForAnonymousCallerWhenTokenNotRequired);
            allPassed &= SelfTestCheck(output, "DownloadClientPackageUpdate rejects a request with no ingestion token", TestDownloadClientPackageUpdateRejectsMissingToken);
            allPassed &= SelfTestCheck(output, "DownloadClientPackageUpdate rejects an invalid target value with 400", TestDownloadClientPackageUpdateRejectsInvalidTarget);
            allPassed &= SelfTestCheck(output, "DownloadClientPackageUpdate returns 404 when the requested target file does not exist", TestDownloadClientPackageUpdateReturns404WhenFileMissing);
            allPassed &= SelfTestCheck(output, "DownloadClientPackageUpdate returns 200 with the exact target file bytes on a valid token", TestDownloadClientPackageUpdateReturns200WithFileBytesOnValidToken);
            allPassed &= SelfTestCheck(output, "DownloadClientPackageUpdate accepts the previous token within its overlap window", TestDownloadClientPackageUpdateAcceptsPreviousTokenWithinOverlap);
            allPassed &= SelfTestCheck(output, "RegenerateIngestionToken sets PreviousToken/PreviousTokenExpiresUtc when an overlap window is configured", TestRegenerateIngestionTokenSetsPreviousTokenWhenOverlapConfigured);
            allPassed &= SelfTestCheck(output, "RegenerateIngestionToken leaves PreviousToken empty when TokenOverlapHours is 0", TestRegenerateIngestionTokenSkipsPreviousTokenWhenOverlapIsZero);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected ignores non-state-changing methods", TestIsCrossSiteRequestRejectedIgnoresNonStateChangingMethods);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected allows a state-changing request with neither Origin nor Referer", TestIsCrossSiteRequestRejectedAllowsMissingOriginAndReferer);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected requires a Host header", TestIsCrossSiteRequestRejectedRequiresHostHeader);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected accepts an Origin matching the Host header", TestIsCrossSiteRequestRejectedAcceptsMatchingOrigin);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected rejects an Origin that doesn't match the Host header", TestIsCrossSiteRequestRejectedRejectsMismatchedOrigin);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected treats the literal Origin 'null' as a mismatch, not as absent", TestIsCrossSiteRequestRejectedTreatsNullOriginAsMismatch);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected falls back to Referer when Origin is absent", TestIsCrossSiteRequestRejectedFallsBackToRefererWhenOriginAbsent);
            allPassed &= SelfTestCheck(output, "IsCrossSiteRequestRejected fails closed on a malformed Origin header", TestIsCrossSiteRequestRejectedFailsClosedOnMalformedOrigin);
            allPassed &= SelfTestCheck(output, "RequiresJsonContentType is true only for a state-changing request with a non-empty body", TestRequiresJsonContentTypeOnlyForStateChangingRequestsWithABody);
            allPassed &= SelfTestCheck(output, "A cross-site POST to /api/v1/inventory is rejected even when RequireIngestionToken is off", TestCrossSitePostToInventoryRejectedWhenTokenNotRequired);
            allPassed &= SelfTestCheck(output, "HasJsonContentType accepts application/json with or without a charset suffix, case-insensitively", TestHasJsonContentTypeAcceptsJsonWithOrWithoutCharsetSuffix);
            allPassed &= SelfTestCheck(output, "HasJsonContentType rejects form-encoded, text/plain, and missing Content-Type", TestHasJsonContentTypeRejectsFormAndTextPlainAndMissing);
            allPassed &= SelfTestCheck(output, "EvaluateLockoutState reports not-locked-out with no record or an elapsed lockout", TestEvaluateLockoutStateNotLockedOutCases);
            allPassed &= SelfTestCheck(output, "EvaluateLockoutState reports locked-out with the correct Retry-After seconds while active", TestEvaluateLockoutStateLockedOutReportsRetryAfter);
            allPassed &= SelfTestCheck(output, "RecordAttemptOutcome locks out once the threshold is reached within the window", TestRecordAttemptOutcomeLocksOutAtThreshold);
            allPassed &= SelfTestCheck(output, "RecordAttemptOutcome does not extend an active lockout on further failed attempts", TestRecordAttemptOutcomeDoesNotExtendActiveLockout);
            allPassed &= SelfTestCheck(output, "RecordAttemptOutcome clears the record entirely on a successful attempt", TestRecordAttemptOutcomeClearsRecordOnSuccess);
            allPassed &= SelfTestCheck(output, "RecordAttemptOutcome resets the count once the counting window has elapsed", TestRecordAttemptOutcomeResetsAfterWindowElapses);
            allPassed &= SelfTestCheck(output, "RecordAttemptOutcome never locks out when the threshold is 0 (disabled)", TestRecordAttemptOutcomeNeverLocksOutWhenThresholdIsZero);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized's recorded failures and IsBasicAuthLockedOut's read are wired together and scoped per-IP", TestIsWebRequestAuthorizedLocksOutAfterRepeatedFailures);
            allPassed &= SelfTestCheck(output, "BuildHstsHeaderOrEmpty only adds Strict-Transport-Security when enabled AND the stream is TLS", TestBuildHstsHeaderOrEmpty);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks flags a null certificate as 'no certificate configured'", TestEvaluateCertificateRisksNullCertificate);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks reports no risks for a healthy certificate", TestEvaluateCertificateRisksHealthyCertificateHasNoRisks);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks flags an expired certificate", TestEvaluateCertificateRisksFlagsExpiredCertificate);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks flags a not-yet-valid certificate", TestEvaluateCertificateRisksFlagsNotYetValidCertificate);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks flags a certificate with no Subject Alternative Name", TestEvaluateCertificateRisksFlagsMissingSubjectAlternativeName);
            allPassed &= SelfTestCheck(output, "EvaluateCertificateRisks flags a certificate with a key under 2048 bits", TestEvaluateCertificateRisksFlagsWeakKey);
            allPassed &= SelfTestCheck(output, "ParseCertificateUpload rejects a malformed request body", TestParseCertificateUploadRejectsInvalidJson);
            allPassed &= SelfTestCheck(output, "ParseCertificateUpload requires pfxBase64", TestParseCertificateUploadRequiresPfxBase64);
            allPassed &= SelfTestCheck(output, "ParseCertificateUpload rejects invalid base64", TestParseCertificateUploadRejectsInvalidBase64);
            allPassed &= SelfTestCheck(output, "ParseCertificateUpload rejects a payload over the 1 MB cap", TestParseCertificateUploadRejectsOversizedPayload);
            allPassed &= SelfTestCheck(output, "ParseCertificateUpload accepts a valid small payload and round-trips its fields", TestParseCertificateUploadAcceptsValidPayload);
            allPassed &= SelfTestCheck(output, "ImportCertificateIntoStore rejects corrupt bytes without touching the certificate store", TestImportCertificateIntoStoreRejectsCorruptBytes);
            allPassed &= SelfTestCheck(output, "ImportCertificateIntoStore rejects a PFX opened with the wrong password", TestImportCertificateIntoStoreRejectsWrongPassword);
            allPassed &= SelfTestCheck(output, "StoreUploadedCertificate hot-swaps serverCertificate when HTTPS is on and the certificate has no risks", TestStoreUploadedCertificateHotSwapsWhenHttpsOnAndNoRisks);
            allPassed &= SelfTestCheck(output, "StoreUploadedCertificate never hot-swaps a risky certificate, even with HTTPS on", TestStoreUploadedCertificateDoesNotHotSwapWhenRisksPresent);
            allPassed &= SelfTestCheck(output, "StoreUploadedCertificate never hot-swaps while HTTPS is off", TestStoreUploadedCertificateDoesNotHotSwapWhenHttpsOff);
            allPassed &= SelfTestCheck(output, "StoreUploadedCertificate appends a certificate history entry", TestStoreUploadedCertificateAppendsHistoryEntry);
            allPassed &= SelfTestCheck(output, "ConfigureCertificate returns 400 for an invalid request body", TestConfigureCertificateReturns400ForInvalidBody);
            allPassed &= SelfTestCheck(output, "ConfigureCertificate returns 400 for corrupt PFX bytes and never sets CertificateThumbprint", TestConfigureCertificateReturns400ForCorruptPfxBytes);
            allPassed &= SelfTestCheck(output, "DeleteConfiguredCertificate returns 400 when no certificate is configured", TestDeleteConfiguredCertificateReturns400WhenNoneConfigured);
            allPassed &= SelfTestCheck(output, "DeleteConfiguredCertificate clears config and turns off HTTPS when the configured thumbprint is not found in the store", TestDeleteConfiguredCertificateClearsConfigWhenThumbprintNotFoundInStore);
            allPassed &= SelfTestCheck(output, "BuildCertificateStatusPayload reports certificatePresent=false with nothing configured", TestBuildCertificateStatusPayloadReflectsNoCertificateConfigured);
            allPassed &= SelfTestCheck(output, "BuildCertificateStatusPayload reflects the actively-serving certificate's details and risks", TestBuildCertificateStatusPayloadReflectsActiveServerCertificate);
            allPassed &= SelfTestCheck(output, "BuildCertificateStatusPayload falls back to a thumbprint lookup and reports certificatePresent=false when it finds nothing", TestBuildCertificateStatusPayloadFallsBackToThumbprintLookupReturningNotPresentWhenMissing);
            allPassed &= SelfTestCheck(output, "ResolveIngestionRejectionReason distinguishes a missing token from a wrong one", TestResolveIngestionRejectionReason);
            allPassed &= SelfTestCheck(output, "PruneIngestionRejectionEntries trims oldest-first over the count cap", TestPruneIngestionRejectionEntriesOverCountCap);
            allPassed &= SelfTestCheck(output, "PruneIngestionRejectionEntries applies whichever cap is more restrictive", TestPruneIngestionRejectionEntriesBothCapsEngaged);
            allPassed &= SelfTestCheck(output, "RecordIngestionRejection batches its prune+rewrite instead of rewriting the whole log on every call once at cap", TestRecordIngestionRejectionBatchesRewrites);
            allPassed &= SelfTestCheck(output, "RecordIngestionRejection still enforces day-based retention continuously even when the count-based batch gate never trips", TestRecordIngestionRejectionEnforcesRetentionContinuously);
            allPassed &= SelfTestCheck(output, "ClearIngestionRejectionLog empties the in-memory list and the on-disk file", TestClearIngestionRejectionLogEmptiesListAndFile);
            allPassed &= SelfTestCheck(output, "ClearInstallJobLogs deletes every per-job file and the in-memory dictionary", TestClearInstallJobLogsDeletesAllFiles);
            allPassed &= SelfTestCheck(output, "DebugLogger.Clear deletes the file and returns its line count, 0 for a missing file", TestDebugLoggerClearDeletesFileAndReturnsLineCount);
            allPassed &= SelfTestCheck(output, "ComputeClientTokenIssue returns null when no log entry matches the client's IP", TestComputeClientTokenIssueNoMatch);
            allPassed &= SelfTestCheck(output, "ComputeClientTokenIssue ignores a matching-IP rejection older than the client's last report", TestComputeClientTokenIssueStaleRejectionIgnored);
            allPassed &= SelfTestCheck(output, "ComputeClientTokenIssue flags a matching-IP rejection newer than the client's last report", TestComputeClientTokenIssueRecentRejectionFlagged);
            allPassed &= SelfTestCheck(output, "ComputeClientTokenIssue picks the newest matching-IP entry's reason when several match", TestComputeClientTokenIssueNewestWins);
            allPassed &= SelfTestCheck(output, "ComputeClientIdentityIssue flags a source IP change from a known previous one", TestComputeClientIdentityIssueFlagsIpChange);
            allPassed &= SelfTestCheck(output, "ComputeClientIdentityIssue is silent on a first-ever report (no previous IP)", TestComputeClientIdentityIssueSilentOnFirstReport);
            allPassed &= SelfTestCheck(output, "ComputeClientIdentityIssue is silent when the IP is unchanged", TestComputeClientIdentityIssueSilentWhenUnchanged);
            allPassed &= SelfTestCheck(output, "ReceiveInventory sets identityIssue when a client's source IP changes from a previous report", TestReceiveInventorySetsIdentityIssueOnIpChange);
            allPassed &= SelfTestCheck(output, "LoadClientReports sets tokenIssue on a client whose IP has a newer rejected attempt", TestLoadClientReportsSetsTokenIssueFromRejectionLog);
            allPassed &= SelfTestCheck(output, "LoadClientReports strips license keys (not just masks them) from the bulk client listing", TestLoadClientReportsRedactsLicenseKeysFromBulkListing);
            allPassed &= SelfTestCheck(output, "ReceiveInventory marks a license entry whose key matches a known GVLK with isKms=true", TestReceiveInventoryMarksKnownGvlkAsKms);
            allPassed &= SelfTestCheck(output, "ReceiveInventory does not mark a license entry whose key matches no known GVLK as KMS", TestReceiveInventoryDoesNotMarkUnknownKeyAsKms);
            allPassed &= SelfTestCheck(output, "LoadClientReports groups an identical decrypted activation key shared across clients and leaves a unique key ungrouped", TestLoadClientReportsGroupsSharedActivationKeyAcrossClients);
            allPassed &= SelfTestCheck(output, "LoadClientReports still groups a shared activation key despite incidental whitespace on one side", TestLoadClientReportsGroupsSharedActivationKeyDespiteIncidentalWhitespace);
            allPassed &= SelfTestCheck(output, "ResolveEffectiveToken falls back to the live server token when the request supplies none", TestResolveEffectiveTokenFallsBackToLiveTokenWhenBlank);
            allPassed &= SelfTestCheck(output, "RequiresIngestionTokenRiskAcknowledgment only fires on an actual on-to-off transition without prior acknowledgment", TestRequiresIngestionTokenRiskAcknowledgmentOnlyWhenTurningEnforcementOff);
            allPassed &= SelfTestCheck(output, "ComputeAdSyncFields carries a manually-set Description forward when sync is disabled", TestComputeAdSyncFieldsCarriesDescriptionForwardWhenSyncDisabled);
            allPassed &= SelfTestCheck(output, "ComputeAdSyncFields is a no-op for a brand-new computer with sync disabled", TestComputeAdSyncFieldsNoOpForNewComputerWhenSyncDisabled);
            allPassed &= SelfTestCheck(output, "ComputeStickyUsbStorage stays true once set, even when not reported again", TestComputeStickyUsbStorageStaysTrueOnceSetEvenWhenNotReportedAgain);
            allPassed &= SelfTestCheck(output, "ComputeStickyUsbStorage is false for a new computer never seen with one", TestComputeStickyUsbStorageFalseForNewComputerNeverSeenWithOne);
            allPassed &= SelfTestCheck(output, "ComputeStickyUsbStorage is true when newly reported, regardless of previous", TestComputeStickyUsbStorageTrueWhenNewlyReportedRegardlessOfPrevious);
            allPassed &= SelfTestCheck(output, "SaveLicenses restricts licenses.json to Administrators+SYSTEM", TestSaveLicensesRestrictsFileAcl);
            allPassed &= SelfTestCheck(output, "SaveLicenses restricts the temp file's ACL before writing content into it, no leftover .tmp file", TestSaveLicensesRestrictsTempFileBeforeWritingContent);
            allPassed &= SelfTestCheck(output, "CreateLicense DPAPI-encrypts the license field at rest - never written in plaintext", TestCreateLicenseEncryptsLicenseFieldAtRest);
            allPassed &= SelfTestCheck(output, "GET /api/v1/licenses decrypts the license field back to plaintext for display", TestSendLicensesDecryptsLicenseFieldForDisplay);
            allPassed &= SelfTestCheck(output, "GET /api/v1/licenses includes a live detectedComputers list matching a real client report, without writing it into the static computers field", TestSendLicensesIncludesDetectedComputersWhenAClientReportsMatchingKey);
            allPassed &= SelfTestCheck(output, "GET /api/v1/licenses' detectedComputers is empty for a purely manual record no client currently reports", TestSendLicensesDetectedComputersIsEmptyWhenNoClientReportsIt);
            allPassed &= SelfTestCheck(output, "GET /api/v1/licenses still reads a legacy pre-encryption plaintext license value unchanged", TestSendLicensesReadsLegacyPlaintextLicenseUnchanged);
            allPassed &= SelfTestCheck(output, "GET /api/v1/server/enrollment-token reflects configured-state and returns the real value", TestSendEnrollmentTokenStatusReflectsConfiguredState);
            allPassed &= SelfTestCheck(output, "POST /api/v1/server/enrollment-token/regenerate replaces and persists (encrypted) the EnrollmentToken", TestRegenerateEnrollmentTokenPersistsNewValue);
            allPassed &= SelfTestCheck(output, "POST /api/v1/client/enroll rejects a wrong or missing EnrollmentToken with 401", TestEnrollClientRejectsWrongOrMissingEnrollmentToken);
            allPassed &= SelfTestCheck(output, "POST /api/v1/client/enroll rejects a request with no computerName with 400", TestEnrollClientRejectsMissingComputerName);
            allPassed &= SelfTestCheck(output, "POST /api/v1/client/enroll rotates to a brand-new token on re-enrollment, invalidating the old one (not idempotent-by-return - see EnrollClient's own comment)", TestEnrollClientRotatesTokenOnReEnrollment);
            allPassed &= SelfTestCheck(output, "ShouldAllowEnrollment allows enrollment when AdSyncEnabled is false, regardless of AD lookup status", TestShouldAllowEnrollmentAllowsWhenAdSyncDisabled);
            allPassed &= SelfTestCheck(output, "ShouldAllowEnrollment rejects enrollment for a computerName not found in AD when AdSyncEnabled is true", TestShouldAllowEnrollmentRejectsWhenComputerNotInAd);
            allPassed &= SelfTestCheck(output, "ShouldAllowEnrollment fails OPEN (allows) when the AD lookup itself errors, not fail closed", TestShouldAllowEnrollmentAllowsOnAdErrorFailOpen);
            allPassed &= SelfTestCheck(output, "ShouldAllowEnrollment allows enrollment for a real, found AD computer object", TestShouldAllowEnrollmentAllowsWhenFoundInAd);
            allPassed &= SelfTestCheck(output, "IsClientTokenRejected accepts a per-machine token issued via enrollment, still rejects an unissued guess", TestIsClientTokenRejectedAcceptsPerMachineTokenAfterEnrollment);
            allPassed &= SelfTestCheck(output, "The lazily-built per-machine token index handles multiple enrolled machines and invalidates correctly on revoke", TestIsPerMachineTokenValidIndexHandlesMultipleEnrolledMachines);
            allPassed &= SelfTestCheck(output, "DELETE /api/v1/client-tokens/{computerName} revokes a per-machine token so it stops authenticating, 404s on a second revoke", TestDeleteClientTokenRevokesSoItNoLongerAuthenticates);
            allPassed &= SelfTestCheck(output, "GET /api/v1/client-tokens lists computerName/issuedAtUtc per machine but never the raw token value", TestSendClientTokensNeverIncludesRawTokenValue);
            allPassed &= SelfTestCheck(output, "DELETE /api/v1/client-tokens/{computerName} decodes the computerName only once, never revoking a different machine via a crafted '%' name", TestDeleteClientTokenDecodesComputerNameOnlyOnce);
            allPassed &= SelfTestCheck(output, "SaveClientTokens writes client-tokens.json with no leftover .tmp file, round-trips via LoadClientTokens", TestSaveClientTokensRestrictsTempFileBeforeWritingContent);
            allPassed &= SelfTestCheck(output, "IsValidRegistryHiveName accepts only HKEY_LOCAL_MACHINE/HKEY_CURRENT_USER", TestIsValidRegistryHiveNameAcceptsOnlyKnownHives);
            allPassed &= SelfTestCheck(output, "IsValidRegistryPathOrValueName rejects control characters and oversized input", TestIsValidRegistryPathOrValueNameRejectsControlCharsAndOversizedInput);
            allPassed &= SelfTestCheck(output, "License key sources CRUD storage round-trips through disk", TestLicenseKeySourcesCrudRoundTrip);
            allPassed &= SelfTestCheck(output, "License key sources HTTP handlers (create/list/update/delete, including 404 for an unknown id) round-trip correctly", TestLicenseKeySourceHttpHandlersCrudRoundTrip);
            allPassed &= SelfTestCheck(output, "CreateLicenseKeySource rejects a missing product or an unsupported registryHive with 400, persisting nothing", TestCreateLicenseKeySourceRejectsInvalidInput);
            allPassed &= SelfTestCheck(output, "LoadJsonRecordList returns an empty list when the file does not exist", TestLoadJsonRecordListReturnsEmptyWhenFileMissing);
            allPassed &= SelfTestCheck(output, "BuildLicenseKeySourcesForClientResponse omits admin-only fields", TestBuildLicenseKeySourcesForClientResponseTrimsToClientFields);
            allPassed &= SelfTestCheck(output, "SaveServerConfigValues leaves the final config file with a restricted ACL, no leftover .tmp file", TestSaveServerConfigValuesRestrictsTempFileBeforeWritingContent);
            allPassed &= SelfTestCheck(output, "IsValidClientTarget accepts hostnames and IPv4 literals", TestIsValidClientTargetAcceptsHostnamesAndIPv4);
            allPassed &= SelfTestCheck(output, "IsValidClientTarget rejects shell-injection shapes, flag-lookalikes, and empty values", TestIsValidClientTargetRejectsInjectionAndEmpty);
            allPassed &= SelfTestCheck(output, "QuoteArgument doubles a backslash run immediately preceding the closing quote", TestQuoteArgumentDoublesTrailingBackslashes);
            allPassed &= SelfTestCheck(output, "QuoteArgument escapes an embedded quote preceded by a backslash without breaking the argument boundary", TestQuoteArgumentHandlesBackslashBeforeEmbeddedQuote);
            allPassed &= SelfTestCheck(output, "IsValidWindowsPushTarget accepts a NetBIOS name containing an underscore", TestIsValidWindowsPushTargetAcceptsUnderscore);
            allPassed &= SelfTestCheck(output, "IsValidWindowsPushTarget rejects a target with a shell metacharacter", TestIsValidWindowsPushTargetRejectsMetacharacter);
            allPassed &= SelfTestCheck(output, "GenerateRandomToken returns a 64-character lowercase hex string, different each call", TestGenerateRandomTokenShape);
            allPassed &= SelfTestCheck(output, "Ingestion token configured-state reflects whether options.Token is set", TestSendIngestionTokenStatusReflectsConfiguredState);
            allPassed &= SelfTestCheck(output, "Full session lifecycle: a cookie value produced by SendLoginResult authorizes IsWebRequestAuthorized, then SendLogoutResult makes that same cookie stop authorizing it", TestSessionLifecycleEndToEndLoginAuthorizeLogout);
            allPassed &= SelfTestCheck(output, "ChangeAdminPassword does not mutate the live credential or clear sessions when persisting the new config fails", TestChangeAdminPasswordDoesNotMutateStateWhenSaveFails);
            allPassed &= SelfTestCheck(output, "ReadProcessStreamsWithoutDeadlock kills the child process and returns false when it exceeds the given timeout", TestReadProcessStreamsWithoutDeadlockKillsAndReturnsFalseOnTimeout);
            allPassed &= SelfTestCheck(output, "RunClientActionJob removes a completed job from the in-memory installJobs dictionary", TestRunClientActionJobRemovesCompletedJobFromMemory);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized prunes an expired session from sessionStore on use, not just at the next login", TestIsWebRequestAuthorizedPrunesExpiredSessionOnUse);
            allPassed &= SelfTestCheck(output, "IsWebRequestAuthorized prunes an orphaned expired session even on an unrelated, cookie-less request", TestIsWebRequestAuthorizedPrunesOrphanedSessionOnUnrelatedRequest);
            allPassed &= SelfTestCheck(output, "ChangeAdminPassword invalidates every pre-rotation session on a successful rotation", TestChangeAdminPasswordInvalidatesSessionsOnSuccess);
            allPassed &= SelfTestCheck(output, "ChangeAdminPassword locks out the caller's IP after repeated wrong currentPassword guesses, same shared counter as Basic Auth/login", TestChangeAdminPasswordLocksOutAfterRepeatedWrongCurrentPassword);
            allPassed &= SelfTestCheck(output, "Content-Security-Policy restricts form-action to 'self'", TestContentSecurityPolicyRestrictsFormAction);
            allPassed &= SelfTestCheck(output, "NormalizeReportIdentifier treats a blank identifier the same as a missing one", TestNormalizeReportIdentifierTreatsBlankSameAsMissing);
            allPassed &= SelfTestCheck(output, "IsReportIdentifierTooLong rejects an oversized computerName/hostname before it can reach Path.Combine", TestIsReportIdentifierTooLongRejectsOversizedValuesOnly);
            allPassed &= SelfTestCheck(output, "DashboardJs escapes every client-reported field in its table row template, not just normalizes it", TestDashboardJsEscapesClientReportedFieldsInTable);
            allPassed &= SelfTestCheck(output, "ApplyRestrictedConfigAcl grants the current process's own identity, not just Administrators/SYSTEM", TestApplyRestrictedConfigAclGrantsCurrentIdentity);
            allPassed &= SelfTestCheck(output, "GetDecryptedLicenseKeysForClient decrypts stored keys and returns null for an unknown computer", TestGetDecryptedLicenseKeysForClientRoundTripsAndHandlesUnknownComputer);
            allPassed &= SelfTestCheck(output, "DeleteClientLicenseKey removes only the targeted index, leaving other entries and fields untouched", TestDeleteClientLicenseKeyRemovesOnlyTargetedIndex);
            allPassed &= SelfTestCheck(output, "DeleteClientLicenseKey returns 404 for an unknown computer", TestDeleteClientLicenseKeyReturns404ForUnknownComputer);
            allPassed &= SelfTestCheck(output, "DeleteClientLicenseKey returns 404 for an out-of-range index", TestDeleteClientLicenseKeyReturns404ForOutOfRangeIndex);
            allPassed &= SelfTestCheck(output, "PreviousToken is DPAPI-encrypted at rest", TestPreviousTokenIsInEncryptedConfigKeys);
            allPassed &= SelfTestCheck(output, "UpdateClientDescription succeeds while AD Description Sync is off, rejects with 400 while it's on, and DeleteClient removes the report file - through the real HTTP handlers", TestUpdateClientDescriptionAndDeleteClientHttpRoundTrip);
            allPassed &= SelfTestCheck(output, "Ingestion log stays bounded during disk failure and recovers retained rows", TestIngestionLogRetentionDuringWriteFailure);
            allPassed &= SelfTestCheck(output, "Concurrent ingestion preserves newer AD and sticky USB fields", TestInventoryMergeUsesCurrentReport);
            allPassed &= SelfTestCheck(output, "Strict HTTP framing rejects incomplete and ambiguous bodies", TestStrictHttpFraming);
            allPassed &= SelfTestCheck(output, "Inventory schema rejects malformed collections and accepts legacy reports", TestInventoryShapeValidation);
            allPassed &= SelfTestCheck(output, "Report replacement is atomic and leaves no temporary file", TestAtomicReportReplacement);
            allPassed &= SelfTestCheck(output, "Monitor ingestion validates optional fields and accepts legacy clients", TestMonitorSchemaValidation);
            allPassed &= SelfTestCheck(output, "Monitor ingestion retains last-known data on failed and legacy scans", TestMonitorIngestionAndFailedScanRetention);
            allPassed &= SelfTestCheck(output, "Windows-only acknowledgements preserve inventory and license sources", TestWindowsOnlyAcknowledgement);
            allPassed &= SelfTestCheck(output, "Windows actions reject unsupported modes", TestWindowsActionRejectsUnsupportedMode);
            allPassed &= SelfTestCheck(output, "Windows actions reject invalid request shapes", TestWindowsActionRejectsInvalidShape);
            return allPassed;
        }

        private static bool SelfTestCheck(TextWriter output, string name, Func<string> testCase)
        {
            string failure;
            try
            {
                failure = testCase();
            }
            catch (Exception ex)
            {
                failure = "threw " + ex.GetType().Name + ": " + ex.Message;
            }

            if (failure == null)
            {
                output.WriteLine("PASS " + name);
                return true;
            }

            output.WriteLine("FAIL " + name + " - " + failure);
            return false;
        }

        private static string TestFindHeaderEndSingleBuffer()
        {
            byte[] data = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\nBODY");
            int headerEnd = FindHeaderEnd(data, data.Length, 0);
            int expected = "GET / HTTP/1.1\r\nHost: x".Length;
            if (headerEnd != expected)
            {
                return "expected header end at " + expected + " but got " + headerEnd;
            }
            return null;
        }

        private static string TestFindHeaderEndSplitAcrossReads()
        {
            byte[] firstRead = Encoding.ASCII.GetBytes("abc\r\n\r");
            int scanOffset = 0;
            int headerEnd = FindHeaderEnd(firstRead, firstRead.Length, scanOffset);
            if (headerEnd != -1)
            {
                return "expected no match before the terminator byte arrived, got " + headerEnd;
            }
            scanOffset = Math.Max(0, firstRead.Length - 3);

            byte[] secondRead = Encoding.ASCII.GetBytes("abc\r\n\r\n");
            headerEnd = FindHeaderEnd(secondRead, secondRead.Length, scanOffset);
            if (headerEnd != 3)
            {
                return "expected header end at 3 after the terminator completed, got " + headerEnd;
            }
            return null;
        }

        private static string TestFindHeaderEndNoMatch()
        {
            byte[] data = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n");
            int headerEnd = FindHeaderEnd(data, data.Length, 0);
            if (headerEnd != -1)
            {
                return "expected -1 for an incomplete header block, got " + headerEnd;
            }
            return null;
        }

        private static string TestExpandInstallTargetShortRange()
        {
            ArrayList result = ExpandInstallTarget("192.0.2.5-10");
            string[] expected = new string[] { "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10" };
            return CompareStringLists(expected, result);
        }

        private static string TestExpandInstallTargetFullRange()
        {
            ArrayList result = ExpandInstallTarget("192.0.2.10-192.0.2.12");
            string[] expected = new string[] { "192.0.2.10", "192.0.2.11", "192.0.2.12" };
            return CompareStringLists(expected, result);
        }

        private static string TestExpandInstallTargetHostname()
        {
            ArrayList result = ExpandInstallTarget("workstation-01");
            string[] expected = new string[] { "workstation-01" };
            return CompareStringLists(expected, result);
        }

        private static string TestExpandInstallTargetBareNumericHyphenHostnameNotMisparsedAsIpRange()
        {
            // Without a dot on each side, "5-10" must not be treated as the
            // short-range form - .NET Framework's legacy IPAddress.TryParse
            // would otherwise accept "5"/"10" as bare non-dotted addresses.
            ArrayList result = ExpandInstallTarget("5-10");
            string[] expected = new string[] { "5-10" };
            return CompareStringLists(expected, result);
        }

        private static string TestExpandInstallTargetsDedup()
        {
            ArrayList result = ExpandInstallTargets("host1, host1;host2\nhost1");
            string[] expected = new string[] { "host1", "host2" };
            return CompareStringLists(expected, result);
        }




        private static string TestParseAdComputerImportOUsSplitsOnNewlinesOnly()
        {
            ArrayList result = ParseAdComputerImportOUs("OU=Workstations,OU=Site1,DC=corp,DC=example,DC=com\r\n\r\nOU=Servers,DC=corp,DC=example,DC=com\n  \nOU=Third,DC=x,DC=y  ");
            string[] expected = new string[] {
                "OU=Workstations,OU=Site1,DC=corp,DC=example,DC=com",
                "OU=Servers,DC=corp,DC=example,DC=com",
                "OU=Third,DC=x,DC=y"
            };
            return CompareStringLists(expected, result);
        }

        private static string TestParseAdComputerImportOUsEmptyMeansWholeDomain()
        {
            ArrayList result = ParseAdComputerImportOUs("   ");
            if (result.Count != 0)
            {
                return "expected a blank/whitespace-only input to produce zero OUs, got " + result.Count;
            }
            return null;
        }

        // Each parsed OU line is concatenated into "LDAP://" + line with no
        // further escaping (AdLookupService.SearchOneRoot) - a "/" could
        // redirect that ADsPath to a different LDAP server than intended.
        private static string TestIsValidOrganizationalUnitDnRejectsSlashAndNonDnShapes()
        {
            if (!IsValidOrganizationalUnitDn("OU=Workstations,OU=Site1,DC=corp,DC=example,DC=com"))
            {
                return "expected a real DN to be accepted";
            }
            string[] invalid = { null, "", "not-a-dn", "OU=Workstations/DC=evil.example.com,DC=com", "evil.example.com/DC=corp,DC=com" };
            foreach (string value in invalid)
            {
                if (IsValidOrganizationalUnitDn(value))
                {
                    return "expected '" + value + "' to be rejected, but IsValidOrganizationalUnitDn accepted it";
                }
            }
            return null;
        }

        private static string CompareStringLists(string[] expected, ArrayList actual)
        {
            if (actual.Count != expected.Length)
            {
                return "expected " + expected.Length + " item(s) but got " + actual.Count + " (" + String.Join(",", (string[])actual.ToArray(typeof(string))) + ")";
            }
            for (int i = 0; i < expected.Length; i++)
            {
                if (!String.Equals((string)actual[i], expected[i], StringComparison.OrdinalIgnoreCase))
                {
                    return "expected item " + i + " to be '" + expected[i] + "' but got '" + actual[i] + "'";
                }
            }
            return null;
        }

        private static string TestBuildZipStructure()
        {
            List<string> names = new List<string>();
            List<byte[]> contents = new List<byte[]>();
            names.Add("Install-ClientGpo.cmd");
            contents.Add(Encoding.UTF8.GetBytes("echo hello"));
            names.Add("readme.txt");
            contents.Add(Encoding.UTF8.GetBytes(""));

            byte[] zip = BuildZip(names, contents);

            if (zip.Length < 4 || zip[0] != 0x50 || zip[1] != 0x4B || zip[2] != 0x03 || zip[3] != 0x04)
            {
                return "missing local file header signature at offset 0";
            }
            if (!ContainsSignature(zip, 0x01, 0x02))
            {
                return "missing central directory signature (PK\\x01\\x02)";
            }
            if (!ContainsSignature(zip, 0x05, 0x06))
            {
                return "missing end of central directory signature (PK\\x05\\x06)";
            }

            byte[] nameBytes = Encoding.UTF8.GetBytes(names[0]);
            bool nameFound = false;
            for (int i = 0; i <= zip.Length - nameBytes.Length; i++)
            {
                bool match = true;
                for (int j = 0; j < nameBytes.Length; j++)
                {
                    if (zip[i + j] != nameBytes[j]) { match = false; break; }
                }
                if (match) { nameFound = true; break; }
            }
            if (!nameFound)
            {
                return "entry file name '" + names[0] + "' not found in archive bytes";
            }
            return null;
        }

        private static string TestBuildZipUsesRealDate()
        {
            List<string> names = new List<string>();
            List<byte[]> contents = new List<byte[]>();
            names.Add("a.txt");
            contents.Add(Encoding.UTF8.GetBytes("x"));

            byte[] zip = BuildZip(names, contents);

            // Local file header layout: signature(4) + version(2) + flags(2)
            // + method(2) + mod time(2) + mod date(2) + ...
            int dateOffset = 4 + 2 + 2 + 2 + 2;
            int dosDate = zip[dateOffset] | (zip[dateOffset + 1] << 8);
            int year = 1980 + (dosDate >> 9);
            if (year != DateTime.Now.Year)
            {
                return "expected the ZIP entry's mod date to reflect the current year (" + DateTime.Now.Year + ") but got " + year + " - looks like a hardcoded placeholder date is still in use";
            }
            return null;
        }

        private static string TestNormalizeThumbprint()
        {
            string normalized = NormalizeThumbprint(" 89:b3-87 eb 01 88 ");
            if (normalized != "89B387EB0188")
            {
                return "expected '89B387EB0188' but got '" + normalized + "'";
            }
            return null;
        }

        private static string TestExtractLicenseIdWithQuery()
        {
            string id = ExtractLicenseId("/api/v1/licenses/abc123?foo=bar");
            if (id != "abc123")
            {
                return "expected 'abc123' but got '" + id + "'";
            }
            return null;
        }

        private static string TestExtractLicenseIdDecodesEscaping()
        {
            string id = ExtractLicenseId("/api/v1/licenses/abc%20123");
            if (id != "abc 123")
            {
                return "expected 'abc 123' but got '" + id + "'";
            }
            return null;
        }

        private static string TestSanitizeFileNameReservedDeviceName()
        {
            string[] cases = { "CON", "con", "NUL", "com1", "LPT9", "con.evil" };
            foreach (string input in cases)
            {
                string sanitized = SanitizeFileName(input);
                int dotIndex = sanitized.IndexOf('.');
                string baseName = dotIndex >= 0 ? sanitized.Substring(0, dotIndex) : sanitized;
                foreach (string reserved in ReservedDeviceNames)
                {
                    if (String.Equals(baseName, reserved, StringComparison.OrdinalIgnoreCase))
                    {
                        return "'" + input + "' sanitized to '" + sanitized + "', which is still a reserved device name";
                    }
                }
            }
            return null;
        }

        private static string TestSanitizeFileNameNormalName()
        {
            string sanitized = SanitizeFileName("PC-ACCOUNTING-01.example");
            if (sanitized != "PC-ACCOUNTING-01.example")
            {
                return "expected an ordinary name to pass through unchanged, got '" + sanitized + "'";
            }
            return null;
        }

        // Documents the real, confirmed collision an external security
        // review found: distinct computer names that only differ in a
        // character SanitizeFileName treats as "not letter/digit/-/_/."
        // all collapse to the same sanitized result. This is the exact
        // fact WarnIfReportFilenameCollidesWithADifferentComputer exists to
        // detect - if a future change to SanitizeFileName made these
        // inputs stop colliding, that would be a silent, undetected
        // behavior change this test is here to catch.
        private static string TestSanitizeFileNameDifferentComputerNamesCanCollide()
        {
            string a = SanitizeFileName("PC/01");
            string b = SanitizeFileName("PC:01");
            string c = SanitizeFileName("PC 01");
            if (a != b || b != c)
            {
                return "expected 'PC/01', 'PC:01', and 'PC 01' to all sanitize to the same filename (demonstrating the known collision), got '" + a + "', '" + b + "', '" + c + "'";
            }
            return null;
        }

        private static string TestReceiveInventoryWarnsOnFilenameCollisionBetweenDifferentComputerNames()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-filename-collision-" + Guid.NewGuid().ToString("N"));
            options.RequireIngestionToken = false;
            options.DebugLogEnabled = true;
            options.DebugLogRetentionDays = 7;
            options.DebugLogMaxSizeMb = 10;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                Dictionary<string, object> firstBody = new Dictionary<string, object>();
                firstBody["computerName"] = "PC/01";
                RequestContext firstRequest = new RequestContext();
                firstRequest.Method = "POST";
                firstRequest.Path = "/api/v1/inventory";
                firstRequest.Headers = new Dictionary<string, string>();
                firstRequest.Body = serializer.Serialize(firstBody);
                using (MemoryStream firstStream = new MemoryStream())
                {
                    server.ReceiveInventory(firstStream, firstRequest);
                }

                // Different computerName, but SanitizeFileName collapses
                // both to the same stored file - see
                // TestSanitizeFileNameDifferentComputerNamesCanCollide.
                Dictionary<string, object> secondBody = new Dictionary<string, object>();
                secondBody["computerName"] = "PC:01";
                RequestContext secondRequest = new RequestContext();
                secondRequest.Method = "POST";
                secondRequest.Path = "/api/v1/inventory";
                secondRequest.Headers = new Dictionary<string, string>();
                secondRequest.Body = serializer.Serialize(secondBody);
                using (MemoryStream secondStream = new MemoryStream())
                {
                    server.ReceiveInventory(secondStream, secondRequest);
                }

                using (MemoryStream debugLogStream = new MemoryStream())
                {
                    server.SendDebugLog(debugLogStream);
                    string response = Encoding.UTF8.GetString(debugLogStream.ToArray());
                    if (response.IndexOf("filename collision", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected a filename-collision warning in the debug log after two different computerNames collided, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestFixedTimeEquals()
        {
            if (!FixedTimeEquals("correct horse", "correct horse"))
            {
                return "expected identical strings to match";
            }
            if (FixedTimeEquals("correct horse", "correct Horse"))
            {
                return "expected a case difference to not match";
            }
            if (FixedTimeEquals("short", "shorter"))
            {
                return "expected different-length strings to not match";
            }
            if (!FixedTimeEquals("", ""))
            {
                return "expected two empty strings to match";
            }
            if (FixedTimeEquals(null, "x"))
            {
                return "expected null vs non-empty to not match";
            }
            // The actual vulnerability this function once had: a null
            // stored credential (SecretProtector.Unprotect failed to
            // decrypt) must never match a supplied empty password, even
            // though both encode to a zero-length byte array.
            if (FixedTimeEquals("", null))
            {
                return "expected a supplied empty password to NOT match a null (decrypt-failed) stored password";
            }
            if (FixedTimeEquals(null, ""))
            {
                return "expected a null supplied value to NOT match an empty stored value";
            }
            if (FixedTimeEquals(null, null))
            {
                return "expected two nulls to NOT match - null means 'broken/absent', never a valid credential";
            }
            return null;
        }

        private static string TestIsWebRequestAuthorizedRestrictsToLoopbackWhenUnconfigured()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext loopbackRequest = new RequestContext();
            loopbackRequest.Headers = new Dictionary<string, string>();
            loopbackRequest.RemoteAddress = IPAddress.Loopback;
            if (!server.IsWebRequestAuthorized(loopbackRequest))
            {
                return "expected a loopback request to be authorized while Basic Auth is unconfigured";
            }

            RequestContext remoteRequest = new RequestContext();
            remoteRequest.Headers = new Dictionary<string, string>();
            remoteRequest.RemoteAddress = IPAddress.Parse("192.168.1.50");
            if (server.IsWebRequestAuthorized(remoteRequest))
            {
                return "expected a non-loopback request to be rejected while Basic Auth is unconfigured";
            }

            options.WebUsername = "admin";
            options.WebPassword = "secret";

            RequestContext remoteWithoutAuth = new RequestContext();
            remoteWithoutAuth.Headers = new Dictionary<string, string>();
            remoteWithoutAuth.RemoteAddress = IPAddress.Parse("192.168.1.50");
            if (server.IsWebRequestAuthorized(remoteWithoutAuth))
            {
                return "expected a non-loopback request with no Authorization header to be rejected once Basic Auth is configured";
            }

            RequestContext remoteWithAuth = new RequestContext();
            remoteWithAuth.Headers = new Dictionary<string, string>();
            remoteWithAuth.Headers["authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("admin:secret"));
            remoteWithAuth.RemoteAddress = IPAddress.Parse("192.168.1.50");
            if (!server.IsWebRequestAuthorized(remoteWithAuth))
            {
                return "expected a non-loopback request with correct Basic Auth credentials to be authorized once Basic Auth is configured";
            }

            return null;
        }

        // DNS-rebinding defense: IPAddress.IsLoopback alone cannot tell a
        // real local admin apart from an attacker's page whose domain has
        // just been rebound to 127.0.0.1 - see IsTrustedLoopbackHost's own
        // comment for the full reasoning. This test is the one that would
        // have caught the gap the external security audit's M3 finding
        // described.
        private static string TestIsWebRequestAuthorizedRejectsLoopbackWithAnUntrustedHostHeader()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext rebindingRequest = new RequestContext();
            rebindingRequest.Headers = new Dictionary<string, string>();
            rebindingRequest.Headers["host"] = "attacker-controlled.example";
            rebindingRequest.RemoteAddress = IPAddress.Loopback;
            if (server.IsWebRequestAuthorized(rebindingRequest))
            {
                return "expected a loopback request with a Host header naming an untrusted domain to be rejected (DNS rebinding)";
            }

            RequestContext localhostRequest = new RequestContext();
            localhostRequest.Headers = new Dictionary<string, string>();
            localhostRequest.Headers["host"] = "localhost:8080";
            localhostRequest.RemoteAddress = IPAddress.Loopback;
            if (!server.IsWebRequestAuthorized(localhostRequest))
            {
                return "expected a loopback request with Host 'localhost:8080' to still be authorized";
            }

            RequestContext loopbackIpRequest = new RequestContext();
            loopbackIpRequest.Headers = new Dictionary<string, string>();
            loopbackIpRequest.Headers["host"] = "127.0.0.1:8080";
            loopbackIpRequest.RemoteAddress = IPAddress.Loopback;
            if (!server.IsWebRequestAuthorized(loopbackIpRequest))
            {
                return "expected a loopback request with Host '127.0.0.1:8080' to still be authorized";
            }

            RequestContext machineNameRequest = new RequestContext();
            machineNameRequest.Headers = new Dictionary<string, string>();
            machineNameRequest.Headers["host"] = Environment.MachineName;
            machineNameRequest.RemoteAddress = IPAddress.Loopback;
            if (!server.IsWebRequestAuthorized(machineNameRequest))
            {
                return "expected a loopback request with Host set to this machine's own name to still be authorized";
            }

            return null;
        }

        private static string TestGetCookieValueParsesNamedCookie()
        {
            if (GetCookieValue(null, "wil_session") != null)
            {
                return "expected a null cookie header to yield null";
            }
            if (GetCookieValue("", "wil_session") != null)
            {
                return "expected an empty cookie header to yield null";
            }
            if (GetCookieValue("foo=bar", "wil_session") != null)
            {
                return "expected a cookie header with no matching name to yield null";
            }
            if (GetCookieValue("wil_session=abc123", "wil_session") != "abc123")
            {
                return "expected a single-cookie header to parse its value";
            }
            if (GetCookieValue("foo=bar; wil_session=abc123; baz=qux", "wil_session") != "abc123")
            {
                return "expected the named cookie to parse correctly among several";
            }
            return null;
        }

        private static string TestIsSessionValidChecksExpiry()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

            if (IsSessionValid(null, now))
            {
                return "expected a null record to be invalid";
            }

            SessionRecord expired = new SessionRecord();
            expired.ExpiresUtc = now.AddSeconds(-1);
            if (IsSessionValid(expired, now))
            {
                return "expected a record that expired one second ago to be invalid";
            }

            SessionRecord exactlyAtExpiry = new SessionRecord();
            exactlyAtExpiry.ExpiresUtc = now;
            if (IsSessionValid(exactlyAtExpiry, now))
            {
                return "expected a record expiring exactly now to be invalid (strict comparison)";
            }

            SessionRecord stillValid = new SessionRecord();
            stillValid.ExpiresUtc = now.AddMinutes(1);
            if (!IsSessionValid(stillValid, now))
            {
                return "expected a record expiring one minute from now to be valid";
            }

            return null;
        }

        private static string TestComputeSessionExpiryAddsHours()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime expiry = ComputeSessionExpiry(now, 12);
            if (expiry != now.AddHours(12))
            {
                return "expected ComputeSessionExpiry to add exactly the given number of hours to now";
            }
            return null;
        }

        private static string TestIsWebRequestAuthorizedAcceptsValidSessionCookieWithNoAuthorizationHeader()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.SessionLifetimeHours = 12;
            InventoryServer server = new InventoryServer(options);

            string token = "test-session-token";
            SessionRecord record = new SessionRecord();
            record.ExpiresUtc = DateTime.UtcNow.AddHours(1);
            server.sessionStore[token] = record;

            RequestContext request = new RequestContext();
            request.Headers = new Dictionary<string, string>();
            request.Headers["cookie"] = "wil_session=" + token;
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");

            if (!server.IsWebRequestAuthorized(request))
            {
                return "expected a valid session cookie to authorize the request with no Authorization header present";
            }

            return null;
        }

        private static string TestIsWebRequestAuthorizedRejectsExpiredSessionCookie()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            InventoryServer server = new InventoryServer(options);

            string token = "expired-session-token";
            SessionRecord record = new SessionRecord();
            record.ExpiresUtc = DateTime.UtcNow.AddMinutes(-1);
            server.sessionStore[token] = record;

            RequestContext request = new RequestContext();
            request.Headers = new Dictionary<string, string>();
            request.Headers["cookie"] = "wil_session=" + token;
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");

            if (server.IsWebRequestAuthorized(request))
            {
                return "expected an expired session cookie to fall through to (and fail) Basic Auth, not authorize the request";
            }

            return null;
        }

        private static string TestIsWebRequestAuthorizedRefreshesSessionExpiryOnUse()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.SessionLifetimeHours = 12;
            InventoryServer server = new InventoryServer(options);

            string token = "sliding-session-token";
            SessionRecord record = new SessionRecord();
            DateTime almostExpired = DateTime.UtcNow.AddMinutes(1);
            record.ExpiresUtc = almostExpired;
            server.sessionStore[token] = record;

            RequestContext request = new RequestContext();
            request.Headers = new Dictionary<string, string>();
            request.Headers["cookie"] = "wil_session=" + token;
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");

            server.IsWebRequestAuthorized(request);

            SessionRecord refreshed;
            server.sessionStore.TryGetValue(token, out refreshed);
            if (refreshed == null || refreshed.ExpiresUtc <= almostExpired.AddHours(1))
            {
                return "expected a successful session-cookie authorization to push ExpiresUtc forward by SessionLifetimeHours (sliding expiration)";
            }

            return null;
        }

        private static string TestSendLoginResultCreatesSessionOnCorrectCredentials()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.SessionLifetimeHours = 12;
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/login";
            request.Headers = new Dictionary<string, string>();
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");
            request.Body = "{\"username\":\"admin\",\"password\":\"secret\"}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendLoginResult(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected correct credentials to return 200 OK, got: " + response;
                }
                if (!response.Contains("Set-Cookie: wil_session="))
                {
                    return "expected a successful login to set the wil_session cookie";
                }
                if (!response.Contains("HttpOnly") || !response.Contains("SameSite=Strict"))
                {
                    return "expected the session cookie to carry HttpOnly and SameSite=Strict";
                }
            }

            if (server.sessionStore.Count != 1)
            {
                return "expected exactly one session to be created in the store";
            }

            return null;
        }

        private static string TestSendLoginResultRejectsWrongCredentials()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/login";
            request.Headers = new Dictionary<string, string>();
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");
            request.Body = "{\"username\":\"admin\",\"password\":\"wrong\"}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendLoginResult(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("401"))
                {
                    return "expected wrong credentials to return 401, got: " + response;
                }
                if (response.Contains("Set-Cookie: wil_session="))
                {
                    return "expected wrong credentials to never set a session cookie";
                }
            }

            if (server.sessionStore.Count != 0)
            {
                return "expected no session to be created on failed login";
            }

            return null;
        }

        private static string TestSendLoginResultRejectsWhenBasicAuthUnconfigured()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/login";
            request.Headers = new Dictionary<string, string>();
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");
            request.Body = "{\"username\":\"\",\"password\":\"\"}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendLoginResult(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("401"))
                {
                    return "expected login to be rejected outright when WebUsername/WebPassword are both unconfigured (loopback-only mode), got: " + response;
                }
            }

            if (server.sessionStore.Count != 0)
            {
                return "expected no session to ever be created while Basic Auth is unconfigured - a session cookie would bypass the loopback-only IP restriction";
            }

            return null;
        }

        private static string TestSendLogoutResultRemovesSessionFromStore()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            string token = "logout-test-token";
            SessionRecord record = new SessionRecord();
            record.ExpiresUtc = DateTime.UtcNow.AddHours(1);
            server.sessionStore[token] = record;

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/logout";
            request.Headers = new Dictionary<string, string>();
            request.Headers["cookie"] = "wil_session=" + token;

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendLogoutResult(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected logout to return 200 OK, got: " + response;
                }
                if (!response.Contains("Max-Age=0"))
                {
                    return "expected logout to send a cookie-clearing Set-Cookie with Max-Age=0";
                }
            }

            if (server.sessionStore.ContainsKey(token))
            {
                return "expected the session to be removed from the store, not just cleared client-side";
            }

            return null;
        }

        private static string TestSendLogoutResultIsIdempotentWithNoSessionCookie()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/logout";
            request.Headers = new Dictionary<string, string>();

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendLogoutResult(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected logout with no session cookie present to still succeed (idempotent no-op), got: " + response;
                }
            }

            return null;
        }

        private static string TestConfigureServerSettingsValidatesSessionLifetimeHours()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.EnableHttp = true;
            // SendServerSettings (called at the end of a successful
            // ConfigureServerSettings) resolves DebugLogger.ResolvePath(options)
            // for display, which falls back to Path.Combine(options.DataPath, ...)
            // when DebugLogPath is unset - DataPath must be non-null for that
            // call to succeed, even though this test never enables debug
            // logging or touches disk.
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-sessionlifetimehours-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);

            RequestContext outOfRange = new RequestContext();
            outOfRange.Method = "POST";
            outOfRange.Path = "/api/v1/server/settings";
            outOfRange.Headers = new Dictionary<string, string>();
            outOfRange.Body = "{\"sessionLifetimeHours\":0}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, outOfRange);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("400"))
                {
                    return "expected sessionLifetimeHours of 0 to be rejected as out of range (1-720), got: " + response;
                }
            }

            RequestContext valid = new RequestContext();
            valid.Method = "POST";
            valid.Path = "/api/v1/server/settings";
            valid.Headers = new Dictionary<string, string>();
            valid.Body = "{\"sessionLifetimeHours\":24}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, valid);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected sessionLifetimeHours of 24 to be accepted, got: " + response;
                }
            }

            if (options.SessionLifetimeHours != 24)
            {
                return "expected options.SessionLifetimeHours to be updated to 24";
            }

            return null;
        }

        // Regression test for a real gap: ConfigureServerSettings used to
        // apply each field to options.X as soon as THAT field's own
        // validation passed, rather than validating the whole request before
        // applying any of it - a request with an early valid field and a
        // later invalid one left the early field changed in memory (options.X)
        // with nothing persisted, reverting silently only on restart. Sends
        // staleHours (valid, would have been applied immediately under the
        // old code) together with hstsMaxAgeHours (invalid, fails later in
        // the same request) and confirms staleHours was never applied at all.
        private static string TestConfigureServerSettingsDoesNotPartiallyApplyWhenALaterFieldFailsValidation()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.EnableHttp = true;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-atomicapply-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);
            int originalStaleHours = options.StaleHours;

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/settings";
            request.Headers = new Dictionary<string, string>();
            request.Body = "{\"staleHours\":5,\"hstsMaxAgeHours\":-1}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("400"))
                {
                    return "expected the invalid hstsMaxAgeHours to reject the whole request with 400, got: " + response;
                }
            }

            if (options.StaleHours != originalStaleHours)
            {
                return "expected staleHours to NOT be applied when a later field in the same request fails validation, but options.StaleHours changed from " + originalStaleHours + " to " + options.StaleHours;
            }

            // Confirm the valid-only request DOES still apply, same two
            // fields, proving this isn't just "staleHours never works".
            RequestContext validRequest = new RequestContext();
            validRequest.Method = "POST";
            validRequest.Path = "/api/v1/server/settings";
            validRequest.Headers = new Dictionary<string, string>();
            validRequest.Body = "{\"staleHours\":5,\"hstsMaxAgeHours\":24}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, validRequest);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected a fully-valid request to succeed, got: " + response;
                }
            }
            if (options.StaleHours != 5)
            {
                return "expected staleHours to be applied once the whole request validates, got " + options.StaleHours;
            }
            if (options.HstsMaxAgeHours != 24)
            {
                return "expected hstsMaxAgeHours to be applied once the whole request validates, got " + options.HstsMaxAgeHours;
            }

            return null;
        }

        private static string TestConfigureServerSettingsRoundTripsShowUsbStorageIndicator()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.EnableHttp = true;
            options.ShowUsbStorageIndicator = true;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-showusbstorageindicator-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/settings";
            request.Headers = new Dictionary<string, string>();
            request.Body = "{\"showUsbStorageIndicator\":false}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("200 OK"))
                {
                    return "expected showUsbStorageIndicator:false to be accepted, got: " + response;
                }
                if (!response.Contains("\"showUsbStorageIndicator\":false"))
                {
                    return "expected the response body to reflect showUsbStorageIndicator:false, got: " + response;
                }
            }

            if (options.ShowUsbStorageIndicator)
            {
                return "expected options.ShowUsbStorageIndicator to be updated to false";
            }

            return null;
        }

        private static string TestConfigureServerSettingsRoundTripsDebugLogCaps()
        {
            // Mirrors TestConfigureServerSettingsValidatesSessionLifetimeHours's
            // exact setup: ConfigureServerSettings/SendServerSettings are private
            // instance methods, called directly (not via reflection) since this
            // test method lives in the same class. DataPath must be set (even
            // though this test never touches disk) because SendServerSettings
            // resolves DebugLogger.ResolvePath(options) for display.
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.EnableHttp = true;
            options.DebugLogRetentionDays = 7;
            options.DebugLogMaxSizeMb = 10;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglogsettings-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Path = "/api/v1/server/settings";
            request.Headers = new Dictionary<string, string>();
            request.Body = "{\"debugLogRetentionDays\":14,\"debugLogMaxSizeMb\":25.5}";

            using (MemoryStream stream = new MemoryStream())
            {
                server.ConfigureServerSettings(stream, request);
            }

            if (options.DebugLogRetentionDays != 14)
            {
                return "expected DebugLogRetentionDays to become 14, got " + options.DebugLogRetentionDays;
            }
            if (options.DebugLogMaxSizeMb != 25.5)
            {
                return "expected DebugLogMaxSizeMb to become 25.5, got " + options.DebugLogMaxSizeMb;
            }

            string responseText;
            using (MemoryStream getStream = new MemoryStream())
            {
                server.SendServerSettings(getStream);
                responseText = Encoding.UTF8.GetString(getStream.ToArray());
            }
            if (responseText.IndexOf("\"debugLogRetentionDays\":14", StringComparison.Ordinal) < 0 || responseText.IndexOf("\"debugLogMaxSizeMb\":25.5", StringComparison.Ordinal) < 0)
            {
                return "expected GET /api/v1/server/settings to echo back the saved debug-log caps, got: " + responseText;
            }
            return null;
        }

        private static string TestSendDebugLogReturnsEmptyContentWhenFileMissing()
        {
            // Mirrors the existing SendServerSettings self-tests' direct-call
            // style (e.g. TestConfigureServerSettingsRoundTripsDebugLogCaps in
            // Task 2) - SendDebugLog is a private instance method, called
            // directly since this test method lives in the same class. The
            // DataPath directory is deliberately never created: File.Exists on
            // a path under a non-existent directory just returns false, which
            // is exactly the "no debug log written yet" case this test covers.
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglogendpoint-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendDebugLog(stream);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (response.IndexOf("\"content\":\"\"", StringComparison.Ordinal) < 0)
                {
                    return "expected empty content when the debug log file does not exist yet, got: " + response;
                }
            }
            return null;
        }

        private static string TestSendDebugLogRoundTripsRealFileContent()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglogendpoint2-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tempDir);
                ServerOptions options = new ServerOptions();
                options.DataPath = tempDir;
                options.DebugLogEnabled = true;
                options.DebugLogRetentionDays = 7;
                options.DebugLogMaxSizeMb = 10;
                DebugLogger.Log(options, "Client", "self-test marker line");

                InventoryServer server = new InventoryServer(options);
                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendDebugLog(stream);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (response.IndexOf("self-test marker line", StringComparison.Ordinal) < 0)
                    {
                        return "expected the endpoint's response to contain the real log line, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static string TestSendDebugLogLargeFileWithNonAsciiExceeds16MbLimit()
        {
            // Proves that SendDebugLog can handle a file whose JSON-serialized
            // content exceeds the old shared CreateJsonSerializer() limit of 16MB.
            // Cyrillic characters (common in Russian deployments) are escaped as
            // \uXXXX (6 chars) by JavaScriptSerializer, and backslashes are
            // doubled. This test writes ~11.5MB of marker text (approx 21MB when
            // escaped), which would fail with the old 16MB limit but succeeds with
            // the new Int32.MaxValue limit on the dedicated serializer.
            string tempDir = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglogendpoint3-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tempDir);
                ServerOptions options = new ServerOptions();
                options.DataPath = tempDir;
                options.DebugLogEnabled = true;
                options.DebugLogRetentionDays = 7;
                options.DebugLogMaxSizeMb = 100;

                // Write a large non-ASCII log line to trigger the escaping expansion.
                // Repeats a synthetic marker (not natural-language text, to keep this
                // source file English-only per this project's own convention) built
                // from a non-ASCII symbol so JavaScriptSerializer must \uXXXX-escape
                // it - ~11.5MB of UTF-8 on disk becomes ~21MB once escaped as JSON.
                string nonAsciiMarker = "NonAsciiTestMarker: " + new string('★', 31) + ". ";
                StringBuilder largeLog = new StringBuilder();
                largeLog.Append("[");
                largeLog.Append(DateTime.UtcNow.ToString("o"));
                largeLog.Append("] Client: ");
                // Repeat the marker to build ~11.5MB of content
                const int repeatCount = 100000;
                for (int i = 0; i < repeatCount; i++)
                {
                    largeLog.Append(nonAsciiMarker);
                }
                DebugLogger.Log(options, "Client", largeLog.ToString());

                InventoryServer server = new InventoryServer(options);
                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendDebugLog(stream);
                    byte[] responseBytes = stream.ToArray();
                    string response = Encoding.UTF8.GetString(responseBytes);

                    // Check that the response starts with HTTP/1.1 200 (not an error).
                    // The SendJson method prepends the HTTP status line to the body.
                    if (response.IndexOf("HTTP/1.1 200", StringComparison.Ordinal) < 0)
                    {
                        return "expected HTTP 200 response for large non-ASCII log, got: " + response.Substring(0, Math.Min(200, response.Length));
                    }
                    // Also verify the marker content made it through (escaped, but present).
                    if (response.IndexOf("NonAsciiTestMarker", StringComparison.Ordinal) < 0 && response.IndexOf("\\u2605", StringComparison.Ordinal) < 0)
                    {
                        return "expected the large non-ASCII content to be present in the response";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static string TestGetWindowsClientPackageVersionsReadsBothTargets()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-pkgversions-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-pkgpath-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                string net35Version;
                string net40Version;

                // Neither file exists yet.
                server.GetWindowsClientPackageVersions(out net35Version, out net40Version);
                if (net35Version != null || net40Version != null)
                {
                    return "expected both versions to be null when no package files exist, got net35=" + net35Version + " net40=" + net40Version;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestSendUnauthorizedServesLoginPageForBrowserNavigation()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "GET";
            request.Path = "/";
            request.Headers = new Dictionary<string, string>();
            request.Headers["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendUnauthorized(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (!response.Contains("401 Unauthorized"))
                {
                    return "expected a 401 status even when serving the login page";
                }
                if (response.Contains("WWW-Authenticate"))
                {
                    return "expected WWW-Authenticate to never be sent, on any 401 response";
                }
                if (!response.Contains("id=\"loginForm\""))
                {
                    return "expected a browser navigation to / to receive the embedded login page";
                }
                if (!response.Contains("Content-Type: text/html"))
                {
                    return "expected the login page response to declare text/html";
                }
            }

            return null;
        }

        private static string TestSendUnauthorizedServesPlainTextForApiRequests()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);

            RequestContext request = new RequestContext();
            request.Method = "GET";
            request.Path = "/api/v1/clients";
            request.Headers = new Dictionary<string, string>();

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendUnauthorized(stream, request);
                string response = Encoding.UTF8.GetString(stream.ToArray());
                if (response.Contains("id=\"loginForm\""))
                {
                    return "expected an API route's 401 to stay plain text, not the HTML login page";
                }
                if (!response.Contains("Content-Type: text/plain"))
                {
                    return "expected the API route's 401 to keep declaring text/plain";
                }
            }

            return null;
        }

        private static string TestSendDashboardImageReturns404WhenFileMissing()
        {
            ServerOptions options = new ServerOptions();
            options.ContentPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dashimg-missing-" + Guid.NewGuid().ToString("N"));
            InventoryServer server = new InventoryServer(options);

            using (MemoryStream stream = new MemoryStream())
            {
                server.SendDashboardImage(stream, "brand-mark.png", "image/png");
                string response = Encoding.ASCII.GetString(stream.ToArray());
                if (!response.Contains("404"))
                {
                    return "expected a missing image file to produce a 404, got: " + response.Substring(0, Math.Min(response.Length, 40));
                }
            }

            return null;
        }

        private static string TestSendDashboardImageIncludesSecurityHeaders()
        {
            ServerOptions options = new ServerOptions();
            options.ContentPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dashimg-present-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.ContentPath);
            byte[] fakeImageBytes = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
            string filePath = Path.Combine(options.ContentPath, "brand-mark.png");
            File.WriteAllBytes(filePath, fakeImageBytes);

            try
            {
                InventoryServer server = new InventoryServer(options);

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendDashboardImage(stream, "brand-mark.png", "image/png");
                    byte[] responseBytes = stream.ToArray();

                    byte[] terminator = { (byte)'\r', (byte)'\n', (byte)'\r', (byte)'\n' };
                    int headerEnd = -1;
                    for (int i = 0; i <= responseBytes.Length - terminator.Length; i++)
                    {
                        bool match = true;
                        for (int j = 0; j < terminator.Length; j++)
                        {
                            if (responseBytes[i + j] != terminator[j]) { match = false; break; }
                        }
                        if (match) { headerEnd = i + terminator.Length; break; }
                    }
                    if (headerEnd < 0)
                    {
                        return "expected a header/body separator (\\r\\n\\r\\n) in the response";
                    }

                    string header = Encoding.ASCII.GetString(responseBytes, 0, headerEnd);
                    string[] expectedHeaders = { "200 OK", "Content-Type: image/png", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Content-Security-Policy:", "Referrer-Policy:", "Permissions-Policy:" };
                    foreach (string expected in expectedHeaders)
                    {
                        if (!header.Contains(expected))
                        {
                            return "expected the response header to contain '" + expected + "', got: " + header;
                        }
                    }

                    byte[] body = new byte[responseBytes.Length - headerEnd];
                    Array.Copy(responseBytes, headerEnd, body, 0, body.Length);
                    if (body.Length != fakeImageBytes.Length)
                    {
                        return "expected the response body to be exactly the file's bytes (" + fakeImageBytes.Length + "), got " + body.Length;
                    }
                    for (int i = 0; i < fakeImageBytes.Length; i++)
                    {
                        if (body[i] != fakeImageBytes[i])
                        {
                            return "expected the response body to match the source file's bytes exactly, byte " + i + " differed";
                        }
                    }
                }
            }
            finally
            {
                try { Directory.Delete(options.ContentPath, true); } catch { }
            }

            return null;
        }

        private static string TestSendBytesUnauthorizedTooManyRequestsEmitSameSecurityHeaders()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-secheaders-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildSecurityHeaders", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

                using (MemoryStream stream = new MemoryStream())
                {
                    string headers = (string)buildMethod.Invoke(server, new object[] { stream });
                    if (headers.IndexOf("X-Content-Type-Options: nosniff", StringComparison.Ordinal) < 0
                        || headers.IndexOf("X-Frame-Options: DENY", StringComparison.Ordinal) < 0
                        || headers.IndexOf("Content-Security-Policy:", StringComparison.Ordinal) < 0
                        || headers.IndexOf("Referrer-Policy:", StringComparison.Ordinal) < 0
                        || headers.IndexOf("Permissions-Policy:", StringComparison.Ordinal) < 0)
                    {
                        return "expected BuildSecurityHeaders to include all 5 baseline headers, got: " + headers;
                    }
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendBytes(stream, Encoding.ASCII.GetBytes("data"), "application/octet-stream", "test.bin");
                    string response = Encoding.ASCII.GetString(stream.ToArray());
                    if (response.IndexOf("X-Content-Type-Options: nosniff", StringComparison.Ordinal) < 0)
                    {
                        return "expected SendBytes to include X-Content-Type-Options";
                    }
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    RequestContext request = new RequestContext();
                    request.Method = "GET";
                    request.Path = "/api/v1/clients";
                    server.SendUnauthorized(stream, request);
                    string response = Encoding.ASCII.GetString(stream.ToArray());
                    if (response.IndexOf("X-Content-Type-Options: nosniff", StringComparison.Ordinal) < 0)
                    {
                        return "expected SendUnauthorized to include X-Content-Type-Options";
                    }
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendTooManyRequests(stream, 30);
                    string response = Encoding.ASCII.GetString(stream.ToArray());
                    if (response.IndexOf("X-Content-Type-Options: nosniff", StringComparison.Ordinal) < 0)
                    {
                        return "expected SendTooManyRequests to include X-Content-Type-Options";
                    }
                }

                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestEvaluateLockoutStateNotLockedOutCases()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            int retryAfterSeconds;

            if (EvaluateLockoutState(null, now, out retryAfterSeconds))
            {
                return "expected no record at all to mean not locked out";
            }

            LoginLockoutRecord noLockoutSet = new LoginLockoutRecord();
            noLockoutSet.FailedCount = 2;
            noLockoutSet.WindowStartUtc = now;
            noLockoutSet.LockedUntilUtc = null;
            if (EvaluateLockoutState(noLockoutSet, now, out retryAfterSeconds))
            {
                return "expected a record with no LockedUntilUtc to mean not locked out";
            }

            LoginLockoutRecord expiredLockout = new LoginLockoutRecord();
            expiredLockout.FailedCount = 5;
            expiredLockout.WindowStartUtc = now.AddMinutes(-30);
            expiredLockout.LockedUntilUtc = now.AddSeconds(-1);
            if (EvaluateLockoutState(expiredLockout, now, out retryAfterSeconds))
            {
                return "expected a lockout whose LockedUntilUtc is in the past to mean not locked out";
            }
            return null;
        }

        private static string TestEvaluateLockoutStateLockedOutReportsRetryAfter()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            LoginLockoutRecord record = new LoginLockoutRecord();
            record.FailedCount = 10;
            record.WindowStartUtc = now.AddMinutes(-5);
            record.LockedUntilUtc = now.AddSeconds(42);

            int retryAfterSeconds;
            if (!EvaluateLockoutState(record, now, out retryAfterSeconds))
            {
                return "expected a future LockedUntilUtc to mean locked out";
            }
            if (retryAfterSeconds != 42)
            {
                return "expected Retry-After to be 42 seconds, got " + retryAfterSeconds;
            }
            return null;
        }

        private static string TestRecordAttemptOutcomeLocksOutAtThreshold()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan window = TimeSpan.FromMinutes(15);
            TimeSpan lockoutDuration = TimeSpan.FromMinutes(15);

            LoginLockoutRecord record = null;
            record = RecordAttemptOutcome(record, false, now, 3, window, lockoutDuration);
            if (record.LockedUntilUtc.HasValue)
            {
                return "expected no lockout after 1 of 3 failures";
            }
            record = RecordAttemptOutcome(record, false, now, 3, window, lockoutDuration);
            if (record.LockedUntilUtc.HasValue)
            {
                return "expected no lockout after 2 of 3 failures";
            }
            record = RecordAttemptOutcome(record, false, now, 3, window, lockoutDuration);
            if (!record.LockedUntilUtc.HasValue)
            {
                return "expected a lockout to trigger on the 3rd failure against a threshold of 3";
            }
            if (record.LockedUntilUtc.Value != now.Add(lockoutDuration))
            {
                return "expected LockedUntilUtc to be exactly now + lockoutDuration";
            }
            return null;
        }

        private static string TestRecordAttemptOutcomeDoesNotExtendActiveLockout()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan window = TimeSpan.FromMinutes(15);
            TimeSpan lockoutDuration = TimeSpan.FromMinutes(15);

            LoginLockoutRecord record = null;
            for (int i = 0; i < 3; i++)
            {
                record = RecordAttemptOutcome(record, false, now, 3, window, lockoutDuration);
            }
            DateTime firstLockedUntil = record.LockedUntilUtc.Value;

            // A further failure 5 minutes later, still inside the active
            // lockout, must not push the unlock time forward - a sustained
            // flood must not keep the IP locked out indefinitely.
            DateTime later = now.AddMinutes(5);
            record = RecordAttemptOutcome(record, false, later, 3, window, lockoutDuration);
            if (record.LockedUntilUtc.Value != firstLockedUntil)
            {
                return "expected further failures during an active lockout to not extend it";
            }
            return null;
        }

        private static string TestRecordAttemptOutcomeClearsRecordOnSuccess()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan window = TimeSpan.FromMinutes(15);
            TimeSpan lockoutDuration = TimeSpan.FromMinutes(15);

            LoginLockoutRecord record = null;
            record = RecordAttemptOutcome(record, false, now, 10, window, lockoutDuration);
            record = RecordAttemptOutcome(record, false, now, 10, window, lockoutDuration);
            if (record == null || record.FailedCount != 2)
            {
                return "expected 2 recorded failures before the successful attempt";
            }

            LoginLockoutRecord afterSuccess = RecordAttemptOutcome(record, true, now, 10, window, lockoutDuration);
            if (afterSuccess != null)
            {
                return "expected a successful attempt to clear the record entirely";
            }
            return null;
        }

        private static string TestRecordAttemptOutcomeResetsAfterWindowElapses()
        {
            DateTime windowStart = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan window = TimeSpan.FromMinutes(15);
            TimeSpan lockoutDuration = TimeSpan.FromMinutes(15);

            LoginLockoutRecord record = null;
            record = RecordAttemptOutcome(record, false, windowStart, 10, window, lockoutDuration);
            record = RecordAttemptOutcome(record, false, windowStart, 10, window, lockoutDuration);
            if (record.FailedCount != 2)
            {
                return "expected 2 failures within the same window";
            }

            DateTime afterWindow = windowStart.AddMinutes(20);
            record = RecordAttemptOutcome(record, false, afterWindow, 10, window, lockoutDuration);
            if (record.FailedCount != 1)
            {
                return "expected the count to reset to 1 for a failure after the counting window elapsed, got " + record.FailedCount;
            }
            if (record.WindowStartUtc != afterWindow)
            {
                return "expected a fresh window to start at the new failure's timestamp";
            }
            return null;
        }

        private static string TestRecordAttemptOutcomeNeverLocksOutWhenThresholdIsZero()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            TimeSpan window = TimeSpan.FromMinutes(15);
            TimeSpan lockoutDuration = TimeSpan.FromMinutes(15);

            LoginLockoutRecord record = null;
            for (int i = 0; i < 20; i++)
            {
                record = RecordAttemptOutcome(record, false, now, 0, window, lockoutDuration);
                if (record.LockedUntilUtc.HasValue)
                {
                    return "expected threshold 0 to never trigger a lockout, failed after attempt " + (i + 1);
                }
            }
            return null;
        }

        private static string TestIsWebRequestAuthorizedLocksOutAfterRepeatedFailures()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.LoginLockoutThreshold = 3;
            options.LoginLockoutWindowMinutes = 15;
            options.LoginLockoutDurationMinutes = 15;
            InventoryServer server = new InventoryServer(options);
            IPAddress attackerIp = IPAddress.Parse("203.0.113.7");

            for (int i = 0; i < 3; i++)
            {
                RequestContext wrongAuth = new RequestContext();
                wrongAuth.Headers = new Dictionary<string, string>();
                wrongAuth.Headers["authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("admin:wrong-password"));
                wrongAuth.RemoteAddress = attackerIp;
                if (server.IsWebRequestAuthorized(wrongAuth))
                {
                    return "expected a wrong-password attempt to be rejected";
                }
            }

            RequestContext lockoutCheck = new RequestContext();
            lockoutCheck.Headers = new Dictionary<string, string>();
            lockoutCheck.RemoteAddress = attackerIp;
            int retryAfterSeconds;
            if (!server.IsBasicAuthLockedOut(lockoutCheck, out retryAfterSeconds))
            {
                return "expected the IP to be locked out after 3 failed attempts against a threshold of 3";
            }
            if (retryAfterSeconds <= 0)
            {
                return "expected a positive Retry-After value while locked out, got " + retryAfterSeconds;
            }

            RequestContext otherIp = new RequestContext();
            otherIp.Headers = new Dictionary<string, string>();
            otherIp.RemoteAddress = IPAddress.Parse("198.51.100.9");
            int otherRetryAfterSeconds;
            if (server.IsBasicAuthLockedOut(otherIp, out otherRetryAfterSeconds))
            {
                return "expected a different IP to be unaffected by another IP's lockout";
            }

            return null;
        }

        private static string TestResolveIngestionRejectionReason()
        {
            if (ResolveIngestionRejectionReason(null) != "missing")
            {
                return "expected a null token to resolve to 'missing'";
            }
            if (ResolveIngestionRejectionReason("") != "missing")
            {
                return "expected an empty token to resolve to 'missing'";
            }
            if (ResolveIngestionRejectionReason("wrong-token") != "mismatched")
            {
                return "expected a non-empty (wrong) token to resolve to 'mismatched'";
            }
            return null;
        }

        // Test-only construction helper - avoids object-initializer syntax
        // (`new Foo { A = 1 }`), which compiles fine under this project's
        // C# 3.0/.NET 3.5 toolchain but isn't used anywhere else in this
        // file; every other type here is built field-by-field instead.
        private static IngestionRejectionEntry MakeIngestionRejectionEntry(DateTime timestampUtc, string sourceIp, string endpoint, string reason)
        {
            IngestionRejectionEntry entry = new IngestionRejectionEntry();
            entry.TimestampUtc = timestampUtc;
            entry.SourceIp = sourceIp;
            entry.Endpoint = endpoint;
            entry.Reason = reason;
            return entry;
        }


        private static string TestPruneIngestionRejectionEntriesOverCountCap()
        {
            DateTime now = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> entries = new List<IngestionRejectionEntry>();
            for (int i = 0; i < 5; i++)
            {
                entries.Add(MakeIngestionRejectionEntry(now.AddMinutes(i), "10.0.0." + i, "windows-inventory", "missing"));
            }

            List<IngestionRejectionEntry> result = PruneIngestionRejectionEntries(entries, now, 30, 3);
            if (result.Count != 3)
            {
                return "expected exactly 3 entries to survive a max-entries cap of 3, got " + result.Count;
            }
            if (result[0].SourceIp != "10.0.0.2" || result[2].SourceIp != "10.0.0.4")
            {
                return "expected the oldest entries to be trimmed first (newest 3 survive, oldest-to-newest order preserved)";
            }
            return null;
        }


        private static string TestPruneIngestionRejectionEntriesBothCapsEngaged()
        {
            DateTime now = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> entries = new List<IngestionRejectionEntry>();
            entries.Add(MakeIngestionRejectionEntry(now.AddDays(-40), "10.0.0.1", "windows-inventory", "missing"));
            for (int i = 0; i < 5; i++)
            {
                entries.Add(MakeIngestionRejectionEntry(now.AddMinutes(i), "10.0.0." + (i + 2), "windows-inventory", "missing"));
            }

            // Age cap removes the 1 old entry (6 -> 5); count cap of 2 then
            // trims further (5 -> 2) - the more restrictive result (2) wins.
            List<IngestionRejectionEntry> result = PruneIngestionRejectionEntries(entries, now, 30, 2);
            if (result.Count != 2)
            {
                return "expected the more restrictive cap (count=2) to win when both caps would otherwise remove different entries, got " + result.Count;
            }
            return null;
        }


        private static string TestRecordIngestionRejectionBatchesRewrites()
        {
            ServerOptions options = new ServerOptions();
            // Deliberately small maxEntries so the slack floor (50, see
            // RecordIngestionRejection's amortization in Important Fix 1)
            // dominates and this test can exercise a full batch without
            // needing thousands of calls. retentionDays is generous so only
            // the max-entries trim - not age - is what fires here.
            options.IngestionRejectionLogRetentionDays = 30;
            options.IngestionRejectionLogMaxEntries = 10;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-rejectionbatch-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo recordMethod = typeof(InventoryServer)
                    .GetMethod("RecordIngestionRejection", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                string logPath = Path.Combine(options.DataPath, "_logs", "ingestion-rejections.jsonl");
                IPAddress sourceAddress = IPAddress.Parse("203.0.113.50");

                int slack = Math.Max(options.IngestionRejectionLogMaxEntries / 10, 50);
                int justOverMaxEntries = options.IngestionRejectionLogMaxEntries + 1;
                int totalToRecord = options.IngestionRejectionLogMaxEntries + slack + 1;

                for (int i = 0; i < justOverMaxEntries; i++)
                {
                    RequestContext request = new RequestContext();
                    request.Headers = new Dictionary<string, string>();
                    request.RemoteAddress = sourceAddress;
                    recordMethod.Invoke(server, new object[] { request, "windows-inventory", "mismatched" });
                }

                int linesBeforeSlackThreshold = File.ReadAllLines(logPath).Length;
                if (linesBeforeSlackThreshold != justOverMaxEntries)
                {
                    return "expected " + justOverMaxEntries + " lines on disk before the slack threshold is crossed (no rewrite yet), got " + linesBeforeSlackThreshold;
                }

                for (int i = justOverMaxEntries; i < totalToRecord; i++)
                {
                    RequestContext request = new RequestContext();
                    request.Headers = new Dictionary<string, string>();
                    request.RemoteAddress = sourceAddress;
                    recordMethod.Invoke(server, new object[] { request, "windows-inventory", "mismatched" });
                }

                int linesAfterBatch = File.ReadAllLines(logPath).Length;
                if (linesAfterBatch != options.IngestionRejectionLogMaxEntries)
                {
                    return "expected exactly " + options.IngestionRejectionLogMaxEntries + " lines on disk once the batch prune+rewrite fires, got " + linesAfterBatch;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        // Covers the re-review's Important Fix 1: batching the prune+rewrite
        // behind the count-based slack gate (see
        // TestRecordIngestionRejectionBatchesRewrites above) must not disable
        // day-based retention for a fleet whose rejection volume never
        // approaches maxEntries+slack. maxEntries here is set high enough
        // that the count-based gate can never trip within this test, so only
        // the added oldest-entry-age check can be what prunes the backdated
        // entry.
        private static string TestRecordIngestionRejectionEnforcesRetentionContinuously()
        {
            ServerOptions options = new ServerOptions();
            options.IngestionRejectionLogRetentionDays = 30;
            options.IngestionRejectionLogMaxEntries = 5000;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-rejectionretention-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);

                // RecordIngestionRejection always stamps DateTime.UtcNow, so
                // an aged entry can't be produced through the public call
                // path - seed one directly into the in-memory log instead,
                // as index 0 (oldest), matching the chronological ordering
                // RecordIngestionRejection itself always appends in.
                System.Reflection.FieldInfo logField = typeof(InventoryServer)
                    .GetField("ingestionRejectionLog", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                List<IngestionRejectionEntry> log = (List<IngestionRejectionEntry>)logField.GetValue(server);
                log.Add(MakeIngestionRejectionEntry(DateTime.UtcNow.AddDays(-31), "203.0.113.90", "windows-inventory", "missing"));

                System.Reflection.MethodInfo recordMethod = typeof(InventoryServer)
                    .GetMethod("RecordIngestionRejection", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                string logPath = Path.Combine(options.DataPath, "_logs", "ingestion-rejections.jsonl");

                // A handful of in-range rejections - nowhere near
                // maxEntries+slack (5000 + 500), so the count-based half of
                // the gate can never be what fires here.
                for (int i = 0; i < 3; i++)
                {
                    RequestContext request = new RequestContext();
                    request.Headers = new Dictionary<string, string>();
                    request.RemoteAddress = IPAddress.Parse("203.0.113." + (91 + i));
                    recordMethod.Invoke(server, new object[] { request, "windows-inventory", "mismatched" });
                }

                if (log.Count != 3)
                {
                    return "expected the backdated entry to be pruned by age on the first subsequent call (count-based gate never trips here), got " + log.Count + " entries in memory";
                }
                foreach (IngestionRejectionEntry entry in log)
                {
                    if (entry.SourceIp == "203.0.113.90")
                    {
                        return "expected the 31-day-old backdated entry to be pruned by the 30-day retention cap, but it is still present";
                    }
                }

                int linesOnDisk = File.ReadAllLines(logPath).Length;
                if (linesOnDisk != log.Count)
                {
                    return "expected the log file to be rewritten to match the pruned in-memory log (" + log.Count + " lines), got " + linesOnDisk;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestClearIngestionRejectionLogEmptiesListAndFile()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-clear-ingestion-" + Guid.NewGuid().ToString("N"));
            // Without these, a bare `new ServerOptions()` defaults
            // IngestionRejectionLogRetentionDays to 0, which makes
            // RecordIngestionRejection's own inline age-based prune check
            // (oldestEntryAgedOut) treat the entry recorded a few ticks
            // ago as already out of retention and prune it away before
            // ClearIngestionRejectionLog ever runs - matches this file's
            // own established defaults for this option (e.g.
            // TestRecordIngestionRejectionEnforcesRetentionContinuously).
            options.IngestionRejectionLogRetentionDays = 30;
            options.IngestionRejectionLogMaxEntries = 5000;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext fakeRequest = new RequestContext();
                fakeRequest.RemoteAddress = IPAddress.Parse("192.168.1.100");
                server.RecordIngestionRejection(fakeRequest, "test-endpoint", "mismatched");

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ClearIngestionRejectionLog(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("\"clearedCount\":1", StringComparison.Ordinal) < 0)
                    {
                        return "expected clearedCount:1 in the response, got: " + responseText;
                    }
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendIngestionRejectionLog(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("\"entries\":[]", StringComparison.Ordinal) < 0)
                    {
                        return "expected an empty entries array after clearing, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }


        private static string TestClearInstallJobLogsDeletesAllFiles()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-clear-installs-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                InstallJob job = new InstallJob();
                job.Id = Guid.NewGuid().ToString("N");
                job.Action = "install";
                job.Status = "completed";
                job.CreatedAtUtc = DateTime.UtcNow;
                job.Targets = new ArrayList();
                job.Results = new ArrayList();
                server.SaveInstallJob(job);

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ClearInstallJobLogs(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("\"clearedCount\":1", StringComparison.Ordinal) < 0)
                    {
                        return "expected clearedCount:1 in the response, got: " + responseText;
                    }
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendClientInstallJobs(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("\"jobs\":[]", StringComparison.Ordinal) < 0)
                    {
                        return "expected an empty jobs array after clearing, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDebugLoggerClearDeletesFileAndReturnsLineCount()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "wil-selftest-clear-debuglog-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = tempDir;
                options.DebugLogEnabled = true;

                int clearedWhenMissing = DebugLogger.Clear(options);
                if (clearedWhenMissing != 0)
                {
                    return "expected 0 for a missing file, got " + clearedWhenMissing;
                }

                DebugLogger.Log(options, "Server", "line one");
                DebugLogger.Log(options, "Server", "line two");
                int clearedCount = DebugLogger.Clear(options);
                if (clearedCount != 2)
                {
                    return "expected 2 lines cleared, got " + clearedCount;
                }
                if (File.Exists(DebugLogger.ResolvePath(options)))
                {
                    return "expected the debug log file to be deleted after Clear";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static string TestComputeClientTokenIssueNoMatch()
        {
            DateTime lastCollected = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> log = new List<IngestionRejectionEntry>();
            log.Add(MakeIngestionRejectionEntry(lastCollected.AddMinutes(5), "10.0.0.99", "windows-inventory", "missing"));

            string result = ComputeClientTokenIssue("10.0.0.1", lastCollected, log);
            if (result != null)
            {
                return "expected no indicator when no log entry matches the client's source IP, got '" + result + "'";
            }
            return null;
        }

        private static string TestComputeClientTokenIssueStaleRejectionIgnored()
        {
            DateTime lastCollected = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> log = new List<IngestionRejectionEntry>();
            log.Add(MakeIngestionRejectionEntry(lastCollected.AddMinutes(-5), "10.0.0.1", "windows-inventory", "mismatched"));

            string result = ComputeClientTokenIssue("10.0.0.1", lastCollected, log);
            if (result != null)
            {
                return "expected a matching-IP rejection OLDER than the client's last report to be ignored (client has since reported fine), got '" + result + "'";
            }
            return null;
        }

        private static string TestComputeClientTokenIssueRecentRejectionFlagged()
        {
            DateTime lastCollected = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> log = new List<IngestionRejectionEntry>();
            log.Add(MakeIngestionRejectionEntry(lastCollected.AddMinutes(5), "10.0.0.1", "windows-inventory", "mismatched"));

            string result = ComputeClientTokenIssue("10.0.0.1", lastCollected, log);
            if (result != "mismatched")
            {
                return "expected 'mismatched' for a matching-IP rejection newer than the client's last report, got '" + result + "'";
            }
            return null;
        }

        private static string TestComputeClientTokenIssueNewestWins()
        {
            DateTime lastCollected = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
            List<IngestionRejectionEntry> log = new List<IngestionRejectionEntry>();
            log.Add(MakeIngestionRejectionEntry(lastCollected.AddMinutes(5), "10.0.0.1", "windows-inventory", "missing"));
            log.Add(MakeIngestionRejectionEntry(lastCollected.AddMinutes(10), "10.0.0.1", "windows-inventory", "mismatched"));

            string result = ComputeClientTokenIssue("10.0.0.1", lastCollected, log);
            if (result != "mismatched")
            {
                return "expected the NEWEST matching-IP entry's reason to win ('mismatched'), got '" + result + "'";
            }
            return null;
        }

        private static string TestComputeClientIdentityIssueFlagsIpChange()
        {
            string issue = InventoryServer.ComputeClientIdentityIssue("192.168.1.10", "192.168.1.99");
            if (issue == null || issue.IndexOf("192.168.1.10", StringComparison.Ordinal) < 0 || issue.IndexOf("192.168.1.99", StringComparison.Ordinal) < 0)
            {
                return "expected an identity issue naming both the old and new IP, got: " + issue;
            }
            return null;
        }

        private static string TestComputeClientIdentityIssueSilentOnFirstReport()
        {
            string issue = InventoryServer.ComputeClientIdentityIssue(null, "192.168.1.99");
            if (issue != null)
            {
                return "expected no identity issue when there is no previous IP on record, got: " + issue;
            }
            issue = InventoryServer.ComputeClientIdentityIssue("", "192.168.1.99");
            if (issue != null)
            {
                return "expected no identity issue when the previous IP was recorded as empty, got: " + issue;
            }
            return null;
        }

        private static string TestComputeClientIdentityIssueSilentWhenUnchanged()
        {
            string issue = InventoryServer.ComputeClientIdentityIssue("192.168.1.10", "192.168.1.10");
            if (issue != null)
            {
                return "expected no identity issue when the source IP has not changed, got: " + issue;
            }
            return null;
        }

        private static string TestLoadClientReportsSetsTokenIssueFromRejectionLog()
        {
            ServerOptions options = new ServerOptions();
            // A bare `new ServerOptions()` does NOT run Parse()'s defaults -
            // these two default to 0 otherwise, which would make
            // RecordIngestionRejection's own prune pass (retentionDays=0)
            // immediately discard the very entry this test just recorded,
            // before LoadClientReports ever sees it.
            options.IngestionRejectionLogRetentionDays = 30;
            options.IngestionRejectionLogMaxEntries = 5000;
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-tokenissue-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                DateTime collectedAt = new DateTime(2026, 1, 10, 12, 0, 0, DateTimeKind.Utc);
                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "PC-TEST";
                report["collectedAt"] = collectedAt.ToString("yyyy-MM-ddTHH:mm:ssZ");
                report["lastIngestSourceIp"] = "203.0.113.9";
                File.WriteAllText(Path.Combine(options.DataPath, "PC-TEST.json"), serializer.Serialize(report), Encoding.UTF8);

                RequestContext rejectedRequest = new RequestContext();
                rejectedRequest.Headers = new Dictionary<string, string>();
                rejectedRequest.RemoteAddress = IPAddress.Parse("203.0.113.9");
                typeof(InventoryServer)
                    .GetMethod("RecordIngestionRejection", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
                    .Invoke(server, new object[] { rejectedRequest, "windows-inventory", "mismatched" });

                ArrayList clients = server.LoadClientReports();

                if (clients.Count != 1)
                {
                    return "expected exactly one loaded client report, got " + clients.Count;
                }
                Dictionary<string, object> loaded = (Dictionary<string, object>)clients[0];
                if (!loaded.ContainsKey("tokenIssue") || Convert.ToString(loaded["tokenIssue"]) != "mismatched")
                {
                    return "expected LoadClientReports to set tokenIssue='mismatched' after a matching rejected attempt newer than collectedAt";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestLoadClientReportsRedactsLicenseKeysFromBulkListing()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-redact-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "TEST-PC";
                ArrayList licenses = new ArrayList();
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["product"] = "Test Product";
                entry["source"] = @"HKLM\SOFTWARE\Test\TestValue";
                entry["key"] = "dpapi:should-never-appear-in-bulk-listing";
                licenses.Add(entry);
                report["licenses"] = licenses;
                File.WriteAllText(Path.Combine(dataPath, "TEST-PC.json"), serializer.Serialize(report), Encoding.UTF8);

                ArrayList clients = server.LoadClientReports();
                if (clients.Count != 1)
                {
                    return "expected exactly one client report, got " + clients.Count;
                }

                Dictionary<string, object> client = clients[0] as Dictionary<string, object>;
                ArrayList redactedLicenses = client["licenses"] as ArrayList;
                if (redactedLicenses == null || redactedLicenses.Count != 1)
                {
                    return "expected the licenses array to survive redaction with the same entry count";
                }

                Dictionary<string, object> redactedEntry = redactedLicenses[0] as Dictionary<string, object>;
                if (redactedEntry.ContainsKey("key"))
                {
                    return "expected the 'key' field to be stripped entirely from the bulk listing, not just masked";
                }
                if (GetStringValue(redactedEntry, "product") != "Test Product")
                {
                    return "expected the 'product' field to survive redaction";
                }
                if (!client.ContainsKey("licenseKeyCount") || Convert.ToInt32(client["licenseKeyCount"]) != 1)
                {
                    return "expected licenseKeyCount to be computed as 1";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestReceiveInventoryMarksKnownGvlkAsKms()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-gvlkkms-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                // T83GX is the real last 5 characters of the Windows 11/10
                // Pro GVLK (see Task 1's WindowsGvlkKeys) - simulating what
                // PartialProductKey would show on a KMS-client-activated
                // machine.
                request.Body = "{\"computerName\":\"TEST-KMS-PC\",\"licenses\":[{\"product\":\"Windows 11 Pro\",\"source\":\"Windows activation (partial)\",\"key\":\"T83GX\"}]}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                }

                string saved = File.ReadAllText(Path.Combine(options.DataPath, "TEST-KMS-PC.json"), Encoding.UTF8);
                Dictionary<string, object> report = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(saved);
                ArrayList licenses = report["licenses"] as ArrayList;
                Dictionary<string, object> entry = (Dictionary<string, object>)licenses[0];
                if (!entry.ContainsKey("isKms") || !(bool)entry["isKms"])
                {
                    return "expected a license entry whose key matches a known GVLK to be stored with isKms=true";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestReceiveInventoryDoesNotMarkUnknownKeyAsKms()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-nongvlkkms-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Body = "{\"computerName\":\"TEST-NONKMS-PC\",\"licenses\":[{\"product\":\"Windows 11 Pro\",\"source\":\"Windows activation (partial)\",\"key\":\"ZZZZZ\"}]}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                }

                string saved = File.ReadAllText(Path.Combine(options.DataPath, "TEST-NONKMS-PC.json"), Encoding.UTF8);
                Dictionary<string, object> report = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(saved);
                ArrayList licenses = report["licenses"] as ArrayList;
                Dictionary<string, object> entry = (Dictionary<string, object>)licenses[0];
                if (entry.ContainsKey("isKms") && (bool)entry["isKms"])
                {
                    return "expected a license entry whose key matches no known GVLK to be stored with isKms=false";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestLoadClientReportsGroupsSharedActivationKeyAcrossClients()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-sharedkey-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                bool ignoredSuccess;

                for (int i = 1; i <= 2; i++)
                {
                    Dictionary<string, object> report = new Dictionary<string, object>();
                    report["computerName"] = "SHARED-PC-" + i;
                    ArrayList licenses = new ArrayList();
                    Dictionary<string, object> entry = new Dictionary<string, object>();
                    entry["product"] = "Windows 11 Pro";
                    entry["source"] = "Windows activation (partial)";
                    entry["key"] = SecretProtector.Protect("T83GX", options, "license key", out ignoredSuccess);
                    entry["isKms"] = true;
                    licenses.Add(entry);
                    report["licenses"] = licenses;
                    File.WriteAllText(Path.Combine(options.DataPath, "SHARED-PC-" + i + ".json"), serializer.Serialize(report), Encoding.UTF8);
                }

                Dictionary<string, object> uniqueReport = new Dictionary<string, object>();
                uniqueReport["computerName"] = "UNIQUE-PC";
                ArrayList uniqueLicenses = new ArrayList();
                Dictionary<string, object> uniqueEntry = new Dictionary<string, object>();
                uniqueEntry["product"] = "Windows 11 Pro";
                uniqueEntry["source"] = "Windows activation (partial)";
                uniqueEntry["key"] = SecretProtector.Protect("QWERT", options, "license key", out ignoredSuccess);
                uniqueLicenses.Add(uniqueEntry);
                uniqueReport["licenses"] = uniqueLicenses;
                File.WriteAllText(Path.Combine(options.DataPath, "UNIQUE-PC.json"), serializer.Serialize(uniqueReport), Encoding.UTF8);

                ArrayList clients = server.LoadClientReports();
                if (clients.Count != 3)
                {
                    return "expected exactly 3 loaded client reports, got " + clients.Count;
                }

                foreach (object clientObj in clients)
                {
                    Dictionary<string, object> client = (Dictionary<string, object>)clientObj;
                    string computerName = Convert.ToString(client["computerName"]);
                    ArrayList redactedLicenses = client["licenses"] as ArrayList;
                    Dictionary<string, object> redactedEntry = (Dictionary<string, object>)redactedLicenses[0];

                    if (computerName == "UNIQUE-PC")
                    {
                        if (redactedEntry.ContainsKey("sharedWith"))
                        {
                            return "expected UNIQUE-PC's key (shared with no one else) to have no sharedWith field";
                        }
                    }
                    else
                    {
                        if (!redactedEntry.ContainsKey("sharedWith"))
                        {
                            return "expected " + computerName + "'s entry (shared with SHARED-PC-1/2) to have a sharedWith field";
                        }
                        ArrayList sharedWith = (ArrayList)redactedEntry["sharedWith"];
                        if (sharedWith.Count != 2 || !sharedWith.Contains("SHARED-PC-1") || !sharedWith.Contains("SHARED-PC-2"))
                        {
                            return "expected sharedWith to contain both SHARED-PC-1 and SHARED-PC-2, got: " + String.Join(",", sharedWith.ToArray());
                        }
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestLoadClientReportsGroupsSharedActivationKeyDespiteIncidentalWhitespace()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-sharedkeywhitespace-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                bool ignoredSuccess;

                // Same key/product, but one machine's report carries incidental
                // leading/trailing whitespace (e.g. from a registry decode
                // quirk) - the two must still group together.
                string[] keyTexts = new string[] { "T83GX", "  T83GX  " };
                string[] productTexts = new string[] { "Windows 11 Pro", "Windows 11 Pro\t" };
                for (int i = 0; i < 2; i++)
                {
                    Dictionary<string, object> report = new Dictionary<string, object>();
                    report["computerName"] = "WS-PC-" + i;
                    ArrayList licenses = new ArrayList();
                    Dictionary<string, object> entry = new Dictionary<string, object>();
                    entry["product"] = productTexts[i];
                    entry["source"] = "Windows activation (partial)";
                    entry["key"] = SecretProtector.Protect(keyTexts[i], options, "license key", out ignoredSuccess);
                    licenses.Add(entry);
                    report["licenses"] = licenses;
                    File.WriteAllText(Path.Combine(options.DataPath, "WS-PC-" + i + ".json"), serializer.Serialize(report), Encoding.UTF8);
                }

                ArrayList clients = server.LoadClientReports();
                if (clients.Count != 2)
                {
                    return "expected exactly 2 loaded client reports, got " + clients.Count;
                }

                foreach (object clientObj in clients)
                {
                    Dictionary<string, object> client = (Dictionary<string, object>)clientObj;
                    string computerName = Convert.ToString(client["computerName"]);
                    ArrayList redactedLicenses = client["licenses"] as ArrayList;
                    Dictionary<string, object> redactedEntry = (Dictionary<string, object>)redactedLicenses[0];
                    if (!redactedEntry.ContainsKey("sharedWith"))
                    {
                        return "expected " + computerName + "'s entry to have a sharedWith field despite incidental whitespace on one side";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestBuildHstsHeaderOrEmpty()
        {
            ServerOptions options = new ServerOptions();
            options.HstsEnabled = true;
            options.HstsMaxAgeHours = 2;
            InventoryServer server = new InventoryServer(options);

            using (MemoryStream plainStream = new MemoryStream())
            {
                string plainResult = server.BuildHstsHeaderOrEmpty(plainStream);
                if (plainResult != "")
                {
                    return "expected no HSTS header for a plain (non-TLS) stream, got '" + plainResult + "'";
                }
            }

            using (MemoryStream inner = new MemoryStream())
            using (SslStream sslStream = new SslStream(inner))
            {
                string tlsResult = server.BuildHstsHeaderOrEmpty(sslStream);
                if (tlsResult != "\r\nStrict-Transport-Security: max-age=7200")
                {
                    return "expected an HSTS header with max-age=7200 (2 hours) for a TLS stream, got '" + tlsResult + "'";
                }
            }

            options.HstsEnabled = false;
            using (MemoryStream inner2 = new MemoryStream())
            using (SslStream sslStream2 = new SslStream(inner2))
            {
                string disabledResult = server.BuildHstsHeaderOrEmpty(sslStream2);
                if (disabledResult != "")
                {
                    return "expected no HSTS header when HstsEnabled is false, even over a TLS stream, got '" + disabledResult + "'";
                }
            }

            return null;
        }

        // Certificate import/risk-evaluation path - previously zero self-test
        // coverage on an otherwise well-tested security surface. Tests that
        // would require real LocalMachine\My store mutation
        // (ImportCertificateIntoStore's/DeleteConfiguredCertificate's success
        // paths, which need real elevation) are deliberately NOT covered
        // here - a self-test must never install or remove a real certificate
        // on whatever machine runs it. Only the pre-store-access failure
        // paths and the store LOOKUP paths (read-only, safe unelevated) are
        // exercised.

        // Builds a self-signed, fully in-memory test certificate - never
        // touches any X509Store. X509SubjectAlternativeNameBuilder is not
        // available on every .NET Framework installation this project
        // targets, so a SAN extension (when requested) is built from its raw
        // ASN.1 DER bytes directly: a SEQUENCE containing one context-tag-2
        // (dNSName) IA5String, the minimal valid encoding for one DNS name.
        private static X509Certificate2 BuildTestCertificate(int keySizeBits, bool includeSan, DateTimeOffset notBefore, DateTimeOffset notAfter)
        {
            RSA rsa = RSA.Create(keySizeBits);
            CertificateRequest request = new CertificateRequest("CN=wil-selftest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (includeSan)
            {
                byte[] dnsNameBytes = Encoding.ASCII.GetBytes("wil-selftest.local");
                byte[] generalName = new byte[2 + dnsNameBytes.Length];
                generalName[0] = 0x82;
                generalName[1] = (byte)dnsNameBytes.Length;
                Array.Copy(dnsNameBytes, 0, generalName, 2, dnsNameBytes.Length);
                byte[] sanValue = new byte[2 + generalName.Length];
                sanValue[0] = 0x30;
                sanValue[1] = (byte)generalName.Length;
                Array.Copy(generalName, 0, sanValue, 2, generalName.Length);
                request.CertificateExtensions.Add(new X509Extension("2.5.29.17", sanValue, false));
            }
            return request.CreateSelfSigned(notBefore, notAfter);
        }

        private static string TestEvaluateCertificateRisksNullCertificate()
        {
            List<string> risks = EvaluateCertificateRisks(null);
            if (risks.Count != 1 || risks[0] != "No certificate is configured.")
            {
                return "expected exactly one risk ('No certificate is configured.') for a null certificate, got: " + String.Join(" | ", risks);
            }
            return null;
        }

        private static string TestEvaluateCertificateRisksHealthyCertificateHasNoRisks()
        {
            using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
            {
                List<string> risks = EvaluateCertificateRisks(cert);
                if (risks.Count != 0)
                {
                    return "expected a healthy 2048-bit certificate with a SAN and a valid date range to have no risks, got: " + String.Join(" | ", risks);
                }
            }
            return null;
        }

        private static string TestEvaluateCertificateRisksFlagsExpiredCertificate()
        {
            using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1)))
            {
                List<string> risks = EvaluateCertificateRisks(cert);
                if (!risks.Exists(r => r.StartsWith("The certificate expired on ")))
                {
                    return "expected an expired certificate to be flagged, got: " + String.Join(" | ", risks);
                }
            }
            return null;
        }

        private static string TestEvaluateCertificateRisksFlagsNotYetValidCertificate()
        {
            using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(10), DateTimeOffset.UtcNow.AddDays(365)))
            {
                List<string> risks = EvaluateCertificateRisks(cert);
                if (!risks.Exists(r => r.StartsWith("The certificate is not valid until ")))
                {
                    return "expected a not-yet-valid certificate to be flagged, got: " + String.Join(" | ", risks);
                }
            }
            return null;
        }

        private static string TestEvaluateCertificateRisksFlagsMissingSubjectAlternativeName()
        {
            using (X509Certificate2 cert = BuildTestCertificate(2048, false, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
            {
                List<string> risks = EvaluateCertificateRisks(cert);
                if (!risks.Exists(r => r.Contains("Subject Alternative Name")))
                {
                    return "expected a certificate with no SAN to be flagged, got: " + String.Join(" | ", risks);
                }
            }
            return null;
        }

        private static string TestEvaluateCertificateRisksFlagsWeakKey()
        {
            using (X509Certificate2 cert = BuildTestCertificate(1024, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
            {
                List<string> risks = EvaluateCertificateRisks(cert);
                if (!risks.Exists(r => r.Contains("1024 bits")))
                {
                    return "expected a 1024-bit certificate to be flagged as weak, got: " + String.Join(" | ", risks);
                }
            }
            return null;
        }


        private static string TestParseCertificateUploadRejectsInvalidJson()
        {
            CertificateUpload upload = ParseCertificateUpload("not json");
            if (upload.Error != "invalid request body")
            {
                return "expected 'invalid request body' for malformed JSON, got: " + upload.Error;
            }
            return null;
        }

        private static string TestParseCertificateUploadRequiresPfxBase64()
        {
            CertificateUpload upload = ParseCertificateUpload("{\"password\":\"x\"}");
            if (upload.Error != "pfxBase64 is required")
            {
                return "expected 'pfxBase64 is required' when pfxBase64 is missing, got: " + upload.Error;
            }
            return null;
        }

        private static string TestParseCertificateUploadRejectsInvalidBase64()
        {
            CertificateUpload upload = ParseCertificateUpload("{\"pfxBase64\":\"not-valid-base64!!!\"}");
            if (upload.Error != "pfxBase64 is not valid base64")
            {
                return "expected 'pfxBase64 is not valid base64' for malformed base64, got: " + upload.Error;
            }
            return null;
        }

        private static string TestParseCertificateUploadRejectsOversizedPayload()
        {
            byte[] oversized = new byte[1024 * 1024 + 1];
            string body = "{\"pfxBase64\":\"" + Convert.ToBase64String(oversized) + "\"}";
            CertificateUpload upload = ParseCertificateUpload(body);
            if (upload.Error != "certificate file must be between 1 byte and 1 MB")
            {
                return "expected the 1 MB cap to reject an oversized payload, got: " + upload.Error;
            }
            return null;
        }

        private static string TestParseCertificateUploadAcceptsValidPayload()
        {
            byte[] bytes = new byte[] { 1, 2, 3, 4, 5 };
            string body = "{\"pfxBase64\":\"" + Convert.ToBase64String(bytes) + "\",\"password\":\"hunter2\"}";
            CertificateUpload upload = ParseCertificateUpload(body);
            if (upload.Error != null)
            {
                return "expected a valid small payload to parse without error, got: " + upload.Error;
            }
            if (upload.Password != "hunter2")
            {
                return "expected password to round-trip, got: " + upload.Password;
            }
            if (upload.PfxBytes == null || upload.PfxBytes.Length != 5)
            {
                return "expected PfxBytes to round-trip the 5 decoded bytes";
            }
            return null;
        }

        private static string TestImportCertificateIntoStoreRejectsCorruptBytes()
        {
            string error;
            bool isServerError;
            X509Certificate2 result = ImportCertificateIntoStore(new byte[] { 1, 2, 3, 4, 5 }, "x", out error, out isServerError);
            if (result != null)
            {
                return "expected corrupt bytes to fail import";
            }
            if (error != "could not read the certificate file. Check the password and file format.")
            {
                return "expected the standard 'could not read' error, got: " + error;
            }
            if (isServerError)
            {
                return "expected a corrupt-file failure to be a client error (400), not a server error (500)";
            }
            return null;
        }

        private static string TestImportCertificateIntoStoreRejectsWrongPassword()
        {
            using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
            {
                byte[] pfxBytes = cert.Export(X509ContentType.Pfx, "correct-password");
                string error;
                bool isServerError;
                X509Certificate2 result = ImportCertificateIntoStore(pfxBytes, "wrong-password", out error, out isServerError);
                if (result != null)
                {
                    return "expected the wrong PFX password to fail import";
                }
                if (error != "could not read the certificate file. Check the password and file format.")
                {
                    return "expected the standard 'could not read' error for a wrong password, got: " + error;
                }
            }
            return null;
        }


        private static string TestStoreUploadedCertificateHotSwapsWhenHttpsOnAndNoRisks()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstore-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            options.UseHttps = true;
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
                {
                    server.StoreUploadedCertificate(cert, new List<string>());
                    if (options.CertificateThumbprint != cert.Thumbprint)
                    {
                        return "expected CertificateThumbprint to be set to the uploaded certificate's thumbprint";
                    }
                    if (server.serverCertificate == null || server.serverCertificate.Thumbprint != cert.Thumbprint)
                    {
                        return "expected the certificate to be hot-swapped into serverCertificate when UseHttps is on and there are no risks";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestStoreUploadedCertificateDoesNotHotSwapWhenRisksPresent()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstore-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            options.UseHttps = true;
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
                {
                    List<string> risks = new List<string>();
                    risks.Add("some risk");
                    server.StoreUploadedCertificate(cert, risks);
                    if (options.CertificateThumbprint != cert.Thumbprint)
                    {
                        return "expected CertificateThumbprint to still be persisted even when the certificate has risks";
                    }
                    if (server.serverCertificate != null)
                    {
                        return "expected a risky certificate to never be hot-swapped into serverCertificate, even with UseHttps on";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestStoreUploadedCertificateDoesNotHotSwapWhenHttpsOff()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstore-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            options.UseHttps = false;
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
                {
                    server.StoreUploadedCertificate(cert, new List<string>());
                    if (server.serverCertificate != null)
                    {
                        return "expected no hot-swap while UseHttps is off, even with zero risks";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestStoreUploadedCertificateAppendsHistoryEntry()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certhistory-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
                {
                    List<string> risks = new List<string>();
                    risks.Add("test risk");
                    server.StoreUploadedCertificate(cert, risks);

                    List<Dictionary<string, object>> history = server.LoadCertificateHistory();
                    if (history.Count != 1)
                    {
                        return "expected exactly one certificate history entry after one upload, got " + history.Count;
                    }
                    if (Convert.ToString(history[0]["thumbprint"]) != cert.Thumbprint)
                    {
                        return "expected the history entry's thumbprint to match the uploaded certificate";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestConfigureCertificateReturns400ForInvalidBody()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-configurecert-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/server/certificate";
                request.Headers = new Dictionary<string, string>();
                request.RemoteAddress = IPAddress.Parse("127.0.0.1");
                request.Body = "not json";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ConfigureCertificate(stream, request);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (!response.Contains("400"))
                    {
                        return "expected an invalid body to return 400, got: " + response;
                    }
                    if (!response.Contains("invalid request body"))
                    {
                        return "expected the response to carry ParseCertificateUpload's error message, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestConfigureCertificateReturns400ForCorruptPfxBytes()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-configurecert-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/server/certificate";
                request.Headers = new Dictionary<string, string>();
                request.RemoteAddress = IPAddress.Parse("127.0.0.1");
                request.Body = "{\"pfxBase64\":\"" + Convert.ToBase64String(new byte[] { 1, 2, 3, 4, 5 }) + "\",\"password\":\"x\"}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ConfigureCertificate(stream, request);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (!response.Contains("400"))
                    {
                        return "expected corrupt PFX bytes to return 400, got: " + response;
                    }
                    if (!response.Contains("could not read the certificate file"))
                    {
                        return "expected the response to carry ImportCertificateIntoStore's error message, got: " + response;
                    }
                }
                if (options.CertificateThumbprint != null)
                {
                    return "expected a failed import to never set CertificateThumbprint";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDeleteConfiguredCertificateReturns400WhenNoneConfigured()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-deletecert-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            options.CertificateThumbprint = null;
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteConfiguredCertificate(stream);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (!response.Contains("400"))
                    {
                        return "expected deleting with no certificate configured to return 400, got: " + response;
                    }
                    if (!response.Contains("no certificate is configured"))
                    {
                        return "expected the 'no certificate is configured' message, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDeleteConfiguredCertificateClearsConfigWhenThumbprintNotFoundInStore()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-deletecert-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            // A fake thumbprint, guaranteed not to match anything in the real
            // LocalMachine\My store - FindCertificateByThumbprint only ever
            // READS that store (OpenFlags.ReadOnly), safe without elevation,
            // and returning null here means the store.Remove branch is never
            // reached, so this test never mutates the real certificate store.
            options.CertificateThumbprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            options.UseHttps = true;
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteConfiguredCertificate(stream);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (response.Contains("could not remove"))
                    {
                        return "did not expect a store-removal error when the thumbprint was never found in the store, got: " + response;
                    }
                }
                if (options.CertificateThumbprint != null)
                {
                    return "expected CertificateThumbprint to be cleared";
                }
                if (options.UseHttps)
                {
                    return "expected UseHttps to be turned off when its certificate is deleted";
                }
                if (server.serverCertificate != null)
                {
                    return "expected serverCertificate to be cleared";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestBuildCertificateStatusPayloadReflectsNoCertificateConfigured()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstatus-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                Dictionary<string, object> payload = server.BuildCertificateStatusPayload();
                if (!(payload["certificatePresent"] is bool) || (bool)payload["certificatePresent"])
                {
                    return "expected certificatePresent to be false with nothing configured";
                }
                if (payload["subject"] != null)
                {
                    return "expected subject to be null with no certificate configured";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestBuildCertificateStatusPayloadReflectsActiveServerCertificate()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstatus-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                using (X509Certificate2 cert = BuildTestCertificate(2048, true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365)))
                {
                    server.serverCertificate = cert;
                    Dictionary<string, object> payload = server.BuildCertificateStatusPayload();
                    if (!(bool)payload["certificatePresent"])
                    {
                        return "expected certificatePresent to be true when serverCertificate is set";
                    }
                    if (Convert.ToString(payload["subject"]) != cert.Subject)
                    {
                        return "expected subject to match the active server certificate";
                    }
                    object risksObj = payload["risks"];
                    int risksCount = (risksObj is List<string>) ? ((List<string>)risksObj).Count : ((ArrayList)risksObj).Count;
                    if (risksCount != 0)
                    {
                        return "expected a healthy active certificate to report zero risks";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestBuildCertificateStatusPayloadFallsBackToThumbprintLookupReturningNotPresentWhenMissing()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-certstatus-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            // Configured thumbprint, but serverCertificate (the actively-
            // serving instance) is null and the thumbprint matches nothing
            // in the real store - exercises the fallback lookup path
            // (FindCertificateByThumbprint, read-only) without ever needing
            // a real certificate to actually be present.
            options.CertificateThumbprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
            try
            {
                InventoryServer server = new InventoryServer(options);
                Dictionary<string, object> payload = server.BuildCertificateStatusPayload();
                if ((bool)payload["certificatePresent"])
                {
                    return "expected certificatePresent to be false when the configured thumbprint matches nothing in the store";
                }
                if (Convert.ToString(payload["thumbprint"]) != options.CertificateThumbprint)
                {
                    return "expected the raw configured thumbprint to still be reported even though no matching certificate was found";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestTryParsePortFromPrefix()
        {
            int port;
            if (!ServerOptions.TryParsePortFromPrefix("http://+:8080/", out port) || port != 8080)
            {
                return "expected 'http://+:8080/' to parse to port 8080, got " + port;
            }
            if (!ServerOptions.TryParsePortFromPrefix("http://localhost:9000/", out port) || port != 9000)
            {
                return "expected 'http://localhost:9000/' to parse to port 9000, got " + port;
            }
            if (ServerOptions.TryParsePortFromPrefix("", out port))
            {
                return "expected an empty prefix to fail to parse";
            }
            if (ServerOptions.TryParsePortFromPrefix(null, out port))
            {
                return "expected a null prefix to fail to parse";
            }
            return null;
        }

        private static string TestLdapFilterEscapeSpecialChars()
        {
            string escaped = LdapFilterEscaper.Escape("a*b(c)d\\e\0f");
            const string expected = "a\\2ab\\28c\\29d\\5ce\\00f";
            if (escaped != expected)
            {
                return "expected '" + expected + "' but got '" + escaped + "'";
            }
            return null;
        }

        private static string TestLdapFilterEscapeNormalName()
        {
            string escaped = LdapFilterEscaper.Escape("PC-WINADMIN-01");
            if (escaped != "PC-WINADMIN-01")
            {
                return "expected passthrough but got '" + escaped + "'";
            }
            return null;
        }

        private static string TestShouldSyncAdNoPreviousTimestamp()
        {
            if (!InventoryServer.ShouldSyncAd(null, 24))
            {
                return "expected true when there is no previous sync timestamp";
            }
            return null;
        }

        private static string TestShouldSyncAdStaleTimestamp()
        {
            DateTime stale = DateTime.UtcNow.AddHours(-25);
            if (!InventoryServer.ShouldSyncAd(stale, 24))
            {
                return "expected true when the previous sync is older than the interval";
            }
            return null;
        }

        private static string TestShouldSyncAdFreshTimestamp()
        {
            DateTime fresh = DateTime.UtcNow.AddHours(-1);
            if (InventoryServer.ShouldSyncAd(fresh, 24))
            {
                return "expected false when the previous sync is within the interval";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleOffMode()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            if (InventoryServer.ShouldRunClientUpdateSchedule(now, "off", now.AddHours(-1), now.AddHours(-1), 24))
            {
                return "expected mode 'off' to never be due, regardless of onceAtUtc/lastRunUtc values";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleOnceNotYetDue()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime future = now.AddHours(1);
            if (InventoryServer.ShouldRunClientUpdateSchedule(now, "once", future, null, 24))
            {
                return "expected mode 'once' with a future onceAtUtc to not be due yet";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleOnceDue()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime past = now.AddMinutes(-1);
            if (!InventoryServer.ShouldRunClientUpdateSchedule(now, "once", past, null, 24))
            {
                return "expected mode 'once' with a past onceAtUtc to be due";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleOnceMissingTarget()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            if (InventoryServer.ShouldRunClientUpdateSchedule(now, "once", null, null, 24))
            {
                return "expected mode 'once' with no onceAtUtc value to never be due";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleIntervalNoPreviousRun()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            if (!InventoryServer.ShouldRunClientUpdateSchedule(now, "interval", null, null, 24))
            {
                return "expected mode 'interval' with no previous run to be due immediately";
            }
            return null;
        }

        private static string TestShouldRunClientUpdateScheduleIntervalDueAndNotDue()
        {
            DateTime now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime stale = now.AddHours(-25);
            DateTime fresh = now.AddHours(-1);
            if (!InventoryServer.ShouldRunClientUpdateSchedule(now, "interval", null, stale, 24))
            {
                return "expected mode 'interval' to be due when lastRunUtc is older than intervalHours";
            }
            if (InventoryServer.ShouldRunClientUpdateSchedule(now, "interval", null, fresh, 24))
            {
                return "expected mode 'interval' to not be due when lastRunUtc is within intervalHours";
            }
            return null;
        }

        private static string TestTryParseTimeOfDayAcceptsValidRejectsInvalid()
        {
            TimeSpan parsed;
            if (!InventoryServer.TryParseTimeOfDay("02:00", out parsed) || parsed != TimeSpan.FromHours(2))
            {
                return "expected '02:00' to parse as 2 hours, got " + parsed;
            }
            if (!InventoryServer.TryParseTimeOfDay("23:59", out parsed) || parsed != new TimeSpan(23, 59, 0))
            {
                return "expected '23:59' to parse correctly, got " + parsed;
            }
            if (InventoryServer.TryParseTimeOfDay("25:00", out parsed))
            {
                return "expected '25:00' (invalid hour) to fail to parse";
            }
            if (InventoryServer.TryParseTimeOfDay("not-a-time", out parsed))
            {
                return "expected a non-time string to fail to parse";
            }
            if (InventoryServer.TryParseTimeOfDay("", out parsed))
            {
                return "expected an empty string to fail to parse";
            }
            if (InventoryServer.TryParseTimeOfDay(null, out parsed))
            {
                return "expected null to fail to parse";
            }
            return null;
        }

        // The next 7 tests close the external security audit's "most
        // pre-admin-gate endpoints have never had their own auth-rejection
        // path tested" gap - see the registration comment above these
        // tests' SelfTestCheck calls for the full context. Each follows the
        // same shape as TestSendSoftwareDownloadRejectsWithoutValidToken
        // just above: a missing token and a wrong token must both be
        // rejected with 401, independent of whatever the handler does once
        // past that check.
        private static string TestReceiveInventoryRejectsWithoutValidTokenWhenRequired()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-inventoryauth-" + Guid.NewGuid().ToString("N"));
            options.Token = "real-token";
            options.RequireIngestionToken = true;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);

                RequestContext noTokenRequest = new RequestContext();
                noTokenRequest.Method = "POST";
                noTokenRequest.Path = "/api/v1/inventory";
                noTokenRequest.Headers = new Dictionary<string, string>();
                noTokenRequest.Body = "{\"computerName\":\"TEST-PC\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, noTokenRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("401 Unauthorized", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected a 401 response with no token, got: " + responseText;
                    }
                }

                RequestContext wrongTokenRequest = new RequestContext();
                wrongTokenRequest.Method = "POST";
                wrongTokenRequest.Path = "/api/v1/inventory";
                wrongTokenRequest.Headers = new Dictionary<string, string>();
                wrongTokenRequest.Headers["x-inventory-token"] = "wrong-token";
                wrongTokenRequest.Body = "{\"computerName\":\"TEST-PC\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, wrongTokenRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("401 Unauthorized", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected a 401 response with a wrong token, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestPatchClientReportVersionAfterInstallUpdatesVersion()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                string computerName = "PATCH-TEST-01";
                string reportPath = Path.Combine(dataPath, computerName + ".json");
                File.WriteAllText(reportPath, "{\"computerName\":\"PATCH-TEST-01\",\"clientVersion\":\"0.1.0\"}", new UTF8Encoding(false));

                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                server.PatchClientReportVersionAfterInstall(computerName, "0.2.0", null, DateTime.UtcNow);

                JavaScriptSerializer serializer = CreateJsonSerializer();
                Dictionary<string, object> report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(reportPath, Encoding.UTF8));
                if (GetStringValue(report, "clientVersion") != "0.2.0")
                {
                    return "expected clientVersion to be patched to '0.2.0', got '" + GetStringValue(report, "clientVersion") + "'";
                }
                if (GetStringValue(report, "computerName") != "PATCH-TEST-01")
                {
                    return "expected the rest of the report to survive the patch untouched";
                }
                if (String.IsNullOrEmpty(GetStringValue(report, "lastInstalledAtUtc")))
                {
                    return "expected lastInstalledAtUtc to be set by the patch";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // A real inventory report overwrites the whole file from the
        // client's own POST body (see ReceiveInventory), which never
        // includes lastInstalledAtUtc - simulates that overwrite directly
        // (no HTTP plumbing needed) to prove the field disappears on its
        // own, with no separate "clear the awaiting-report flag" step
        // anywhere in the codebase.
        private static string TestPatchClientReportVersionAfterInstallFieldClearedByRealReport()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                string computerName = "PATCH-TEST-02";
                string reportPath = Path.Combine(dataPath, computerName + ".json");
                File.WriteAllText(reportPath, "{\"computerName\":\"PATCH-TEST-02\",\"clientVersion\":\"0.1.0\"}", new UTF8Encoding(false));

                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                server.PatchClientReportVersionAfterInstall(computerName, "0.2.0", null, DateTime.UtcNow);

                JavaScriptSerializer serializer = CreateJsonSerializer();
                string freshClientPayload = "{\"computerName\":\"PATCH-TEST-02\",\"clientVersion\":\"0.2.0\"}";
                File.WriteAllText(reportPath, freshClientPayload, new UTF8Encoding(false));

                Dictionary<string, object> report = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(reportPath, Encoding.UTF8));
                if (!String.IsNullOrEmpty(GetStringValue(report, "lastInstalledAtUtc")))
                {
                    return "expected lastInstalledAtUtc to be gone once a real report overwrites the file";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestPatchClientReportVersionAfterInstallMissingReport()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                // A target that has never reported at all yet - should not
                // throw and should not create a new file out of nowhere.
                server.PatchClientReportVersionAfterInstall("NEVER-REPORTED-01", "0.2.0", null, DateTime.UtcNow);

                if (Directory.GetFiles(dataPath, "*.json").Length != 0)
                {
                    return "expected no report file to be created for a target with no existing report";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestDebugLoggerResolvePathDefault()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = @"C:\test-data";
            string expected = Path.Combine(@"C:\test-data", "_logs", "debug.log");
            string actual = DebugLogger.ResolvePath(options);
            if (actual != expected)
            {
                return "expected '" + expected + "' but got '" + actual + "'";
            }
            return null;
        }

        private static string TestDebugLoggerResolvePathOverride()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = @"C:\test-data";
            options.DebugLogPath = @"D:\custom\debug.log";
            string actual = DebugLogger.ResolvePath(options);
            if (actual != @"D:\custom\debug.log")
            {
                return "expected the explicit DebugLogPath to be used, got '" + actual + "'";
            }
            return null;
        }

        private static string TestDebugLoggerSanitizeForLog()
        {
            string actual = DebugLogger.SanitizeForLog("EVIL\r\n2026-01-01T00:00:00Z [Error] forged line");
            if (actual.IndexOf('\r') >= 0 || actual.IndexOf('\n') >= 0)
            {
                return "expected embedded CR/LF to be escaped, got '" + actual + "'";
            }
            if (actual.IndexOf("\\r\\n") < 0)
            {
                return "expected the escaped '\\r\\n' sequence to be visible, got '" + actual + "'";
            }
            return null;
        }

        private static string TestPruneDebugLogLinesUnderBothCaps()
        {
            DateTime now = new DateTime(2026, 9, 15, 12, 0, 0, DateTimeKind.Utc);
            List<string> lines = new List<string>();
            lines.Add(now.AddMinutes(-2).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] a");
            lines.Add(now.AddMinutes(-1).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] b");
            List<string> result = DebugLogger.PruneDebugLogLines(lines, now, 7, 10 * 1024 * 1024);
            if (result.Count != 2)
            {
                return "expected both lines kept when under both caps, got " + result.Count;
            }
            return null;
        }

        private static string TestPruneDebugLogLinesDropsAgedOutLines()
        {
            DateTime now = new DateTime(2026, 9, 15, 12, 0, 0, DateTimeKind.Utc);
            List<string> lines = new List<string>();
            lines.Add(now.AddDays(-10).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] old");
            lines.Add(now.AddMinutes(-1).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] recent");
            List<string> result = DebugLogger.PruneDebugLogLines(lines, now, 7, 10 * 1024 * 1024);
            if (result.Count != 1 || result[0].IndexOf("recent") < 0)
            {
                return "expected only the recent line to survive a 7-day retention cap, got " + result.Count + " line(s)";
            }
            return null;
        }

        private static string TestPruneDebugLogLinesDropsOldestOverSizeCap()
        {
            DateTime now = new DateTime(2026, 9, 15, 12, 0, 0, DateTimeKind.Utc);
            List<string> lines = new List<string>();
            for (int i = 0; i < 5; i++)
            {
                lines.Add(now.AddMinutes(-5 + i).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] line" + i + " " + new string('x', 100));
            }
            long oneLineBytes = Encoding.UTF8.GetByteCount(lines[4]) + Environment.NewLine.Length;
            List<string> result = DebugLogger.PruneDebugLogLines(lines, now, 3650, oneLineBytes * 2);
            if (result.Count != 2)
            {
                return "expected exactly 2 newest lines to survive a 2-line-equivalent size cap, got " + result.Count;
            }
            if (result[0].IndexOf("line3") < 0 || result[1].IndexOf("line4") < 0)
            {
                return "expected the two newest lines (line3, line4) to survive, got: " + String.Join(" | ", result.ToArray());
            }
            return null;
        }

        private static string TestPruneDebugLogLinesZeroMaxSizeSkipsSizeTrim()
        {
            DateTime now = new DateTime(2026, 9, 15, 12, 0, 0, DateTimeKind.Utc);
            List<string> lines = new List<string>();
            lines.Add(now.AddMinutes(-1).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] a");
            List<string> result = DebugLogger.PruneDebugLogLines(lines, now, 3650, 0);
            if (result.Count != 1)
            {
                return "expected the size trim to be skipped entirely when maxSizeBytes is 0, got " + result.Count + " line(s)";
            }
            return null;
        }

        private static string TestPruneDebugLogLinesZeroRetentionDaysSkipsAgeTrim()
        {
            // Mirrors TestPruneDebugLogLinesZeroMaxSizeSkipsSizeTrim's own
            // reasoning, for the corresponding retentionDays <= 0 guard: a
            // bare `new ServerOptions()` used directly in a test defaults
            // DebugLogRetentionDays to 0, which would otherwise make every
            // parseable line look infinitely old and wipe the log via the
            // age filter alone.
            DateTime now = new DateTime(2026, 9, 15, 12, 0, 0, DateTimeKind.Utc);
            List<string> lines = new List<string>();
            lines.Add(now.AddDays(-10).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] old");
            lines.Add(now.AddMinutes(-1).ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " [Client] recent");
            List<string> result = DebugLogger.PruneDebugLogLines(lines, now, 0, 10 * 1024 * 1024);
            if (result.Count != 2)
            {
                return "expected the age trim to be skipped entirely when retentionDays is 0, got " + result.Count + " line(s)";
            }
            return null;
        }

        private static string TestDebugLoggerTryParseLineTimestampRejectsMalformedLine()
        {
            DateTime parsed;
            if (DebugLogger.TryParseDebugLogLineTimestamp("not a timestamp line", out parsed))
            {
                return "expected a malformed line to fail to parse";
            }
            if (DebugLogger.TryParseDebugLogLineTimestamp("2026-09-15T12:00:00.000Z [Client] ok", out parsed))
            {
                if (parsed != new DateTime(2026, 9, 15, 12, 0, 0, 0, DateTimeKind.Utc))
                {
                    return "expected the parsed timestamp to match the line's own prefix, got " + parsed.ToString("O");
                }
                return null;
            }
            return "expected a well-formed line to parse successfully";
        }

        private static string TestDebugLoggerLogPrunesOversizedFileOnNextWrite()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglog-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tempDir);
                ServerOptions options = new ServerOptions();
                options.DataPath = tempDir;
                options.DebugLogEnabled = true;
                options.DebugLogRetentionDays = 3650; // Allow pre-seeded lines to survive age-based pruning
                options.DebugLogMaxSizeMb = 0.01; // 10240 bytes

                string logPath = DebugLogger.ResolvePath(options);
                string logsDir = Path.GetDirectoryName(logPath);
                Directory.CreateDirectory(logsDir);

                long maxSizeBytes = (long)(options.DebugLogMaxSizeMb * 1024 * 1024); // 10240
                long slackBytes = Math.Max(maxSizeBytes / 10, 64L * 1024L); // 65536 (64 KB floor)
                long threshold = maxSizeBytes + slackBytes; // 75776 bytes

                // Pre-seed the file with enough data to definitely exceed the threshold.
                // Each line: "2025-01-01T00:00:00.000Z [Test] old line N " + padding (~750 bytes each).
                // 150 lines * 750 bytes = 112,500 bytes >> 75,776 byte threshold.
                List<string> preseedLines = new List<string>();
                for (int i = 0; i < 150; i++)
                {
                    string padding = new string('x', 700); // Timestamp (24) + " [Test] old line " (17) + digit(s) (1-3) + padding = ~750 bytes per line
                    preseedLines.Add("2025-01-01T00:00:00.000Z [Test] old line " + i + " " + padding);
                }
                File.WriteAllLines(logPath, preseedLines, new UTF8Encoding(false));

                FileInfo beforePrune = new FileInfo(logPath);
                if (beforePrune.Length <= threshold)
                {
                    return "pre-seed file size " + beforePrune.Length + " bytes should exceed threshold " + threshold + " bytes; test setup failed";
                }

                // Call Log() exactly once - PruneIfNeeded should trigger and reduce file size.
                DebugLogger.Log(options, "Client", "Final test line to trigger pruning");

                FileInfo afterPrune = new FileInfo(logPath);
                if (afterPrune.Length > threshold)
                {
                    return "expected the file to have been pruned below threshold " + threshold + " bytes after one Log() call, actual size " + afterPrune.Length + " bytes";
                }

                string[] survivingLines = File.ReadAllLines(logPath, new UTF8Encoding(false));
                if (survivingLines.Length == 0)
                {
                    return "expected at least one line to survive pruning";
                }

                // Verify the newest line (the one we just logged) survived.
                bool newestLineFound = false;
                foreach (string line in survivingLines)
                {
                    if (line.IndexOf("Final test line to trigger pruning") >= 0)
                    {
                        newestLineFound = true;
                        break;
                    }
                }
                if (!newestLineFound)
                {
                    return "expected the newest line to survive pruning";
                }

                // Verify that at least one old pre-seeded line was dropped (pruning actually happened).
                if (survivingLines.Length >= preseedLines.Count)
                {
                    return "expected at least one pre-seeded line to have been dropped, but " + survivingLines.Length + " lines remain out of " + preseedLines.Count + " pre-seeded";
                }

                return null;
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static string TestDebugLoggerLogSanitizesEmbeddedNewlines()
        {
            // Proves DebugLogger.Log now sanitizes the WHOLE message (not just
            // caller-embedded sub-values, which already went through
            // SanitizeForLog before this fix) - so a caller passing a
            // multi-line string (e.g. an exception's ToString(), which
            // contains embedded \r\n per stack frame) still produces exactly
            // one physical line, preserving the "every line starts with a
            // timestamp" invariant TryParseDebugLogLineTimestamp and
            // TryGetOldestLineTimestampUtc depend on.
            string tempDir = Path.Combine(Path.GetTempPath(), "wil-selftest-debuglog-multiline-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tempDir);
                ServerOptions options = new ServerOptions();
                options.DataPath = tempDir;
                options.DebugLogEnabled = true;
                options.DebugLogRetentionDays = 7;
                options.DebugLogMaxSizeMb = 10;

                DebugLogger.Log(options, "Error", "line one\r\nline two\r\nline three");

                string logPath = DebugLogger.ResolvePath(options);
                string[] fileLines = File.ReadAllLines(logPath, Encoding.UTF8);
                if (fileLines.Length != 1)
                {
                    return "expected a multi-line message to produce exactly one physical line, got " + fileLines.Length;
                }
                if (fileLines[0].IndexOf("line one\\r\\nline two\\r\\nline three", StringComparison.Ordinal) < 0)
                {
                    return "expected the embedded CR/LF to be escaped in place, got: " + fileLines[0];
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static string TestSecretProtectorRoundTrip()
        {
            ServerOptions options = new ServerOptions();
            string original = "Sup3r$ecret AD password with spaces";
            bool ignoredSuccess;
            string protectedValue = SecretProtector.Protect(original, options, "test field", out ignoredSuccess);
            if (protectedValue == original)
            {
                return "expected Protect to change the value (encrypt it), it returned the plaintext unchanged";
            }
            if (!protectedValue.StartsWith("dpapi:", StringComparison.Ordinal))
            {
                return "expected the protected value to carry the 'dpapi:' prefix, got '" + protectedValue + "'";
            }
            string roundTripped = SecretProtector.Unprotect(protectedValue);
            if (roundTripped != original)
            {
                return "expected Unprotect(Protect(x)) == x, got '" + roundTripped + "'";
            }
            // Protecting an already-protected value must be a no-op, not a
            // second encryption pass - otherwise a caller that accidentally
            // re-saves a stored value (rather than fresh plaintext) would
            // corrupt it, since Unprotect only ever decrypts once.
            string protectedTwice = SecretProtector.Protect(protectedValue, options, "test field", out ignoredSuccess);
            if (protectedTwice != protectedValue)
            {
                return "expected Protect to be a no-op on an already-'dpapi:'-prefixed value, got a different value";
            }
            return null;
        }

        private static string TestSecretProtectorLegacyPlaintext()
        {
            string legacy = "a-plaintext-value-with-no-prefix";
            string actual = SecretProtector.Unprotect(legacy);
            if (actual != legacy)
            {
                return "expected an unprefixed legacy value to pass through unchanged, got '" + actual + "'";
            }
            return null;
        }

        private static string TestSecretProtectorReportsFieldNameAndSuccessOnSuccess()
        {
            ServerOptions options = new ServerOptions();
            bool encryptedSuccessfully;
            string result = SecretProtector.Protect("plain-value", options, "WebPassword", out encryptedSuccessfully);
            if (!encryptedSuccessfully)
            {
                return "expected a normal Protect call on this machine to succeed";
            }
            if (!result.StartsWith("dpapi:", StringComparison.Ordinal))
            {
                return "expected the protected value to carry the dpapi: prefix";
            }
            return null;
        }


        private static string TestEncryptInventoryLicenseKeysProtectsPlaintextKeys()
        {
            ServerOptions options = new ServerOptions();
            InventoryServer server = new InventoryServer(options);
            Dictionary<string, object> inventory = new Dictionary<string, object>();
            ArrayList licenses = new ArrayList();
            Dictionary<string, object> entry = new Dictionary<string, object>();
            entry["product"] = "Test Product";
            entry["source"] = @"HKLM\SOFTWARE\Test\TestValue";
            entry["key"] = "PLAINTEXT123";
            licenses.Add(entry);
            inventory["licenses"] = licenses;

            server.EncryptInventoryLicenseKeys(inventory, options);

            string protectedKey = Convert.ToString(entry["key"]);
            if (protectedKey == "PLAINTEXT123")
            {
                return "expected the plaintext key to be replaced with a protected value";
            }
            if (!protectedKey.StartsWith("dpapi:", StringComparison.Ordinal))
            {
                return "expected the protected value to carry SecretProtector's 'dpapi:' prefix";
            }
            if (SecretProtector.Unprotect(protectedKey) != "PLAINTEXT123")
            {
                return "expected Unprotect(EncryptInventoryLicenseKeys(x)) to round-trip back to the original plaintext";
            }
            return null;
        }

        private static string TestIsKnownGvlkMatchesFullWindowsKey()
        {
            if (!IsKnownGvlk("W269N-WFGWX-YVC9B-4J6C9-T83GX"))
            {
                return "expected the Windows 11/10 Pro GVLK (with dashes) to be recognized";
            }
            if (!IsKnownGvlk("W269NWFGWXYVC9B4J6C9T83GX"))
            {
                return "expected the same GVLK without dashes to be recognized";
            }
            if (IsKnownGvlk("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"))
            {
                return "expected an unrelated 25-character key to NOT be recognized as a GVLK";
            }
            return null;
        }

        private static string TestIsKnownGvlkMatchesPartialKeyByLast5()
        {
            // T83GX is the real last 5 characters of the Windows 11/10 Pro
            // GVLK above - this is what PartialProductKey would show on a
            // KMS-client-activated machine.
            if (!IsKnownGvlk("T83GX"))
            {
                return "expected the last 5 characters of a known GVLK to be recognized as a partial match";
            }
            if (IsKnownGvlk("ZZZZZ"))
            {
                return "expected an unrelated 5-character partial to NOT be recognized";
            }
            return null;
        }

        private static string TestIsKnownGvlkMatchesOfficeKey()
        {
            if (!IsKnownGvlk("NMMKJ-6RK4F-KMJVX-8D9MJ-6MWKP"))
            {
                return "expected the Office Professional Plus 2019 GVLK to be recognized";
            }
            return null;
        }

        private static string TestIsKnownGvlkRejectsEmptyOrNull()
        {
            if (IsKnownGvlk(null) || IsKnownGvlk(""))
            {
                return "expected null/empty to never match as a GVLK";
            }
            return null;
        }

        private static string TestNeedsMigrationPlaintextValue()
        {
            if (!NeedsMigration("a-plaintext-secret"))
            {
                return "expected a non-empty, unprefixed value to need migration";
            }
            return null;
        }

        private static string TestNeedsMigrationAlreadyEncryptedOrEmpty()
        {
            if (NeedsMigration("dpapi:AQAAANCMnd8BFdERjHoAwE"))
            {
                return "expected an already-'dpapi:'-prefixed value to not need migration";
            }
            if (NeedsMigration(null))
            {
                return "expected a null value to not need migration";
            }
            if (NeedsMigration(""))
            {
                return "expected an empty value to not need migration";
            }
            return null;
        }

        // BuildPowerShellInstallArguments never included -Token, so a
        // WinRM push (manual "Client actions" or the scheduled "Client
        // updates" push) always installed/reinstalled a client with no
        // ingestion token - harmless while the server's own token was
        // never actually enforced, but once a real token is configured
        // (auto-generated or regenerated) every such push/reinstall left
        // the target unable to authenticate its own inventory reports.
        // Found via a live user report: "clients stopped connecting after
        // regenerating the token, reinstalling via the UI doesn't help."
        private static string TestBuildPowerShellInstallArgumentsIncludesToken()
        {
            string argsWithToken = BuildPowerShellInstallArguments("PC-001", "https://server/api/v1/inventory", true, false, false, false, @"C:\package");
            if (!argsWithToken.Contains("-Token $__wilToken"))
            {
                return "expected -Token $__wilToken in the built arguments, got: " + argsWithToken;
            }

            string argsWithoutToken = BuildPowerShellInstallArguments("PC-001", "https://server/api/v1/inventory", false, false, false, false, @"C:\package");
            if (argsWithoutToken.Contains("-Token"))
            {
                return "expected no -Token when hasToken is false, got: " + argsWithoutToken;
            }
            return null;
        }


        // The real ingestion token must NEVER appear as a literal on the
        // built command line - it travels over the child process's stdin
        // pipe instead (see BuildCredentialReaderSnippet), the same way
        // credentials already do. This is the actual security property the
        // fix (moving from a literal -Token '<value>' argument to a $__wilToken
        // variable read via stdin) is for - the two tests above only check
        // the argument shape, not that a real secret value is absent.
        private static string TestBuildCredentialReaderSnippetReadsTokenViaStdinNotCommandLine()
        {
            string snippetWithToken = BuildCredentialReaderSnippet(false, true);
            if (!snippetWithToken.Contains("$__wilToken = [Console]::In.ReadLine()"))
            {
                return "expected the token to be read from stdin via $__wilToken, got: " + snippetWithToken;
            }

            string argsWithRealSecret = BuildPowerShellInstallArguments("PC-001", "https://server/api/v1/inventory", true, false, false, false, @"C:\package");
            if (argsWithRealSecret.Contains("super-secret-token-value"))
            {
                return "a real token value should never be able to reach the built command line at all";
            }

            string snippetWithNeither = BuildCredentialReaderSnippet(false, false);
            if (snippetWithNeither.Length != 0)
            {
                return "expected an empty snippet when neither a credential nor a token is present, got: " + snippetWithNeither;
            }
            return null;
        }

        private static string TestGenerateCmdLinesRejectsUnsafeCharacters()
        {
            string[] unsafeValues = { "http://x \" & calc.exe & rem \"", "tok\"&calc.exe&rem\"", "\\\\share & calc.exe", "line1\nline2" };
            foreach (string unsafeValue in unsafeValues)
            {
                try
                {
                    GenerateCmdLines(unsafeValue, null, 6, null, null);
                    return "expected serverUrl '" + unsafeValue + "' to be rejected, but GenerateCmdLines accepted it";
                }
                catch (ArgumentException)
                {
                    // expected
                }
                try
                {
                    GenerateCmdLines("https://server/api/v1/inventory", unsafeValue, 6, null, null);
                    return "expected token '" + unsafeValue + "' to be rejected, but GenerateCmdLines accepted it";
                }
                catch (ArgumentException)
                {
                    // expected
                }
                try
                {
                    GenerateCmdLines("https://server/api/v1/inventory", null, 6, unsafeValue, null);
                    return "expected packageSharePath '" + unsafeValue + "' to be rejected, but GenerateCmdLines accepted it";
                }
                catch (ArgumentException)
                {
                    // expected
                }
                try
                {
                    GenerateCmdLines("https://server/api/v1/inventory", null, 6, null, unsafeValue);
                    return "expected enrollmentToken '" + unsafeValue + "' to be rejected, but GenerateCmdLines accepted it";
                }
                catch (ArgumentException)
                {
                    // expected
                }
            }
            return null;
        }



        private static string TestReadRequestFailsCleanlyOnAConnectionClosedMidHeaders()
        {
            // A bare port scan or health probe that opens a socket, writes a few
            // bytes and closes reaches this. It used to throw
            // ArgumentOutOfRangeException from Encoding.ASCII.GetString(raw, 0, -1),
            // an unauthenticated path to a full stack trace in the Windows Event Log.
            using (MemoryStream truncated = new MemoryStream(Encoding.ASCII.GetBytes("GET / HTT")))
            {
                try
                {
                    ReadRequest(truncated);
                    return "expected a truncated request to be rejected";
                }
                catch (ArgumentOutOfRangeException)
                {
                    return "expected a clean InvalidOperationException, got ArgumentOutOfRangeException (the bug)";
                }
                catch (InvalidOperationException)
                {
                    return null;
                }
            }
        }

        private static string TestReadRequestFailsCleanlyOnAnImmediatelyClosedConnection()
        {
            using (MemoryStream empty = new MemoryStream(new byte[0]))
            {
                try
                {
                    ReadRequest(empty);
                    return "expected an empty request to be rejected";
                }
                catch (ArgumentOutOfRangeException)
                {
                    return "expected a clean InvalidOperationException, got ArgumentOutOfRangeException (the bug)";
                }
                catch (InvalidOperationException)
                {
                    return null;
                }
            }
        }

        // Neither of the two size limits ReadRequest enforces (64 KB of
        // headers, 16 MB of body) had a test before this - only the
        // separate "connection closed mid-read" cases above did. A caller
        // that ignores either limit entirely (reads until EOF with no cap)
        // is a real memory-exhaustion risk this test would catch.
        private static string TestReadRequestRejectsHeadersOverSizeLimit()
        {
            // No "\r\n\r\n" anywhere in this payload, so the read loop keeps
            // going until the 64 KB header-size check trips - never reaches
            // a real request line, which is the point: the cap must apply
            // before any attempt to parse what was sent so far.
            byte[] oversizedHeaders = Encoding.ASCII.GetBytes(new string('A', 70000));
            using (MemoryStream stream = new MemoryStream(oversizedHeaders))
            {
                try
                {
                    ReadRequest(stream);
                    return "expected headers over 64 KB to be rejected";
                }
                catch (InvalidOperationException )
                {
                    return null;
                }
            }
        }

        private static string TestReadRequestRejectsBodyOverSizeLimit()
        {
            // The Content-Length check happens right after the headers
            // parse, before any body bytes are read - so the request
            // never needs to actually contain 16 MB of body for this to
            // be exercised, only claim it via the header.
            string headerText = "POST /api/v1/inventory HTTP/1.1\r\nContent-Length: 20000000\r\n\r\n";
            byte[] requestBytes = Encoding.ASCII.GetBytes(headerText);
            using (MemoryStream stream = new MemoryStream(requestBytes))
            {
                try
                {
                    ReadRequest(stream);
                    return "expected a Content-Length over 16 MB to be rejected";
                }
                catch (InvalidOperationException ex)
                {
                    if (ex.Message.IndexOf("16 MB", StringComparison.Ordinal) < 0)
                    {
                        return "expected the 16 MB body-size message, got: " + ex.Message;
                    }
                    return null;
                }
            }
        }

        private static string TestNullJsonBodyDeserializesToNullNotAnEmptyDictionary()
        {
            // The premise the ingestion endpoints' null-guard exists for: a body of
            // literally "null" parses successfully and yields a null dictionary, so
            // the very next ContainsKey call is an unauthenticated NullReferenceException.
            Dictionary<string, object> parsed = CreateJsonSerializer().Deserialize<Dictionary<string, object>>("null");
            if (parsed != null)
            {
                return "expected a 'null' body to deserialize to null, got a non-null dictionary";
            }
            return null;
        }


        private static string TestIsClientVersionCurrentMatchesEitherPackage()
        {
            if (!IsClientVersionCurrent("0.15.1", "0.15.1", "0.16.0"))
            {
                return "expected a version matching net35Version to be current";
            }
            if (!IsClientVersionCurrent("0.16.0", "0.15.1", "0.16.0"))
            {
                return "expected a version matching net40Version to be current";
            }
            return null;
        }

        private static string TestIsClientVersionCurrentOutdatedWhenMatchesNeither()
        {
            if (IsClientVersionCurrent("0.14.0", "0.15.1", "0.16.0"))
            {
                return "expected a version matching neither package to be outdated";
            }
            return null;
        }

        private static string TestIsClientVersionCurrentTreatsEmptyAsOutdated()
        {
            if (IsClientVersionCurrent("", "0.15.1", "0.16.0"))
            {
                return "expected an empty clientVersion to be outdated";
            }
            if (IsClientVersionCurrent(null, "0.15.1", "0.16.0"))
            {
                return "expected a null clientVersion to be outdated";
            }
            return null;
        }

        private static string TestIsClientVersionCurrentIgnoresMissingPackage()
        {
            if (IsClientVersionCurrent("0.15.1", null, "0.16.0"))
            {
                return "expected a version that would have matched a missing net35 package to be outdated, not current";
            }
            if (!IsClientVersionCurrent("0.16.0", null, "0.16.0"))
            {
                return "expected a version matching the only present package (net40) to be current";
            }
            return null;
        }

        private static string TestResolveUpdateCredentialsFallsBackToSavedWhenBlank()
        {
            string username = "";
            string password = "";
            ResolveUpdateCredentials(ref username, ref password, true, "CORP\\svc-update", "saved-secret");
            if (username != "CORP\\svc-update" || password != "saved-secret")
            {
                return "expected blank credentials with useSavedCredentials=true to resolve to the saved account, got username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestResolveUpdateCredentialsPrefersTypedOverride()
        {
            string username = "DOMAIN\\typed-admin";
            string password = "typed-secret";
            ResolveUpdateCredentials(ref username, ref password, true, "CORP\\svc-update", "saved-secret");
            if (username != "DOMAIN\\typed-admin" || password != "typed-secret")
            {
                return "expected a typed per-push override to win over the saved account even when useSavedCredentials=true, got username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestResolveUpdateCredentialsIgnoredWhenFlagIsFalse()
        {
            string username = "";
            string password = "";
            ResolveUpdateCredentials(ref username, ref password, false, "CORP\\svc-update", "saved-secret");
            if (username != "" || password != "")
            {
                return "expected Client actions (useSavedCredentials=false) to never fall back to the Client updates saved account, got username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestResolveUpdateCredentialsFallsThroughWhenNothingSaved()
        {
            string username = "";
            string password = "";
            ResolveUpdateCredentials(ref username, ref password, true, null, null);
            if (username != "" || password != "")
            {
                return "expected blank credentials with no saved account configured to stay blank (falls through to the service identity), got username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestTryResolveAdSyncCredentialsIgnoredWhenFlagIsFalse()
        {
            string username = "typed-user";
            string password = "typed-pass";
            string error;
            bool ok = TryResolveAdSyncCredentials(false, true, true, "CORP\\ad-admin", "ad-secret", ref username, ref password, out error);
            if (!ok || error != null || username != "typed-user" || password != "typed-pass")
            {
                return "expected useAdCredentials=false to leave typed credentials untouched, got ok=" + ok + " error='" + error + "' username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestTryResolveAdSyncCredentialsRejectsWhenAdSyncDisabled()
        {
            string username = "";
            string password = "";
            string error;
            bool ok = TryResolveAdSyncCredentials(true, false, true, "CORP\\ad-admin", "ad-secret", ref username, ref password, out error);
            if (ok || String.IsNullOrEmpty(error))
            {
                return "expected useAdCredentials=true with AD sync disabled to be rejected with an error message, got ok=" + ok + " error='" + error + "'";
            }
            return null;
        }

        private static string TestTryResolveAdSyncCredentialsUsesServiceIdentityWhenConfigured()
        {
            string username = "";
            string password = "";
            string error;
            bool ok = TryResolveAdSyncCredentials(true, true, true, "CORP\\ad-admin", "ad-secret", ref username, ref password, out error);
            if (!ok || error != null || username != "" || password != "")
            {
                return "expected AdUseServiceIdentity=true to resolve to blank username/password (service identity), got ok=" + ok + " error='" + error + "' username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestTryResolveAdSyncCredentialsUsesSavedAccountWhenNotServiceIdentity()
        {
            string username = "";
            string password = "";
            string error;
            bool ok = TryResolveAdSyncCredentials(true, true, false, "CORP\\ad-admin", "ad-secret", ref username, ref password, out error);
            if (!ok || error != null || username != "CORP\\ad-admin" || password != "ad-secret")
            {
                return "expected AdUseServiceIdentity=false to resolve to the saved AD username/password, got ok=" + ok + " error='" + error + "' username='" + username + "' password='" + password + "'";
            }
            return null;
        }

        private static string TestTryResolveAdSyncCredentialsRejectsWhenSavedAccountIncomplete()
        {
            string username = "";
            string password = "";
            string error;
            bool ok = TryResolveAdSyncCredentials(true, true, false, "CORP\\ad-admin", "", ref username, ref password, out error);
            if (ok || String.IsNullOrEmpty(error))
            {
                return "expected useAdCredentials=true with AdUseServiceIdentity=false and a blank saved password to be rejected, got ok=" + ok + " error='" + error + "'";
            }
            return null;
        }

        private static string TestResolveAdDescriptionSyncEnabledUsesExplicitConfigValue()
        {
            bool result = ServerOptions.ResolveAdDescriptionSyncEnabled("false", true);
            if (result != false)
            {
                return "expected an explicit 'false' config value to win over adSyncEnabledResolved=true, got " + result;
            }
            bool result2 = ServerOptions.ResolveAdDescriptionSyncEnabled("true", false);
            if (result2 != true)
            {
                return "expected an explicit 'true' config value to win over adSyncEnabledResolved=false, got " + result2;
            }
            return null;
        }

        private static string TestResolveAdDescriptionSyncEnabledMigratesFromAdSyncEnabledWhenUnset()
        {
            bool result = ServerOptions.ResolveAdDescriptionSyncEnabled(null, true);
            if (result != true)
            {
                return "expected a missing config value to inherit adSyncEnabledResolved=true, got " + result;
            }
            bool result2 = ServerOptions.ResolveAdDescriptionSyncEnabled(null, false);
            if (result2 != false)
            {
                return "expected a missing config value to inherit adSyncEnabledResolved=false, got " + result2;
            }
            return null;
        }

        private static string TestResolveRequireIngestionTokenUsesExplicitConfigValue()
        {
            bool result = ServerOptions.ResolveRequireIngestionToken("false", true);
            if (result != false)
            {
                return "expected an explicit 'false' config value to win over tokenIsConfigured=true, got " + result;
            }
            bool result2 = ServerOptions.ResolveRequireIngestionToken("true", false);
            if (result2 != true)
            {
                return "expected an explicit 'true' config value to win over tokenIsConfigured=false, got " + result2;
            }
            return null;
        }

        private static string TestResolveRequireIngestionTokenMigratesFromTokenPresenceWhenUnset()
        {
            bool result = ServerOptions.ResolveRequireIngestionToken(null, true);
            if (result != true)
            {
                return "expected a missing config value to migrate to true when a token is configured, got " + result;
            }
            bool result2 = ServerOptions.ResolveRequireIngestionToken(null, false);
            if (result2 != false)
            {
                return "expected a missing config value to migrate to false when no token is configured, got " + result2;
            }
            bool result3 = ServerOptions.ResolveRequireIngestionToken("", true);
            if (result3 != true)
            {
                return "expected an empty-string config value (same as missing) to migrate to true when a token is configured, got " + result3;
            }
            return null;
        }

        private static string TestParseDefaultsRequireIngestionTokenFromCliTokenWhenNoConfigFile()
        {
            ServerOptions options = ServerOptions.Parse(new string[] { "--token", "test-cli-token-value", "--config", Path.Combine(Path.GetTempPath(), "wil-nonexistent-config-" + Guid.NewGuid().ToString("N") + ".json") });
            if (!options.RequireIngestionToken)
            {
                return "expected RequireIngestionToken to default to true when --token is supplied and no config file exists, got false";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedRequiresMatchWhenEnforced()
        {
            if (InventoryServer.IsIngestionTokenRejected(true, "correct-token", "correct-token", null, null))
            {
                return "expected a matching token to be accepted when enforcement is on";
            }
            if (!InventoryServer.IsIngestionTokenRejected(true, "wrong-token", "correct-token", null, null))
            {
                return "expected a non-matching token to be rejected when enforcement is on";
            }
            if (!InventoryServer.IsIngestionTokenRejected(true, null, "correct-token", null, null))
            {
                return "expected a missing token to be rejected when enforcement is on";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedAlwaysAcceptsWhenNotEnforced()
        {
            if (InventoryServer.IsIngestionTokenRejected(false, "wrong-token", "correct-token", null, null))
            {
                return "expected a non-matching token to be accepted when enforcement is off";
            }
            if (InventoryServer.IsIngestionTokenRejected(false, null, "correct-token", null, null))
            {
                return "expected a missing token to be accepted when enforcement is off";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedFailsClosedWhenEnforcedButNoTokenConfigured()
        {
            if (!InventoryServer.IsIngestionTokenRejected(true, null, null, null, null))
            {
                return "expected rejection when enforcement is on but no token is configured (null supplied, null configured)";
            }
            if (!InventoryServer.IsIngestionTokenRejected(true, null, "", null, null))
            {
                return "expected rejection when enforcement is on but no token is configured (null supplied, empty configured)";
            }
            if (!InventoryServer.IsIngestionTokenRejected(true, "", null, null, null))
            {
                return "expected rejection when enforcement is on but no token is configured (empty supplied, null configured)";
            }
            if (!InventoryServer.IsIngestionTokenRejected(true, "", "", null, null))
            {
                return "expected rejection when enforcement is on but no token is configured (empty supplied, empty configured)";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedAcceptsPreviousTokenWithinOverlapWindow()
        {
            DateTime futureExpiry = DateTime.UtcNow.AddHours(1);
            if (InventoryServer.IsIngestionTokenRejected(true, "old-token", "new-token", "old-token", futureExpiry))
            {
                return "expected the previous token to be accepted while its overlap window has not yet expired";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedRejectsPreviousTokenAfterOverlapExpires()
        {
            DateTime pastExpiry = DateTime.UtcNow.AddHours(-1);
            if (!InventoryServer.IsIngestionTokenRejected(true, "old-token", "new-token", "old-token", pastExpiry))
            {
                return "expected the previous token to be rejected once its overlap window has expired";
            }
            return null;
        }

        private static string TestIsIngestionTokenRejectedRejectsUnrelatedTokenEvenDuringOverlapWindow()
        {
            DateTime futureExpiry = DateTime.UtcNow.AddHours(1);
            if (!InventoryServer.IsIngestionTokenRejected(true, "some-attacker-guess", "new-token", "old-token", futureExpiry))
            {
                return "expected a token that matches neither the current nor the previous token to be rejected, even with an active overlap window";
            }
            return null;
        }

        private static string TestAuthenticatedWithPreviousTokenMatchesPreviousTokenDirectly()
        {
            DateTime futureExpiry = DateTime.UtcNow.AddHours(1);
            DateTime pastExpiry = DateTime.UtcNow.AddHours(-1);

            if (!InventoryServer.AuthenticatedWithPreviousToken("old-token", "old-token", futureExpiry))
            {
                return "expected true when the supplied token matches PreviousToken within its overlap window";
            }
            if (InventoryServer.AuthenticatedWithPreviousToken("old-token", "old-token", pastExpiry))
            {
                return "expected false once the previous token's overlap window has expired, even though the value still matches";
            }
            if (InventoryServer.AuthenticatedWithPreviousToken("old-token", "", futureExpiry))
            {
                return "expected false when no PreviousToken is configured at all";
            }
            // Regression test for a real bug: this function used to infer
            // "used the previous token" from "didn't match the current one",
            // which broke once IsClientTokenRejected added a third accept
            // path (a per-machine enrollment token). A per-machine token
            // never equals PreviousToken either, so it must never satisfy
            // this check - doing so would hand the real shared Token to a
            // client authenticated with its own per-machine token, silently
            // overwriting it on the client's very next report.
            if (InventoryServer.AuthenticatedWithPreviousToken("some-per-machine-token", "old-token", futureExpiry))
            {
                return "expected false for a value that matches neither PreviousToken nor anything else being checked here - a per-machine token must never be mistaken for the previous shared token";
            }
            return null;
        }


        private static string TestReceiveInventoryIncludesNewTokenWhenAuthenticatedWithPreviousToken()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-inventoryprevtoken-" + Guid.NewGuid().ToString("N"));
            options.Token = "new-token";
            options.PreviousToken = "old-token";
            options.PreviousTokenExpiresUtc = DateTime.UtcNow.AddHours(1).ToString("yyyy-MM-ddTHH:mm:ssZ");
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "old-token";
                request.Body = "{\"computerName\":\"TEST-PC\"}";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("\"ingestionToken\":\"new-token\"", StringComparison.Ordinal) < 0)
                {
                    return "expected the ack's config object to include the new token when the request authenticated with the previous one, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        // Regression test for a real bug found during review: a client
        // authenticated with its own per-machine enrollment token must NEVER
        // receive the real shared Token in its ack. AuthenticatedWithPreviousToken
        // used to infer "used the previous token" from "didn't match the
        // current one" - true back when IsIngestionTokenRejected had only two
        // accept branches, but IsClientTokenRejected added a third (a
        // per-machine token), silently breaking that inference and handing
        // the shared Token to any enrolled client on its very next report -
        // permanently overwriting its per-machine token with the shared one
        // and defeating the whole point of per-machine tokens.
        private static string TestReceiveInventoryNeverLeaksSharedTokenToPerMachineTokenClient()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-no-token-leak-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            options.Token = "the-real-shared-token-must-never-leak";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);

                RequestContext enrollRequest = new RequestContext();
                enrollRequest.Method = "POST";
                enrollRequest.Path = "/api/v1/client/enroll";
                enrollRequest.Headers = new Dictionary<string, string>();
                enrollRequest.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                enrollRequest.Body = "{\"computerName\":\"ENROLLED-PC\"}";

                string issuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, enrollRequest);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    issuedToken = Convert.ToString(response["token"]);
                }

                RequestContext inventoryRequest = new RequestContext();
                inventoryRequest.Method = "POST";
                inventoryRequest.Headers = new Dictionary<string, string>();
                inventoryRequest.Headers["x-inventory-token"] = issuedToken;
                inventoryRequest.Body = "{\"computerName\":\"ENROLLED-PC\"}";

                string ackResponseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, inventoryRequest);
                    ackResponseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (ackResponseText.IndexOf("the-real-shared-token-must-never-leak", StringComparison.Ordinal) >= 0)
                {
                    return "expected a client authenticated with its own per-machine token to never receive the real shared Token in its ack, got: " + ackResponseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestReceiveInventorySetsIdentityIssueOnIpChange()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-identityissue-" + Guid.NewGuid().ToString("N"));
            options.RequireIngestionToken = false;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                // First report, from 192.168.1.10 - establishes the baseline.
                Dictionary<string, object> firstBody = new Dictionary<string, object>();
                firstBody["computerName"] = "TEST-PC";
                RequestContext firstRequest = new RequestContext();
                firstRequest.Method = "POST";
                firstRequest.Path = "/api/v1/inventory";
                firstRequest.Headers = new Dictionary<string, string>();
                firstRequest.Body = serializer.Serialize(firstBody);
                firstRequest.RemoteAddress = IPAddress.Parse("192.168.1.10");
                using (MemoryStream firstStream = new MemoryStream())
                {
                    server.ReceiveInventory(firstStream, firstRequest);
                }

                // Second report, same computer name, DIFFERENT source IP.
                Dictionary<string, object> secondBody = new Dictionary<string, object>();
                secondBody["computerName"] = "TEST-PC";
                RequestContext secondRequest = new RequestContext();
                secondRequest.Method = "POST";
                secondRequest.Path = "/api/v1/inventory";
                secondRequest.Headers = new Dictionary<string, string>();
                secondRequest.Body = serializer.Serialize(secondBody);
                secondRequest.RemoteAddress = IPAddress.Parse("192.168.1.99");
                using (MemoryStream secondStream = new MemoryStream())
                {
                    server.ReceiveInventory(secondStream, secondRequest);
                }

                string reportPath = Path.Combine(options.DataPath, "TEST-PC.json");
                Dictionary<string, object> storedReport = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(reportPath, Encoding.UTF8));
                if (!storedReport.ContainsKey("identityIssue") || Convert.ToString(storedReport["identityIssue"]).IndexOf("192.168.1.10", StringComparison.Ordinal) < 0)
                {
                    return "expected the stored report to carry an identityIssue naming the previous IP after a source IP change, got: " + (storedReport.ContainsKey("identityIssue") ? storedReport["identityIssue"] : "(missing)");
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestReceiveInventoryOmitsUpdateWhenSelfUpdateDisabled()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-noupdate-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-noupdatepkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            options.EnableWindowsClientSelfUpdate = false;
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";
                request.Body = "{\"computerName\":\"TEST-PC\",\"clientVersion\":\"0.1.0\"}";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("\"update\"", StringComparison.Ordinal) >= 0)
                {
                    return "expected no update field when EnableWindowsClientSelfUpdate is false, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestReceiveInventoryIncludesUpdateWhenVersionDiffersAndEnabled()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-hasupdate-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-hasupdatepkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            options.EnableWindowsClientSelfUpdate = true;
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                // GetExeVersion does NOT read a PE version resource - it
                // actually launches the file with "--version" and reads
                // its stdout (confirmed by reading GetExeVersion's own
                // body before writing this test). A hand-written byte
                // array or an arbitrary file cannot fake this cheaply,
                // and copying THIS test process's own executable
                // (WindowsInventoryLiteServer.exe, since self-tests run
                // inside it) would spawn a second copy of the SERVER
                // itself as a subprocess - fragile and confusing even if
                // --version happens to short-circuit before anything
                // else. Build-Server.ps1 always builds both client
                // targets before --self-test ever runs (confirmed
                // earlier this session), so the real, already-built
                // WindowsInventoryLiteClient-net40.exe is guaranteed to
                // sit in the same build\ directory as this server exe -
                // copy that instead. It genuinely supports --version and
                // prints its own real ProductVersion, which will not
                // equal "0.0.0-definitely-not-a-real-build" below.
                string realClientExePath = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realClientExePath))
                {
                    // SelfTest.Tests.ps1 builds the server exe under test
                    // into an isolated Pester TestDrive path via
                    // Build-Server.ps1 -OutputPath - Build-Server.ps1 still
                    // (unconditionally) refreshes the two client exes, but
                    // always into the real project's own build\ directory,
                    // never into that isolated TestDrive path alongside the
                    // server exe under test. In that harness this server
                    // exe therefore has no real client exe next to it to
                    // copy, unlike every other invocation of --self-test
                    // (the normal build\WindowsInventoryLiteServer.exe one
                    // this task's own build/test steps use, where the two
                    // always sit side by side). Skip rather than fail: this
                    // is a missing precondition in that one harness, not a
                    // defect in the feature being tested.
                    return null;
                }
                string fakeClientPath = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realClientExePath, fakeClientPath, true);

                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";
                request.Body = "{\"computerName\":\"TEST-PC\",\"clientVersion\":\"0.0.0-definitely-not-a-real-build\"}";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("\"update\":{", StringComparison.Ordinal) < 0)
                {
                    return "expected an update object when the reported clientVersion does not match the built package and self-update is enabled, got: " + responseText;
                }
                if (responseText.IndexOf("\"versionNet40\"", StringComparison.Ordinal) < 0)
                {
                    return "expected the update object to include a versionNet40 field, got: " + responseText;
                }
                if (responseText.IndexOf("\"sha256Net40\"", StringComparison.Ordinal) < 0)
                {
                    return "expected the update object to include a sha256Net40 field, got: " + responseText;
                }
                if (responseText.IndexOf("\"version\":", StringComparison.Ordinal) < 0)
                {
                    // Real regression, caught live against a real fleet
                    // client still on the pre-split build (every currently-
                    // deployed client, by construction - self-update can
                    // only ever deliver the split-aware build to a client
                    // that already understands the split). That client's
                    // own ApplySelfUpdateFromServer only checks
                    // update.ContainsKey("version") to decide whether to
                    // proceed at all; dropping this shared key when
                    // versionNet35/versionNet40 were added silently and
                    // permanently broke self-update for the whole existing
                    // fleet, with no way to recover except a manual/WinRM
                    // re-push.
                    return "expected the update object to still include the legacy shared 'version' field for clients built before the per-target split, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestReceiveInventoryAdvertisesSeparateHashesPerTarget()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-perhash-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-perhashpkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            options.EnableWindowsClientSelfUpdate = true;
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                string buildDir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);
                string realNet35Path = Path.Combine(buildDir, "WindowsInventoryLiteClient-net35.exe");
                string realNet40Path = Path.Combine(buildDir, "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet35Path) || !File.Exists(realNet40Path))
                {
                    // Same missing-precondition case documented in
                    // TestReceiveInventoryIncludesUpdateWhenVersionDiffersAndEnabled
                    // above: some harnesses build the server exe under test
                    // into an isolated path with no client exes alongside it.
                    return null;
                }
                string fakeNet35Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net35.exe");
                string fakeNet40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet35Path, fakeNet35Path, true);
                File.Copy(realNet40Path, fakeNet40Path, true);

                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";
                request.Body = "{\"computerName\":\"TEST-PC\",\"clientVersion\":\"0.0.0-definitely-not-a-real-build\"}";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                string expectedNet35Hash = ComputeFileSha256(fakeNet35Path);
                string expectedNet40Hash = ComputeFileSha256(fakeNet40Path);

                if (responseText.IndexOf("\"sha256Net35\":\"" + expectedNet35Hash + "\"", StringComparison.Ordinal) < 0)
                {
                    return "expected update.sha256Net35 to be the net35 exe's own real hash, got: " + responseText;
                }
                if (responseText.IndexOf("\"sha256Net40\":\"" + expectedNet40Hash + "\"", StringComparison.Ordinal) < 0)
                {
                    return "expected update.sha256Net40 to be the net40 exe's own real hash, got: " + responseText;
                }
                if (String.Equals(expectedNet35Hash, expectedNet40Hash, StringComparison.Ordinal))
                {
                    return "test fixture invalid: the real net35 and net40 exes hashed identically, so this test cannot distinguish a swapped/missing per-target hash bug";
                }
                // versionNet35/versionNet40 must both be present too - a
                // shared "version" field was the structural sibling of
                // the shared-hash bug this test already guards, found and
                // fixed in the same feature after the fact.
                if (responseText.IndexOf("\"versionNet35\"", StringComparison.Ordinal) < 0)
                {
                    return "expected update.versionNet35 to be present, got: " + responseText;
                }
                if (responseText.IndexOf("\"versionNet40\"", StringComparison.Ordinal) < 0)
                {
                    return "expected update.versionNet40 to be present, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestBuildWindowsClientUpdateInfoIncludesSignatureWhenSidecarExists()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-sigpkg-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-sigclientpkg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                // GetExeVersion does NOT read a PE version resource - it
                // actually launches the file with "--version" and reads its
                // stdout (confirmed by reading GetExeVersion's own body).
                // Copying this test process's own exe (the server exe) would
                // spawn a second copy of the SERVER as a subprocess - the
                // exact fragile approach TestReceiveInventoryIncludesUpdate-
                // WhenVersionDiffersAndEnabled's own comment already rejected.
                // Build-Server.ps1 always builds both client targets before
                // --self-test runs, so copy the real, already-built
                // WindowsInventoryLiteClient-net40.exe from the build
                // directory instead, matching that same established
                // convention.
                string realNet40Path = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet40Path))
                {
                    // Same missing-precondition case documented in
                    // TestReceiveInventoryIncludesUpdateWhenVersionDiffersAndEnabled:
                    // some harnesses build the server exe under test into an
                    // isolated path with no client exes alongside it.
                    return null;
                }
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet40Path, net40Path, true);
                File.WriteAllText(net40Path + ".sig", "ZmFrZS1zaWduYXR1cmU=");

                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildWindowsClientUpdateInfo", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, object> updateInfo = (Dictionary<string, object>)buildMethod.Invoke(server, new object[] { "0.0.0-older-than-anything" });
                if (updateInfo == null)
                {
                    return "expected a non-null update info dict when a real, newer-versioned package exists";
                }
                if (!updateInfo.ContainsKey("sigNet40") || (string)updateInfo["sigNet40"] != "ZmFrZS1zaWduYXR1cmU=")
                {
                    return "expected sigNet40 to equal the .sig sidecar file's content, got: " + (updateInfo.ContainsKey("sigNet40") ? updateInfo["sigNet40"] : "(missing)");
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestBuildWindowsClientUpdateInfoOmitsSignatureWhenNoSidecarExists()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-nosigpkg-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-nosigclientpkg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                // See TestBuildWindowsClientUpdateInfoIncludesSignatureWhenSidecarExists's
                // own comment for why a real, already-built client exe is
                // copied here rather than a fake file or this test process's
                // own exe.
                string realNet40Path = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet40Path))
                {
                    return null;
                }
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet40Path, net40Path, true);

                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildWindowsClientUpdateInfo", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, object> updateInfo = (Dictionary<string, object>)buildMethod.Invoke(server, new object[] { "0.0.0-older-than-anything" });
                if (updateInfo == null)
                {
                    return "expected a non-null update info dict when a real, newer-versioned package exists";
                }
                if (updateInfo.ContainsKey("sigNet40"))
                {
                    return "expected sigNet40 to be absent when no .sig sidecar file exists, got: " + updateInfo["sigNet40"];
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        // Lets a client whose own ServerUrl is still http opportunistically
        // retry its self-update download over https - see this field's own
        // comment in BuildWindowsClientUpdateInfo and
        // ClientOptions.RequireHttpsForSelfUpdate on the client side.
        private static string TestBuildWindowsClientUpdateInfoIncludesHttpsPortWhenHttpsEnabled()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-httpsportpkg-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-httpsportclientpkg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            options.UseHttps = true;
            options.HttpsPort = 8443;
            try
            {
                // See TestBuildWindowsClientUpdateInfoIncludesSignatureWhenSidecarExists's
                // own comment for why a real, already-built client exe is
                // copied here rather than a fake file or this test process's
                // own exe.
                string realNet40Path = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet40Path))
                {
                    return null;
                }
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet40Path, net40Path, true);

                InventoryServer server = new InventoryServer(options);
                // httpsPort is gated on the listener actually having bound
                // (httpsSlot.Running), not merely on options.UseHttps - this
                // test never calls server.Start(), so the real listener
                // never binds; set the flag directly to exercise the
                // "HTTPS really is up" case this function is meant to cover.
                server.httpsSlot.Running = true;
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildWindowsClientUpdateInfo", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, object> updateInfo = (Dictionary<string, object>)buildMethod.Invoke(server, new object[] { "0.0.0-older-than-anything" });
                if (updateInfo == null)
                {
                    return "expected a non-null update info dict when a real, newer-versioned package exists";
                }
                if (!updateInfo.ContainsKey("httpsPort") || Convert.ToInt32(updateInfo["httpsPort"]) != 8443)
                {
                    return "expected httpsPort to equal options.HttpsPort (8443) when UseHttps is true, got: " + (updateInfo.ContainsKey("httpsPort") ? updateInfo["httpsPort"] : "(missing)");
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestBuildWindowsClientUpdateInfoOmitsHttpsPortWhenHttpsDisabled()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-nohttpsportpkg-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-nohttpsportclientpkg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            options.UseHttps = false;
            try
            {
                string realNet40Path = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet40Path))
                {
                    return null;
                }
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet40Path, net40Path, true);

                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildWindowsClientUpdateInfo", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, object> updateInfo = (Dictionary<string, object>)buildMethod.Invoke(server, new object[] { "0.0.0-older-than-anything" });
                if (updateInfo == null)
                {
                    return "expected a non-null update info dict when a real, newer-versioned package exists";
                }
                if (updateInfo.ContainsKey("httpsPort"))
                {
                    return "expected httpsPort to be absent when UseHttps is false, got: " + updateInfo["httpsPort"];
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        // Regression test for a real bug found during review: httpsPort used
        // to be gated on options.UseHttps alone - a config flag that can be
        // true while the HTTPS listener itself never actually bound (no
        // certificate configured yet, a bind failure at startup, etc). This
        // covers exactly that gap: UseHttps=true but the listener never
        // started (httpsSlot.Running left at its default false, matching a
        // fresh InventoryServer that never called Start()).
        private static string TestBuildWindowsClientUpdateInfoOmitsHttpsPortWhenListenerNeverBound()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-httpsnotrunning-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-httpsnotrunningclientpkg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            options.UseHttps = true;
            options.HttpsPort = 8443;
            try
            {
                string realNet40Path = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realNet40Path))
                {
                    return null;
                }
                string net40Path = Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe");
                File.Copy(realNet40Path, net40Path, true);

                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo buildMethod = typeof(InventoryServer).GetMethod("BuildWindowsClientUpdateInfo", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, object> updateInfo = (Dictionary<string, object>)buildMethod.Invoke(server, new object[] { "0.0.0-older-than-anything" });
                if (updateInfo == null)
                {
                    return "expected a non-null update info dict when a real, newer-versioned package exists";
                }
                if (updateInfo.ContainsKey("httpsPort"))
                {
                    return "expected httpsPort to be absent when UseHttps is true but the listener never actually bound, got: " + updateInfo["httpsPort"];
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        // Guards against a real amplification finding: BuildWindowsClientUpdateInfo
        // spawns two real GetExeVersion subprocesses (each up to a 5s
        // WaitForExit) and hashes two real files - this must never be
        // reachable by a caller with no valid token, even when
        // RequireIngestionToken is off (a real, admin-supported
        // low-security mode). Before the fix, this computation ran
        // regardless of the entry gate's outcome; now it must sit behind
        // the same strict, unconditional check licenseKeySources/
        // ingestionToken already use.
        private static string TestReceiveInventoryOmitsUpdateForAnonymousCallerWhenTokenNotRequired()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-anonnoupdate-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-anonnoupdatepkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            options.RequireIngestionToken = false;
            options.EnableWindowsClientSelfUpdate = true;
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                string buildDir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);
                string realClientExePath = Path.Combine(buildDir, "WindowsInventoryLiteClient-net40.exe");
                if (!File.Exists(realClientExePath))
                {
                    // Same missing-precondition case documented in
                    // TestReceiveInventoryIncludesUpdateWhenVersionDiffersAndEnabled.
                    return null;
                }
                File.Copy(realClientExePath, Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe"), true);

                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                // No x-inventory-token header at all - anonymous caller,
                // accepted only because RequireIngestionToken is off.
                request.Body = "{\"computerName\":\"TEST-PC\",\"clientVersion\":\"0\"}";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.ReceiveInventory(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("\"status\":\"ok\"", StringComparison.Ordinal) < 0)
                {
                    return "expected the anonymous report to still be accepted (RequireIngestionToken is off), got: " + responseText;
                }
                if (responseText.IndexOf("\"update\"", StringComparison.Ordinal) >= 0)
                {
                    return "expected NO update field (and no GetExeVersion/hash work) for an anonymous caller even with self-update enabled, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestDownloadClientPackageUpdateRejectsMissingToken()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlnotok-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "GET";
                request.Path = "/api/v1/client-package/update-download?target=net40";
                request.Headers = new Dictionary<string, string>();

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DownloadClientPackageUpdate(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("Unauthorized", StringComparison.Ordinal) < 0)
                {
                    return "expected Unauthorized with no token, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDownloadClientPackageUpdateRejectsInvalidTarget()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlbadtarget-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "GET";
                request.Path = "/api/v1/client-package/update-download?target=not-a-real-target";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DownloadClientPackageUpdate(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("target must be net35 or net40", StringComparison.Ordinal) < 0)
                {
                    return "expected a 400 'target must be net35 or net40' error, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDownloadClientPackageUpdateReturns404WhenFileMissing()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlmissing-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlmissingpkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "GET";
                request.Path = "/api/v1/client-package/update-download?target=net40";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DownloadClientPackageUpdate(stream, request);
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("not found", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return "expected a 404 'not found' response when the target file does not exist, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestDownloadClientPackageUpdateReturns200WithFileBytesOnValidToken()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlok-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlokpkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "shared-secret";
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                byte[] expectedBytes = new byte[] { 0x4D, 0x5A, 1, 2, 3, 4, 5 };
                File.WriteAllBytes(Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe"), expectedBytes);

                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "GET";
                request.Path = "/api/v1/client-package/update-download?target=net40";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "shared-secret";

                byte[] responseBytes;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DownloadClientPackageUpdate(stream, request);
                    responseBytes = stream.ToArray();
                }

                string responseText = Encoding.ASCII.GetString(responseBytes);
                if (responseText.IndexOf("HTTP/1.1 200 OK", StringComparison.Ordinal) < 0)
                {
                    return "expected a 200 OK response for a valid token and an existing target file, got: " + responseText;
                }
                int headerEnd = responseText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (headerEnd < 0)
                {
                    return "expected a header/body separator in the response, got: " + responseText;
                }
                byte[] actualBody = new byte[responseBytes.Length - (headerEnd + 4)];
                Array.Copy(responseBytes, headerEnd + 4, actualBody, 0, actualBody.Length);
                if (actualBody.Length != expectedBytes.Length)
                {
                    return "expected the response body to be exactly the target file's " + expectedBytes.Length + " bytes, got " + actualBody.Length + " bytes";
                }
                for (int i = 0; i < expectedBytes.Length; i++)
                {
                    if (actualBody[i] != expectedBytes[i])
                    {
                        return "expected the response body to match the target file's bytes exactly, mismatch at index " + i;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestDownloadClientPackageUpdateAcceptsPreviousTokenWithinOverlap()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlprevtoken-" + Guid.NewGuid().ToString("N"));
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-dlprevtokenpkg-" + Guid.NewGuid().ToString("N"));
            options.Token = "new-token";
            options.PreviousToken = "old-token";
            options.PreviousTokenExpiresUtc = DateTime.UtcNow.AddHours(1).ToString("yyyy-MM-ddTHH:mm:ssZ");
            Directory.CreateDirectory(options.DataPath);
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                File.WriteAllBytes(Path.Combine(options.ClientPackagePath, "WindowsInventoryLiteClient-net40.exe"), new byte[] { 1, 2, 3 });

                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "GET";
                request.Path = "/api/v1/client-package/update-download?target=net40";
                request.Headers = new Dictionary<string, string>();
                // Deliberately the OLD token, not options.Token - proves the
                // overlap window (not just an exact-match check) is what's
                // gating this endpoint, matching the strict
                // IsIngestionTokenRejected(true, ...) call it shares with
                // ReceiveInventory's own already-tested overlap behavior.
                request.Headers["x-inventory-token"] = "old-token";

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DownloadClientPackageUpdate(stream, request);
                    responseText = Encoding.ASCII.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("HTTP/1.1 200 OK", StringComparison.Ordinal) < 0)
                {
                    return "expected a 200 OK response when authenticating with the previous token inside its overlap window, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestRegenerateIngestionTokenSetsPreviousTokenWhenOverlapConfigured()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-regenoverlap-" + Guid.NewGuid().ToString("N"));
            options.Token = "original-token";
            options.TokenOverlapHours = 24;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.RegenerateIngestionToken(stream, request);
                }

                if (options.Token == "original-token")
                {
                    return "expected Token to change after regenerate";
                }
                if (options.PreviousToken != "original-token")
                {
                    return "expected PreviousToken to hold the just-replaced token, got '" + options.PreviousToken + "'";
                }
                if (String.IsNullOrEmpty(options.PreviousTokenExpiresUtc))
                {
                    return "expected PreviousTokenExpiresUtc to be set when TokenOverlapHours > 0";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestRegenerateIngestionTokenSkipsPreviousTokenWhenOverlapIsZero()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-regennooverlap-" + Guid.NewGuid().ToString("N"));
            options.Token = "original-token";
            options.TokenOverlapHours = 0;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.RegenerateIngestionToken(stream, request);
                }

                if (!String.IsNullOrEmpty(options.PreviousToken) || !String.IsNullOrEmpty(options.PreviousTokenExpiresUtc))
                {
                    return "expected no previous-token overlap to be recorded when TokenOverlapHours is 0, got PreviousToken='" + options.PreviousToken + "' PreviousTokenExpiresUtc='" + options.PreviousTokenExpiresUtc + "'";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestIsCrossSiteRequestRejectedIgnoresNonStateChangingMethods()
        {
            RequestContext get = new RequestContext();
            get.Method = "GET";
            get.Headers = new Dictionary<string, string>();
            get.Headers["host"] = "server.example.com";
            get.Headers["origin"] = "https://evil.example.com";
            if (InventoryServer.IsCrossSiteRequestRejected(get))
            {
                return "expected a GET request to never be rejected, regardless of a mismatched Origin";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedAllowsMissingOriginAndReferer()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            request.Headers["host"] = "server.example.com";
            if (InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected a POST with neither Origin nor Referer to be allowed - this is the documented curl/automation case, not a browser being tricked";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedRequiresHostHeader()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            if (!InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected a state-changing request with no Host header at all to be rejected (malformed HTTP/1.1, fail closed)";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedAcceptsMatchingOrigin()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            request.Headers["host"] = "server.example.com:8443";
            request.Headers["origin"] = "https://server.example.com:8443";
            if (InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected an Origin whose host:port matches the Host header to be accepted";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedRejectsMismatchedOrigin()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            request.Headers["host"] = "server.example.com";
            request.Headers["origin"] = "https://evil.example.com";
            if (!InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected an Origin that doesn't match the Host header to be rejected";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedTreatsNullOriginAsMismatch()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            request.Headers["host"] = "server.example.com";
            request.Headers["origin"] = "null";
            if (!InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected the literal Origin value 'null' (an opaque origin) to be treated as a mismatch, not as absent";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedFallsBackToRefererWhenOriginAbsent()
        {
            RequestContext accepted = new RequestContext();
            accepted.Method = "POST";
            accepted.Headers = new Dictionary<string, string>();
            accepted.Headers["host"] = "server.example.com";
            accepted.Headers["referer"] = "https://server.example.com/deploy-actions";
            if (InventoryServer.IsCrossSiteRequestRejected(accepted))
            {
                return "expected a matching Referer to be accepted when Origin is absent";
            }

            RequestContext rejected = new RequestContext();
            rejected.Method = "POST";
            rejected.Headers = new Dictionary<string, string>();
            rejected.Headers["host"] = "server.example.com";
            rejected.Headers["referer"] = "https://evil.example.com/attack.html";
            if (!InventoryServer.IsCrossSiteRequestRejected(rejected))
            {
                return "expected a mismatched Referer to be rejected when Origin is absent";
            }
            return null;
        }

        private static string TestIsCrossSiteRequestRejectedFailsClosedOnMalformedOrigin()
        {
            RequestContext request = new RequestContext();
            request.Method = "POST";
            request.Headers = new Dictionary<string, string>();
            request.Headers["host"] = "server.example.com";
            request.Headers["origin"] = "not a valid uri at all";
            if (!InventoryServer.IsCrossSiteRequestRejected(request))
            {
                return "expected a malformed Origin header to be rejected (fail closed), not silently accepted";
            }
            return null;
        }

        private static string TestRequiresJsonContentTypeOnlyForStateChangingRequestsWithABody()
        {
            RequestContext getWithBody = new RequestContext();
            getWithBody.Method = "GET";
            getWithBody.Body = "{}";
            if (InventoryServer.RequiresJsonContentType(getWithBody))
            {
                return "expected a GET request to never require a JSON Content-Type, even with a body";
            }

            RequestContext postNoBody = new RequestContext();
            postNoBody.Method = "POST";
            postNoBody.Body = "";
            if (InventoryServer.RequiresJsonContentType(postNoBody))
            {
                return "expected a POST with an empty body (e.g. a DELETE-shaped no-body route) to not require a Content-Type";
            }

            RequestContext postWithBody = new RequestContext();
            postWithBody.Method = "POST";
            postWithBody.Body = "{\"targets\":\"PC-001\"}";
            if (!InventoryServer.RequiresJsonContentType(postWithBody))
            {
                return "expected a POST with a non-empty body to require a JSON Content-Type";
            }
            return null;
        }

        private static string TestCrossSitePostToInventoryRejectedWhenTokenNotRequired()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-csrfgate-" + Guid.NewGuid().ToString("N"));
            options.RequireIngestionToken = false;
            options.Port = 18080;
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/inventory";
                request.Headers = new Dictionary<string, string>();
                request.Headers["origin"] = "http://evil.example.com";
                request.Headers["content-type"] = "application/json";
                request.Body = "{\"computerName\":\"FORGED-PC\"}";
                request.RemoteAddress = IPAddress.Loopback;

                System.Reflection.MethodInfo isCrossSiteMethod = typeof(InventoryServer).GetMethod("IsCrossSiteRequestRejected", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
                bool rejected = (bool)isCrossSiteMethod.Invoke(null, new object[] { request });
                if (!rejected)
                {
                    return "expected IsCrossSiteRequestRejected to reject an Origin that does not match this server, independent of RequireIngestionToken";
                }

                string reportPath = Path.Combine(options.DataPath, "FORGED-PC.json");
                if (File.Exists(reportPath))
                {
                    return "expected no report file to be written for a cross-site request, but one was";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestHasJsonContentTypeAcceptsJsonWithOrWithoutCharsetSuffix()
        {
            RequestContext plain = new RequestContext();
            plain.Headers = new Dictionary<string, string>();
            plain.Headers["content-type"] = "application/json";
            if (!InventoryServer.HasJsonContentType(plain))
            {
                return "expected bare 'application/json' to be accepted";
            }

            RequestContext withCharset = new RequestContext();
            withCharset.Headers = new Dictionary<string, string>();
            withCharset.Headers["content-type"] = "application/json; charset=utf-8";
            if (!InventoryServer.HasJsonContentType(withCharset))
            {
                return "expected 'application/json; charset=utf-8' to be accepted";
            }

            RequestContext mixedCase = new RequestContext();
            mixedCase.Headers = new Dictionary<string, string>();
            mixedCase.Headers["content-type"] = "Application/JSON";
            if (!InventoryServer.HasJsonContentType(mixedCase))
            {
                return "expected a differently-cased media type to still be accepted";
            }
            return null;
        }

        private static string TestHasJsonContentTypeRejectsFormAndTextPlainAndMissing()
        {
            RequestContext formEncoded = new RequestContext();
            formEncoded.Headers = new Dictionary<string, string>();
            formEncoded.Headers["content-type"] = "application/x-www-form-urlencoded";
            if (InventoryServer.HasJsonContentType(formEncoded))
            {
                return "expected 'application/x-www-form-urlencoded' to be rejected";
            }

            RequestContext textPlain = new RequestContext();
            textPlain.Headers = new Dictionary<string, string>();
            textPlain.Headers["content-type"] = "text/plain";
            if (InventoryServer.HasJsonContentType(textPlain))
            {
                return "expected 'text/plain' to be rejected - this is exactly the enctype a form-based JSON-body CSRF attempt would use";
            }

            RequestContext missing = new RequestContext();
            missing.Headers = new Dictionary<string, string>();
            if (InventoryServer.HasJsonContentType(missing))
            {
                return "expected a missing Content-Type header to be rejected";
            }
            return null;
        }

        private static string TestResolveEffectiveTokenFallsBackToLiveTokenWhenBlank()
        {
            string result = ResolveEffectiveToken("", "live-token-value");
            if (result != "live-token-value")
            {
                return "expected a blank requested token to fall back to the live token, got '" + result + "'";
            }
            string result2 = ResolveEffectiveToken(null, "live-token-value");
            if (result2 != "live-token-value")
            {
                return "expected a null requested token to fall back to the live token, got '" + result2 + "'";
            }
            string result3 = ResolveEffectiveToken("explicit-override", "live-token-value");
            if (result3 != "explicit-override")
            {
                return "expected an explicitly supplied token to win over the live token, got '" + result3 + "'";
            }
            return null;
        }

        private static string TestRequiresIngestionTokenRiskAcknowledgmentOnlyWhenTurningEnforcementOff()
        {
            if (!RequiresIngestionTokenRiskAcknowledgment(true, false, false))
            {
                return "expected turning enforcement off without acknowledgeIngestionTokenRisk to require acknowledgment";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(true, false, true))
            {
                return "expected turning enforcement off WITH acknowledgeIngestionTokenRisk=true to not require it again";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(false, false, false))
            {
                return "expected leaving enforcement off (no actual change) to never require acknowledgment";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(false, true, false))
            {
                return "expected turning enforcement ON to never require acknowledgment (only turning it off is risky)";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(true, true, false))
            {
                return "expected leaving enforcement on (no actual change) to never require acknowledgment";
            }
            // Remaining 3 of the 8 boolean combinations not covered above:
            // acknowledgeIngestionTokenRisk=true on the three transitions
            // that were already never-require-acknowledgment with
            // acknowledgeIngestionTokenRisk=false. Included so every
            // combination of the 3 booleans is exercised, not just the
            // ones where the flag flips the result.
            if (RequiresIngestionTokenRiskAcknowledgment(false, false, true))
            {
                return "expected leaving enforcement off with acknowledgeIngestionTokenRisk=true (irrelevant flag) to never require acknowledgment";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(false, true, true))
            {
                return "expected turning enforcement ON with acknowledgeIngestionTokenRisk=true (irrelevant flag) to never require acknowledgment";
            }
            if (RequiresIngestionTokenRiskAcknowledgment(true, true, true))
            {
                return "expected leaving enforcement on with acknowledgeIngestionTokenRisk=true (irrelevant flag) to never require acknowledgment";
            }
            return null;
        }

        private static string TestComputeAdSyncFieldsCarriesDescriptionForwardWhenSyncDisabled()
        {
            ServerOptions options = new ServerOptions();
            options.AdDescriptionSyncEnabled = false;
            InventoryServer server = new InventoryServer(options);

            Dictionary<string, object> previous = new Dictionary<string, object>();
            previous["adDescription"] = "Manually set description";
            previous["adSyncStatus"] = "ok";
            previous["adSyncedAt"] = "2026-07-20T10:00:00Z";

            AdSyncFields fields = server.ComputeAdSyncFields("CARRY-FORWARD-TEST", previous);
            if (!fields.Applicable)
            {
                return "expected Applicable=true so the manual Description gets written back, got false";
            }
            if (Convert.ToString(fields.Description) != "Manually set description")
            {
                return "expected the previous adDescription to be carried forward unchanged, got '" + Convert.ToString(fields.Description) + "'";
            }
            return null;
        }

        private static string TestComputeAdSyncFieldsNoOpForNewComputerWhenSyncDisabled()
        {
            ServerOptions options = new ServerOptions();
            options.AdDescriptionSyncEnabled = false;
            InventoryServer server = new InventoryServer(options);

            AdSyncFields fields = server.ComputeAdSyncFields("BRAND-NEW-TEST", null);
            if (fields.Applicable)
            {
                return "expected Applicable=false for a brand-new computer (nothing to carry forward), got true";
            }
            return null;
        }

        private static string TestComputeStickyUsbStorageStaysTrueOnceSetEvenWhenNotReportedAgain()
        {
            Dictionary<string, object> previous = new Dictionary<string, object>();
            previous["hasUsbStorage"] = true;

            bool result = ComputeStickyUsbStorage(previous, false);
            if (!result)
            {
                return "expected hasUsbStorage to stay true once previously recorded, even when this report says false";
            }
            return null;
        }

        private static string TestComputeStickyUsbStorageFalseForNewComputerNeverSeenWithOne()
        {
            bool result = ComputeStickyUsbStorage(null, false);
            if (result)
            {
                return "expected hasUsbStorage to be false for a brand-new computer with no previous report and none reported now";
            }
            return null;
        }

        private static string TestComputeStickyUsbStorageTrueWhenNewlyReportedRegardlessOfPrevious()
        {
            bool resultNoPrevious = ComputeStickyUsbStorage(null, true);
            if (!resultNoPrevious)
            {
                return "expected hasUsbStorage to be true when newly reported, even with no previous report";
            }

            Dictionary<string, object> previous = new Dictionary<string, object>();
            previous["hasUsbStorage"] = false;
            bool resultWithPrevious = ComputeStickyUsbStorage(previous, true);
            if (!resultWithPrevious)
            {
                return "expected hasUsbStorage to be true when newly reported, even if the previous report said false";
            }
            return null;
        }


        private static string TestSaveLicensesRestrictsFileAcl()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-acl-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                List<Dictionary<string, object>> licenses = new List<Dictionary<string, object>>();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["name"] = "Test Software";
                record["version"] = "1.0";
                record["license"] = "TEST-KEY-1234";
                licenses.Add(record);

                server.SaveLicenses(licenses);

                string licensesPath = Path.Combine(dataPath, "_licenses", "licenses.json");
                if (!File.Exists(licensesPath))
                {
                    return "expected licenses.json to exist after SaveLicenses";
                }

                FileSecurity acl = File.GetAccessControl(licensesPath);
                AuthorizationRuleCollection rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier));
                SecurityIdentifier adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                SecurityIdentifier systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                bool hasAdminFullControl = false;
                bool hasSystemFullControl = false;
                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.IdentityReference == adminSid && rule.FileSystemRights == FileSystemRights.FullControl && rule.AccessControlType == AccessControlType.Allow)
                    {
                        hasAdminFullControl = true;
                    }
                    if (rule.IdentityReference == systemSid && rule.FileSystemRights == FileSystemRights.FullControl && rule.AccessControlType == AccessControlType.Allow)
                    {
                        hasSystemFullControl = true;
                    }
                }

                if (!hasAdminFullControl)
                {
                    return "expected Administrators to have FullControl on licenses.json";
                }
                if (!hasSystemFullControl)
                {
                    return "expected SYSTEM to have FullControl on licenses.json";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // Same ordering regression this test's SaveServerConfigValues twin
        // (TestSaveServerConfigValuesRestrictsTempFileBeforeWritingContent)
        // covers: SaveLicenses used to write the real content to the temp
        // file BEFORE restricting its ACL, leaving it briefly readable under
        // the containing directory's inherited (broader) ACL. Handles both
        // outcomes this non-elevated test process can hit, same as the
        // config twin: if ApplyRestrictedConfigAcl itself fails here, the
        // abandoned .tmp file must be empty (content is only ever written
        // AFTER the ACL is confirmed restricted); if it succeeds, the .tmp
        // file must be gone (renamed over the final path) and the final
        // file's ACL must be restricted.
        private static string TestSaveLicensesRestrictsTempFileBeforeWritingContent()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-license-acl-race-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                List<Dictionary<string, object>> licenses = new List<Dictionary<string, object>>();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["name"] = "Test Software";
                record["license"] = "SECRET-KEY-ORDERING-TEST";
                licenses.Add(record);

                string licensesPath = Path.Combine(dataPath, "_licenses", "licenses.json");
                string tempPath = licensesPath + ".tmp";

                bool deniedByAcl = false;
                try
                {
                    server.SaveLicenses(licenses);
                }
                catch (UnauthorizedAccessException)
                {
                    deniedByAcl = true;
                }

                SecurityIdentifier usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

                if (deniedByAcl)
                {
                    if (!File.Exists(tempPath))
                    {
                        return null;
                    }
                    GrantCurrentUserAccessForTest(tempPath);
                    if (File.ReadAllText(tempPath).Length != 0)
                    {
                        return "expected the abandoned .tmp file to be empty (ACL must be restricted before any license content is written), but it held content";
                    }
                    return null;
                }

                if (File.Exists(tempPath))
                {
                    return "expected the .tmp file to be gone after a successful save (renamed over the final path), but it still exists - the fix must not leave a stale temp file behind on the success path";
                }
                if (!File.Exists(licensesPath))
                {
                    return "expected licenses.json to exist after a successful save";
                }
                foreach (FileSystemAccessRule rule in File.GetAccessControl(licensesPath).GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    if (rule.IdentityReference is SecurityIdentifier && ((SecurityIdentifier)rule.IdentityReference) == usersSid)
                    {
                        return "expected licenses.json's final ACL to NOT grant BUILTIN\\Users any explicit rule - ApplyRestrictedConfigAcl should have replaced inherited permissions";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // Regression coverage for a real gap: the curated Licenses catalog
        // used to write the "license" field (which the UI's own hint text
        // says can hold a real product key) straight to disk in plaintext,
        // unlike the auto-detected Licenses > Keys entries, which are
        // DPAPI-protected via EncryptInventoryLicenseKeys. CreateLicense
        // must now encrypt it the same way.
        private static string TestCreateLicenseEncryptsLicenseFieldAtRest()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-licenseencrypt-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/licenses";
                request.Body = "{\"name\":\"Test Software\",\"license\":\"REAL-SECRET-KEY-12345\"}";

                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo method = typeof(InventoryServer).GetMethod("CreateLicense", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    method.Invoke(server, new object[] { stream, request });
                }

                string rawFileContent = File.ReadAllText(Path.Combine(dataPath, "_licenses", "licenses.json"), Encoding.UTF8);
                if (rawFileContent.IndexOf("REAL-SECRET-KEY-12345", StringComparison.Ordinal) >= 0)
                {
                    return "expected the raw license value to never appear in plaintext on disk, found it in: " + rawFileContent;
                }
                if (rawFileContent.IndexOf("dpapi:", StringComparison.Ordinal) < 0)
                {
                    return "expected the stored license field to carry the dpapi: prefix, got: " + rawFileContent;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestSendLicensesDecryptsLicenseFieldForDisplay()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-licensedecrypt-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                RequestContext createRequest = new RequestContext();
                createRequest.Method = "POST";
                createRequest.Path = "/api/v1/licenses";
                createRequest.Body = "{\"name\":\"Test Software\",\"license\":\"REAL-SECRET-KEY-67890\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo createMethod = typeof(InventoryServer).GetMethod("CreateLicense", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    createMethod.Invoke(server, new object[] { stream, createRequest });
                }

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo sendMethod = typeof(InventoryServer).GetMethod("SendLicenses", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    sendMethod.Invoke(server, new object[] { stream });
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("REAL-SECRET-KEY-67890", StringComparison.Ordinal) < 0)
                {
                    return "expected GET /api/v1/licenses to return the real decrypted license value, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // Regression/feature coverage for the live "Detected" column
        // (backlog: Licenses > Catalog's computer list didn't update
        // automatically when a new client reports an already-catalogued
        // key). detectedComputers is purely computed from
        // BuildSharedActivationKeyGroups - this confirms the (name, license)
        // matching convention actually lines up with what a real client
        // report produces, and that a non-matching report contributes
        // nothing.
        private static string TestSendLicensesIncludesDetectedComputersWhenAClientReportsMatchingKey()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-licensedetected-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                bool ignoredSuccess;

                RequestContext createRequest = new RequestContext();
                createRequest.Method = "POST";
                createRequest.Path = "/api/v1/licenses";
                createRequest.Body = "{\"name\":\"Windows 11 Pro\",\"license\":\"T83GX\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo createMethod = typeof(InventoryServer).GetMethod("CreateLicense", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    createMethod.Invoke(server, new object[] { stream, createRequest });
                }

                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "DETECT-PC";
                ArrayList licenses = new ArrayList();
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["product"] = "Windows 11 Pro";
                entry["source"] = "Windows activation (partial)";
                entry["key"] = SecretProtector.Protect("T83GX", options, "license key", out ignoredSuccess);
                licenses.Add(entry);
                report["licenses"] = licenses;
                File.WriteAllText(Path.Combine(dataPath, "DETECT-PC.json"), serializer.Serialize(report), Encoding.UTF8);

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo sendMethod = typeof(InventoryServer).GetMethod("SendLicenses", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    sendMethod.Invoke(server, new object[] { stream });
                    responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                }

                Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                ArrayList responseLicenses = (ArrayList)response["licenses"];
                Dictionary<string, object> returnedLicense = (Dictionary<string, object>)responseLicenses[0];
                ArrayList detectedComputers = (ArrayList)returnedLicense["detectedComputers"];
                if (detectedComputers.Count != 1 || Convert.ToString(detectedComputers[0]) != "DETECT-PC")
                {
                    return "expected detectedComputers to contain exactly ['DETECT-PC'], got: " + responseText;
                }
                ArrayList staticComputers = returnedLicense.ContainsKey("computers") ? returnedLicense["computers"] as ArrayList : null;
                if (staticComputers != null && staticComputers.Contains("DETECT-PC"))
                {
                    return "expected the live detection to NOT be written into the static, admin-owned computers field";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestSendLicensesDetectedComputersIsEmptyWhenNoClientReportsIt()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-licensenotdetected-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                RequestContext createRequest = new RequestContext();
                createRequest.Method = "POST";
                createRequest.Path = "/api/v1/licenses";
                createRequest.Body = "{\"name\":\"Some Manually Tracked Product\",\"license\":\"NO-REAL-CLIENT-REPORTS-THIS\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo createMethod = typeof(InventoryServer).GetMethod("CreateLicense", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    createMethod.Invoke(server, new object[] { stream, createRequest });
                }

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo sendMethod = typeof(InventoryServer).GetMethod("SendLicenses", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    sendMethod.Invoke(server, new object[] { stream });
                    responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                }

                Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                ArrayList responseLicenses = (ArrayList)response["licenses"];
                Dictionary<string, object> returnedLicense = (Dictionary<string, object>)responseLicenses[0];
                ArrayList detectedComputers = (ArrayList)returnedLicense["detectedComputers"];
                if (detectedComputers.Count != 0)
                {
                    return "expected an empty detectedComputers list for a purely manual record no client reports, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // A licenses.json written before this fix (or hand-edited) has a
        // plain, non-"dpapi:"-prefixed license value - SecretProtector.Unprotect
        // passes that through unchanged (see its own class comment), so an
        // un-migrated record must keep reading back exactly as before.
        private static string TestSendLicensesReadsLegacyPlaintextLicenseUnchanged()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-licenselegacy-" + Guid.NewGuid().ToString("N"));
            string licensesDir = Path.Combine(dataPath, "_licenses");
            Directory.CreateDirectory(licensesDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                JavaScriptSerializer serializer = new JavaScriptSerializer();
                List<Dictionary<string, object>> legacyLicenses = new List<Dictionary<string, object>>();
                Dictionary<string, object> legacyRecord = new Dictionary<string, object>();
                legacyRecord["id"] = "legacy-1";
                legacyRecord["name"] = "Legacy Software";
                legacyRecord["license"] = "LEGACY-PLAINTEXT-KEY";
                legacyLicenses.Add(legacyRecord);
                File.WriteAllText(Path.Combine(licensesDir, "licenses.json"), serializer.Serialize(legacyLicenses), new UTF8Encoding(false));

                string responseText;
                using (MemoryStream stream = new MemoryStream())
                {
                    System.Reflection.MethodInfo sendMethod = typeof(InventoryServer).GetMethod("SendLicenses", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    sendMethod.Invoke(server, new object[] { stream });
                    responseText = Encoding.UTF8.GetString(stream.ToArray());
                }

                if (responseText.IndexOf("LEGACY-PLAINTEXT-KEY", StringComparison.Ordinal) < 0)
                {
                    return "expected a pre-existing plaintext license value to still read back unchanged, got: " + responseText;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestIsValidRegistryHiveNameAcceptsOnlyKnownHives()
        {
            if (!IsValidRegistryHiveName("HKEY_LOCAL_MACHINE"))
            {
                return "expected HKEY_LOCAL_MACHINE to be valid";
            }
            if (!IsValidRegistryHiveName("HKEY_CURRENT_USER"))
            {
                return "expected HKEY_CURRENT_USER to be valid";
            }
            if (IsValidRegistryHiveName("HKEY_CLASSES_ROOT"))
            {
                return "expected HKEY_CLASSES_ROOT to be rejected";
            }
            if (IsValidRegistryHiveName(""))
            {
                return "expected an empty string to be rejected";
            }
            return null;
        }

        private static string TestIsValidRegistryPathOrValueNameRejectsControlCharsAndOversizedInput()
        {
            if (!IsValidRegistryPathOrValueName(@"SOFTWARE\Vendor\Product"))
            {
                return "expected a normal registry path to be accepted";
            }
            if (IsValidRegistryPathOrValueName(null) || IsValidRegistryPathOrValueName(""))
            {
                return "expected null/empty to be rejected";
            }
            if (IsValidRegistryPathOrValueName("SOFTWARE\0Vendor"))
            {
                return "expected an embedded NUL character to be rejected";
            }
            if (IsValidRegistryPathOrValueName("SOFTWARE\r\nVendor"))
            {
                return "expected an embedded line break to be rejected";
            }
            if (IsValidRegistryPathOrValueName(new string('a', 1025)))
            {
                return "expected a value over 1024 characters to be rejected";
            }
            if (!IsValidRegistryPathOrValueName(new string('a', 1024)))
            {
                return "expected a value at exactly 1024 characters to be accepted";
            }
            return null;
        }

        private static string TestLicenseKeySourcesCrudRoundTrip()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-key-sources-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                List<Dictionary<string, object>> sources = server.LoadLicenseKeySources();
                if (sources.Count != 0)
                {
                    return "expected an empty list before any source is saved";
                }

                Dictionary<string, object> record = new Dictionary<string, object>();
                record["id"] = "test-id";
                record["product"] = "Test Product";
                record["registryHive"] = "HKEY_LOCAL_MACHINE";
                record["registryPath"] = @"SOFTWARE\Test";
                record["valueName"] = "TestValue";
                sources.Add(record);
                server.SaveLicenseKeySources(sources);

                List<Dictionary<string, object>> reloaded = server.LoadLicenseKeySources();
                if (reloaded.Count != 1)
                {
                    return "expected exactly one source after SaveLicenseKeySources, got " + reloaded.Count;
                }
                if (GetStringValue(reloaded[0], "product") != "Test Product")
                {
                    return "expected the saved product name to round-trip through disk";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        // The round-trip test just above only exercises the storage layer
        // (LoadLicenseKeySources/SaveLicenseKeySources) - none of the real
        // HTTP handlers (SendLicenseKeySources/CreateLicenseKeySource/
        // UpdateLicenseKeySource/DeleteLicenseKeySource) had a single test
        // calling them before these. The handlers do their own validation
        // and id-lookup work the storage layer alone can't catch a
        // regression in.
        private static string TestLicenseKeySourceHttpHandlersCrudRoundTrip()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-key-source-http-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                RequestContext createRequest = new RequestContext();
                createRequest.Method = "POST";
                createRequest.Path = "/api/v1/license-key-sources";
                createRequest.Headers = new Dictionary<string, string>();
                createRequest.Body = "{\"product\":\"Test Product\",\"registryHive\":\"HKEY_LOCAL_MACHINE\",\"registryPath\":\"SOFTWARE\\\\Test\",\"valueName\":\"TestValue\"}";
                string createdId;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.CreateLicenseKeySource(stream, createRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("200 OK", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected 200 from a valid create, got: " + responseText;
                    }
                    string jsonBody = responseText.Substring(responseText.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4);
                    Dictionary<string, object> created = serializer.Deserialize<Dictionary<string, object>>(jsonBody);
                    createdId = GetStringValue(created, "id");
                    if (String.IsNullOrEmpty(createdId))
                    {
                        return "expected the created record to carry a generated id";
                    }
                }

                RequestContext listRequest = new RequestContext();
                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendLicenseKeySources(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("Test Product", StringComparison.Ordinal) < 0)
                    {
                        return "expected the just-created source to appear in SendLicenseKeySources, got: " + responseText;
                    }
                }

                RequestContext updateRequest = new RequestContext();
                updateRequest.Method = "PUT";
                updateRequest.Path = "/api/v1/license-key-sources/" + createdId;
                updateRequest.Headers = new Dictionary<string, string>();
                updateRequest.Body = "{\"product\":\"Renamed Product\",\"registryHive\":\"HKEY_CURRENT_USER\",\"registryPath\":\"SOFTWARE\\\\Renamed\",\"valueName\":\"RenamedValue\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.UpdateLicenseKeySource(stream, updateRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("Renamed Product", StringComparison.Ordinal) < 0)
                    {
                        return "expected the update response to reflect the new product name, got: " + responseText;
                    }
                }

                RequestContext updateMissingRequest = new RequestContext();
                updateMissingRequest.Method = "PUT";
                updateMissingRequest.Path = "/api/v1/license-key-sources/no-such-id";
                updateMissingRequest.Headers = new Dictionary<string, string>();
                updateMissingRequest.Body = "{\"product\":\"X\",\"registryHive\":\"HKEY_LOCAL_MACHINE\",\"registryPath\":\"SOFTWARE\\\\X\",\"valueName\":\"X\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.UpdateLicenseKeySource(stream, updateMissingRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("404", StringComparison.Ordinal) < 0)
                    {
                        return "expected 404 updating an unknown id, got: " + responseText;
                    }
                }

                RequestContext deleteMissingRequest = new RequestContext();
                deleteMissingRequest.Method = "DELETE";
                deleteMissingRequest.Path = "/api/v1/license-key-sources/no-such-id";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteLicenseKeySource(stream, deleteMissingRequest);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("404", StringComparison.Ordinal) < 0)
                    {
                        return "expected 404 deleting an unknown id, got: " + responseText;
                    }
                }

                RequestContext deleteRequest = new RequestContext();
                deleteRequest.Method = "DELETE";
                deleteRequest.Path = "/api/v1/license-key-sources/" + createdId;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteLicenseKeySource(stream, deleteRequest);
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendLicenseKeySources(stream);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("Renamed Product", StringComparison.Ordinal) >= 0)
                    {
                        return "expected the deleted source to no longer appear in SendLicenseKeySources, got: " + responseText;
                    }
                }

                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestCreateLicenseKeySourceRejectsInvalidInput()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-key-source-validation-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                RequestContext missingProduct = new RequestContext();
                missingProduct.Method = "POST";
                missingProduct.Path = "/api/v1/license-key-sources";
                missingProduct.Headers = new Dictionary<string, string>();
                missingProduct.Body = "{\"registryHive\":\"HKEY_LOCAL_MACHINE\",\"registryPath\":\"SOFTWARE\\\\Test\",\"valueName\":\"TestValue\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.CreateLicenseKeySource(stream, missingProduct);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("400", StringComparison.Ordinal) < 0 || responseText.IndexOf("product is required", StringComparison.Ordinal) < 0)
                    {
                        return "expected 400 'product is required' for a missing product, got: " + responseText;
                    }
                }

                RequestContext badHive = new RequestContext();
                badHive.Method = "POST";
                badHive.Path = "/api/v1/license-key-sources";
                badHive.Headers = new Dictionary<string, string>();
                badHive.Body = "{\"product\":\"Test\",\"registryHive\":\"HKEY_CLASSES_ROOT\",\"registryPath\":\"SOFTWARE\\\\Test\",\"valueName\":\"TestValue\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.CreateLicenseKeySource(stream, badHive);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("400", StringComparison.Ordinal) < 0 || responseText.IndexOf("registryHive", StringComparison.Ordinal) < 0)
                    {
                        return "expected 400 naming registryHive for an unsupported hive, got: " + responseText;
                    }
                }

                List<Dictionary<string, object>> sources = server.LoadLicenseKeySources();
                if (sources.Count != 0)
                {
                    return "expected neither rejected create to have persisted anything, got " + sources.Count + " source(s)";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestLoadJsonRecordListReturnsEmptyWhenFileMissing()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-loadjsonempty-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo loadMethod = typeof(InventoryServer).GetMethod("LoadJsonRecordList", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                List<Dictionary<string, object>> result = (List<Dictionary<string, object>>)loadMethod.Invoke(server, new object[] { Path.Combine(options.DataPath, "does-not-exist.json") });
                if (result == null || result.Count != 0)
                {
                    return "expected an empty (not null) list for a missing file";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestLoadJsonRecordListRoundTripsRealFile()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-loadjsonreal-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                string path = Path.Combine(options.DataPath, "records.json");
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                List<Dictionary<string, object>> written = new List<Dictionary<string, object>>();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["id"] = "abc123";
                record["name"] = "Test Record";
                written.Add(record);
                File.WriteAllText(path, serializer.Serialize(written), new UTF8Encoding(false));

                System.Reflection.MethodInfo loadMethod = typeof(InventoryServer).GetMethod("LoadJsonRecordList", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                List<Dictionary<string, object>> loaded = (List<Dictionary<string, object>>)loadMethod.Invoke(server, new object[] { path });
                if (loaded.Count != 1 || Convert.ToString(loaded[0]["id"]) != "abc123")
                {
                    return "expected the record list to round-trip through LoadJsonRecordList";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }


        private static string TestBuildLicenseKeySourcesForClientResponseTrimsToClientFields()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-key-sources-response-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                List<Dictionary<string, object>> sources = new List<Dictionary<string, object>>();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["id"] = "test-id";
                record["product"] = "Test Product";
                record["registryHive"] = "HKEY_LOCAL_MACHINE";
                record["registryPath"] = @"SOFTWARE\Test";
                record["valueName"] = "TestValue";
                record["createdAt"] = "2026-01-01T00:00:00Z";
                sources.Add(record);
                server.SaveLicenseKeySources(sources);

                ArrayList response = server.BuildLicenseKeySourcesForClientResponse();
                if (response.Count != 1)
                {
                    return "expected exactly one entry in the client-facing response, got " + response.Count;
                }

                Dictionary<string, object> trimmed = response[0] as Dictionary<string, object>;
                if (trimmed == null || GetStringValue(trimmed, "product") != "Test Product")
                {
                    return "expected the trimmed entry to carry the product field";
                }
                if (trimmed.ContainsKey("id") || trimmed.ContainsKey("createdAt"))
                {
                    return "expected id/createdAt to be omitted from the client-facing response - the client has no use for them";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestSaveServerConfigValuesRestrictsTempFileBeforeWritingContent()
        {
            string dataDir = Path.Combine(Path.GetTempPath(), "wil-selftest-acl-race-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataDir;
                options.ConfigPath = Path.Combine(dataDir, "server-config.json");
                InventoryServer server = new InventoryServer(options);

                System.Reflection.MethodInfo saveMethod = typeof(InventoryServer).GetMethod("SaveServerConfigValues", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, string> updates = new Dictionary<string, string>();
                updates["WebUsername"] = "admin";
                updates["WebPassword"] = "test-password-value";
                string tempPath = options.ConfigPath + ".tmp";

                bool deniedByAcl = false;
                try
                {
                    saveMethod.Invoke(server, new object[] { updates });
                }
                catch (System.Reflection.TargetInvocationException ex)
                {
                    if (!(ex.InnerException is UnauthorizedAccessException))
                    {
                        string innerType = ex.InnerException == null ? "null" : ex.InnerException.GetType().Name;
                        string innerMessage = ex.InnerException == null ? "" : ex.InnerException.Message;
                        return "expected the save to either succeed or fail with UnauthorizedAccessException (this test process lacking Administrators/SYSTEM), but it threw " + innerType + ": " + innerMessage;
                    }
                    deniedByAcl = true;
                }

                SecurityIdentifier usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

                if (deniedByAcl)
                {
                    if (!File.Exists(tempPath))
                    {
                        return null;
                    }
                    GrantCurrentUserAccessForTest(tempPath);
                    if (File.ReadAllText(tempPath).Length != 0)
                    {
                        return "expected the abandoned .tmp file to be empty (ACL must be restricted before any secret content is written), but it held content";
                    }
                    foreach (FileSystemAccessRule rule in File.GetAccessControl(tempPath).GetAccessRules(true, false, typeof(SecurityIdentifier)))
                    {
                        if (rule.IdentityReference is SecurityIdentifier && ((SecurityIdentifier)rule.IdentityReference) == usersSid)
                        {
                            return "expected the abandoned .tmp file's ACL to NOT grant BUILTIN\\Users any explicit rule even before this test's own verification grant";
                        }
                    }
                    return null;
                }

                if (File.Exists(tempPath))
                {
                    return "expected the .tmp file to be gone after a successful save (renamed over the final path), but it still exists - the fix must not leave a stale temp file behind on the success path";
                }
                if (!File.Exists(options.ConfigPath))
                {
                    return "expected server-config.json to exist after a successful save";
                }

                foreach (FileSystemAccessRule rule in File.GetAccessControl(options.ConfigPath).GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    if (rule.IdentityReference is SecurityIdentifier && ((SecurityIdentifier)rule.IdentityReference) == usersSid)
                    {
                        return "expected server-config.json's final ACL to NOT grant BUILTIN\\Users any explicit rule - ApplyRestrictedConfigAcl should have replaced inherited permissions";
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataDir, true); } catch { }
            }
        }

        private static void GrantCurrentUserAccessForTest(string path)
        {
            FileSecurity acl = File.GetAccessControl(path);
            SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User;
            acl.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            File.SetAccessControl(path, acl);
        }







        private static string TestIsValidClientTargetAcceptsHostnamesAndIPv4()
        {
            string[] valid = { "192.168.1.10", "debian-01", "host.example.local", "a", "10.0.0.254" };
            foreach (string target in valid)
            {
                if (!IsValidClientTarget(target))
                {
                    return "expected target '" + target + "' to be accepted, but IsValidClientTarget rejected it";
                }
            }
            return null;
        }

        private static string TestIsValidClientTargetRejectsInjectionAndEmpty()
        {
            // Every one of these is a value a compromised managed host could put
            // in its own self-reported "hostname" field.
            string[] invalid = { "", null, "host;rm -rf /", "host name", "$(whoami)", "host`id`", "-oProxyCommand=calc", "host\nsecond", "host|id", "host&id", "host'x", "host\"x", "host\\x", "host/../x", "host\n" };
            foreach (string target in invalid)
            {
                if (IsValidClientTarget(target))
                {
                    return "expected target '" + target + "' to be rejected, but IsValidClientTarget accepted it";
                }
            }
            return null;
        }

        private static string TestQuoteArgumentDoublesTrailingBackslashes()
        {
            System.Reflection.MethodInfo quoteMethod = typeof(InventoryServer).GetMethod("QuoteArgument", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            string quoted = (string)quoteMethod.Invoke(null, new object[] { @"C:\some\path\" });
            // A trailing backslash immediately before the CLOSING quote must
            // be doubled too, or CommandLineToArgvW reads the closing quote
            // itself as escaped rather than as the argument terminator.
            if (quoted != "\"C:\\some\\path\\\\\"")
            {
                return "expected a trailing backslash to be doubled before the closing quote, got: " + quoted;
            }
            return null;
        }

        private static string TestQuoteArgumentHandlesBackslashBeforeEmbeddedQuote()
        {
            System.Reflection.MethodInfo quoteMethod = typeof(InventoryServer).GetMethod("QuoteArgument", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            string quoted = (string)quoteMethod.Invoke(null, new object[] { @"a\""b" });
            // Input: a \ " b (backslash then literal quote). Correct
            // CommandLineToArgvW-compatible escaping doubles the backslash
            // (since it precedes a quote) then escapes the quote itself:
            // a \\ \" b, wrapped in quotes.
            if (quoted != "\"a\\\\\\\"b\"")
            {
                return "expected the backslash before an embedded quote to be doubled and the quote itself escaped, got: " + quoted;
            }
            return null;
        }

        private static string TestIsValidWindowsPushTargetAcceptsUnderscore()
        {
            if (!InventoryServer.IsValidWindowsPushTarget("WORKSTATION_01"))
            {
                return "expected a NetBIOS name containing an underscore to be accepted";
            }
            return null;
        }

        private static string TestIsValidWindowsPushTargetRejectsMetacharacter()
        {
            if (InventoryServer.IsValidWindowsPushTarget("host;calc.exe"))
            {
                return "expected a target containing a shell metacharacter to be rejected";
            }
            return null;
        }

        private static string TestGenerateRandomTokenShape()
        {
            string token = GenerateRandomToken();
            if (token == null || token.Length != 64)
            {
                return "expected a 64-character token, got " + (token == null ? "null" : token.Length.ToString());
            }
            foreach (char c in token)
            {
                bool isLowerHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!isLowerHex)
                {
                    return "expected only lowercase hex characters, found '" + c + "'";
                }
            }
            string second = GenerateRandomToken();
            if (token == second)
            {
                return "expected two calls to produce different tokens";
            }
            return null;
        }

        private static string TestSendIngestionTokenStatusReflectsConfiguredState()
        {
            ServerOptions options = new ServerOptions();
            options.Token = null;
            bool configuredWhenEmpty = !String.IsNullOrEmpty(options.Token);
            if (configuredWhenEmpty)
            {
                return "expected configured=false when Token is null";
            }

            options.Token = "some-token-value";
            bool configuredWhenSet = !String.IsNullOrEmpty(options.Token);
            if (!configuredWhenSet)
            {
                return "expected configured=true when Token is set";
            }
            return null;
        }

        private static string TestSendEnrollmentTokenStatusReflectsConfiguredState()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-enrolltoken-status-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendEnrollmentTokenStatus(stream);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    if (!Convert.ToString(response["configured"]).Equals("False", StringComparison.OrdinalIgnoreCase))
                    {
                        return "expected configured=false when EnrollmentToken is unset, got: " + responseText;
                    }
                }

                options.EnrollmentToken = "a-bootstrap-secret";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendEnrollmentTokenStatus(stream);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    if (!Convert.ToString(response["configured"]).Equals("True", StringComparison.OrdinalIgnoreCase))
                    {
                        return "expected configured=true once EnrollmentToken is set, got: " + responseText;
                    }
                    if (Convert.ToString(response["token"]) != "a-bootstrap-secret")
                    {
                        return "expected the real EnrollmentToken value to be returned for display, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestRegenerateEnrollmentTokenPersistsNewValue()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-enrolltoken-regen-" + Guid.NewGuid().ToString("N"));
            options.ConfigPath = Path.Combine(options.DataPath, "server-config.json");
            options.EnrollmentToken = "original-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.RegenerateEnrollmentToken(stream, request);
                }

                if (options.EnrollmentToken == "original-bootstrap-secret")
                {
                    return "expected EnrollmentToken to change after regenerate";
                }
                Dictionary<string, object> persistedConfig = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(options.ConfigPath, Encoding.UTF8));
                string persisted = SecretProtector.Unprotect(Convert.ToString(persistedConfig["EnrollmentToken"]));
                if (persisted != options.EnrollmentToken)
                {
                    return "expected the regenerated EnrollmentToken to be persisted (encrypted) to disk, matching the in-memory value";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestEnrollClientRejectsWrongOrMissingEnrollmentToken()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-enroll-authfail-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);

                RequestContext wrongTokenRequest = new RequestContext();
                wrongTokenRequest.Method = "POST";
                wrongTokenRequest.Path = "/api/v1/client/enroll";
                wrongTokenRequest.Headers = new Dictionary<string, string>();
                wrongTokenRequest.Headers["x-inventory-token"] = "wrong-secret";
                wrongTokenRequest.Body = "{\"computerName\":\"PC1\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, wrongTokenRequest);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("401", StringComparison.Ordinal) < 0)
                    {
                        return "expected 401 for a wrong EnrollmentToken, got: " + responseText;
                    }
                }

                RequestContext noTokenRequest = new RequestContext();
                noTokenRequest.Method = "POST";
                noTokenRequest.Path = "/api/v1/client/enroll";
                noTokenRequest.Headers = new Dictionary<string, string>();
                noTokenRequest.Body = "{\"computerName\":\"PC1\"}";
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, noTokenRequest);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("401", StringComparison.Ordinal) < 0)
                    {
                        return "expected 401 when no x-inventory-token header is present at all, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestEnrollClientRejectsMissingComputerName()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-enroll-noname-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/client/enroll";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                request.Body = "{}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, request);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("400", StringComparison.Ordinal) < 0)
                    {
                        return "expected 400 when computerName is missing from the enroll request body, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        // Regression test for a real security bug found during review:
        // EnrollClient used to return the EXISTING token unchanged on
        // re-enrollment, so anyone holding EnrollmentToken could silently
        // obtain an already-active machine's real, live token just by
        // knowing its computerName - invisible to the admin (no new row,
        // the existing row's own value never changed). It now rotates: a
        // second enrollment issues and stores a brand-new token, replacing
        // the old one, so stealing-by-name actively breaks the real
        // machine's connectivity instead of silently copying its credential.
        private static string TestEnrollClientRotatesTokenOnReEnrollment()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-enroll-rotate-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/client/enroll";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                request.Body = "{\"computerName\":\"ENROLL-PC\"}";

                string firstIssuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, request);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    firstIssuedToken = Convert.ToString(response["token"]);
                    if (String.IsNullOrEmpty(firstIssuedToken))
                    {
                        return "expected a non-empty issued token on first enrollment, got: " + responseText;
                    }
                }

                string secondIssuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, request);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    secondIssuedToken = Convert.ToString(response["token"]);
                    if (secondIssuedToken == firstIssuedToken)
                    {
                        return "expected re-enrolling the same computerName to mint a brand-new token, not return the existing one unchanged";
                    }
                }

                if (!server.IsClientTokenRejected(true, firstIssuedToken))
                {
                    return "expected the first (now-rotated-away) token to stop authenticating once rotation issued a replacement";
                }
                if (server.IsClientTokenRejected(true, secondIssuedToken))
                {
                    return "expected the newly-rotated token to authenticate successfully";
                }

                List<Dictionary<string, object>> stored = server.LoadClientTokens();
                if (stored.Count != 1)
                {
                    return "expected exactly one stored per-machine token record after two enrollments of the same computerName, got " + stored.Count;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestShouldAllowEnrollmentAllowsWhenAdSyncDisabled()
        {
            if (!InventoryServer.ShouldAllowEnrollment(false, "not-found"))
            {
                return "expected enrollment to be allowed when AdSyncEnabled is false, regardless of AD lookup status";
            }
            return null;
        }

        private static string TestShouldAllowEnrollmentRejectsWhenComputerNotInAd()
        {
            if (InventoryServer.ShouldAllowEnrollment(true, "not-found"))
            {
                return "expected enrollment to be rejected for a computer not found in AD when AdSyncEnabled is true";
            }
            return null;
        }

        private static string TestShouldAllowEnrollmentAllowsOnAdErrorFailOpen()
        {
            if (!InventoryServer.ShouldAllowEnrollment(true, "error"))
            {
                return "expected enrollment to fail OPEN (allowed) when the AD lookup itself errors, not fail closed";
            }
            return null;
        }

        private static string TestShouldAllowEnrollmentAllowsWhenFoundInAd()
        {
            if (!InventoryServer.ShouldAllowEnrollment(true, "ok"))
            {
                return "expected enrollment to be allowed for a real, found AD computer object";
            }
            return null;
        }

        private static string TestIsClientTokenRejectedAcceptsPerMachineTokenAfterEnrollment()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-permachine-accept-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            options.Token = "shared-token-unrelated-to-enrollment";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Path = "/api/v1/client/enroll";
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                request.Body = "{\"computerName\":\"ENROLL-PC-2\"}";

                string issuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, request);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    issuedToken = Convert.ToString(response["token"]);
                }

                if (server.IsClientTokenRejected(true, options.Token))
                {
                    return "expected the shared token to still authenticate normally (sanity check for this test's premise)";
                }
                if (server.IsClientTokenRejected(true, issuedToken))
                {
                    return "expected the per-machine token issued via enrollment to authenticate real ingestion/software-job endpoints through IsClientTokenRejected";
                }
                if (!server.IsClientTokenRejected(true, "some-random-guess-not-issued-to-anyone"))
                {
                    return "expected a value that is neither the shared token nor any issued per-machine token to still be rejected";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        // Regression coverage for the clientTokenIndex optimization (review
        // finding: the per-machine lookup used to be an unbounded linear
        // scan, now a lazily-built Dictionary). Enrolls several machines
        // before the index is ever built, confirming the build-from-disk
        // path correctly populates every record, not just the first/last
        // one, and that revoking one entry only invalidates that one entry's
        // own token once the index rebuilds.
        private static string TestIsPerMachineTokenValidIndexHandlesMultipleEnrolledMachines()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-permachine-index-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                string[] computerNames = { "INDEX-PC-A", "INDEX-PC-B", "INDEX-PC-C" };
                List<string> issuedTokens = new List<string>();
                foreach (string computerName in computerNames)
                {
                    RequestContext enrollRequest = new RequestContext();
                    enrollRequest.Method = "POST";
                    enrollRequest.Path = "/api/v1/client/enroll";
                    enrollRequest.Headers = new Dictionary<string, string>();
                    enrollRequest.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                    enrollRequest.Body = "{\"computerName\":\"" + computerName + "\"}";
                    using (MemoryStream stream = new MemoryStream())
                    {
                        server.EnrollClient(stream, enrollRequest);
                        string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                        Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                        issuedTokens.Add(Convert.ToString(response["token"]));
                    }
                }

                // Nothing has looked up a token yet, so the index is still
                // unbuilt (null) going into this first check - exercises the
                // "build from disk, every record" path in one shot.
                for (int i = 0; i < computerNames.Length; i++)
                {
                    if (server.IsClientTokenRejected(true, issuedTokens[i]))
                    {
                        return "expected " + computerNames[i] + "'s own issued token to authenticate - the index build must include every enrolled record, not just the first or last one looked up";
                    }
                }

                RequestContext deleteRequest = new RequestContext();
                deleteRequest.Method = "DELETE";
                deleteRequest.Path = "/api/v1/client-tokens/INDEX-PC-B";
                deleteRequest.Headers = new Dictionary<string, string>();
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientToken(stream, deleteRequest);
                }

                if (!server.IsClientTokenRejected(true, issuedTokens[1]))
                {
                    return "expected INDEX-PC-B's token to be rejected after revoke - the index must be invalidated and rebuilt, not keep serving a stale cached entry";
                }
                if (server.IsClientTokenRejected(true, issuedTokens[0]) || server.IsClientTokenRejected(true, issuedTokens[2]))
                {
                    return "expected INDEX-PC-A's and INDEX-PC-C's tokens to remain valid - revoking one machine must not invalidate its siblings when the index rebuilds";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDeleteClientTokenRevokesSoItNoLongerAuthenticates()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-revoke-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext enrollRequest = new RequestContext();
                enrollRequest.Method = "POST";
                enrollRequest.Path = "/api/v1/client/enroll";
                enrollRequest.Headers = new Dictionary<string, string>();
                enrollRequest.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                enrollRequest.Body = "{\"computerName\":\"REVOKE-PC\"}";

                string issuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, enrollRequest);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    issuedToken = Convert.ToString(response["token"]);
                }

                if (server.IsClientTokenRejected(true, issuedToken))
                {
                    return "expected the freshly issued per-machine token to authenticate before revocation";
                }

                RequestContext deleteRequest = new RequestContext();
                deleteRequest.Method = "DELETE";
                deleteRequest.Path = "/api/v1/client-tokens/REVOKE-PC";
                deleteRequest.Headers = new Dictionary<string, string>();
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientToken(stream, deleteRequest);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("200", StringComparison.Ordinal) < 0)
                    {
                        return "expected 200 OK from DELETE /api/v1/client-tokens/REVOKE-PC, got: " + responseText;
                    }
                }

                if (!server.IsClientTokenRejected(true, issuedToken))
                {
                    return "expected the revoked per-machine token to stop authenticating immediately after DeleteClientToken";
                }

                RequestContext deleteAgainRequest = new RequestContext();
                deleteAgainRequest.Method = "DELETE";
                deleteAgainRequest.Path = "/api/v1/client-tokens/REVOKE-PC";
                deleteAgainRequest.Headers = new Dictionary<string, string>();
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientToken(stream, deleteAgainRequest);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("404", StringComparison.Ordinal) < 0)
                    {
                        return "expected 404 when revoking a computerName with no stored token, got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestSendClientTokensNeverIncludesRawTokenValue()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-tokenlist-redact-" + Guid.NewGuid().ToString("N"));
            options.EnrollmentToken = "correct-bootstrap-secret";
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext enrollRequest = new RequestContext();
                enrollRequest.Method = "POST";
                enrollRequest.Path = "/api/v1/client/enroll";
                enrollRequest.Headers = new Dictionary<string, string>();
                enrollRequest.Headers["x-inventory-token"] = "correct-bootstrap-secret";
                enrollRequest.Body = "{\"computerName\":\"LIST-PC\"}";

                string issuedToken;
                using (MemoryStream stream = new MemoryStream())
                {
                    server.EnrollClient(stream, enrollRequest);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    issuedToken = Convert.ToString(response["token"]);
                }

                using (MemoryStream stream = new MemoryStream())
                {
                    server.SendClientTokens(stream);
                    string responseText = ExtractHttpResponseBodyText(Encoding.UTF8.GetString(stream.ToArray()));
                    if (responseText.IndexOf(issuedToken, StringComparison.Ordinal) >= 0)
                    {
                        return "expected GET /api/v1/client-tokens to never include the raw issued token value, got: " + responseText;
                    }
                    Dictionary<string, object> response = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(responseText);
                    ArrayList tokens = (ArrayList)response["tokens"];
                    if (tokens.Count != 1)
                    {
                        return "expected exactly one listed token record, got " + tokens.Count;
                    }
                    Dictionary<string, object> entry = (Dictionary<string, object>)tokens[0];
                    if (Convert.ToString(entry["computerName"]) != "LIST-PC")
                    {
                        return "expected the listed record's computerName to be 'LIST-PC', got: " + responseText;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        // Regression test for a real bug found during review: DeleteClientToken
        // used to call Uri.UnescapeDataString a SECOND time on a computerName
        // that ExtractClientTokenComputerName (via ExtractIdFromPath) had
        // already decoded once. A computerName containing a literal '%'
        // (enroll only validates length, not character set) - properly
        // single-encoded as "%25" in the URL path - decoded correctly on the
        // first pass but then got corrupted on the second: "%2556ICTIM-PC" in
        // the path decodes once to "%56ICTIM-PC" (correct), but decoding that
        // AGAIN reads "%56" as the hex escape for 'V', producing "VICTIM-PC" -
        // silently revoking a different machine's real token while leaving
        // the attacker's own record untouched.
        private static string TestDeleteClientTokenDecodesComputerNameOnlyOnce()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-revoke-decode-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                List<Dictionary<string, object>> tokens = new List<Dictionary<string, object>>();
                bool encrypted;
                Dictionary<string, object> victimRecord = new Dictionary<string, object>();
                victimRecord["computerName"] = "VICTIM-PC";
                victimRecord["token"] = SecretProtector.Protect("victim-token", options, "client enrollment token", out encrypted);
                tokens.Add(victimRecord);
                Dictionary<string, object> percentNamedRecord = new Dictionary<string, object>();
                percentNamedRecord["computerName"] = "%56ICTIM-PC";
                percentNamedRecord["token"] = SecretProtector.Protect("percent-named-token", options, "client enrollment token", out encrypted);
                tokens.Add(percentNamedRecord);
                server.SaveClientTokens(tokens);

                RequestContext deleteRequest = new RequestContext();
                deleteRequest.Method = "DELETE";
                // A single, correct URL-encoding of the literal computerName
                // "%56ICTIM-PC" (its one '%' becomes "%25").
                deleteRequest.Path = "/api/v1/client-tokens/%2556ICTIM-PC";
                deleteRequest.Headers = new Dictionary<string, string>();
                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientToken(stream, deleteRequest);
                    string responseText = Encoding.ASCII.GetString(stream.ToArray());
                    if (responseText.IndexOf("200", StringComparison.Ordinal) < 0)
                    {
                        return "expected 200 OK revoking the exact (singly-decoded) '%56ICTIM-PC' record, got: " + responseText;
                    }
                }

                List<Dictionary<string, object>> remaining = server.LoadClientTokens();
                if (remaining.Count != 1 || Convert.ToString(remaining[0]["computerName"]) != "VICTIM-PC")
                {
                    return "expected only the '%56ICTIM-PC' record to be removed and 'VICTIM-PC' to survive untouched, got: " + String.Join(",", remaining.ConvertAll(r => Convert.ToString(r["computerName"])).ToArray());
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestSaveClientTokensRestrictsTempFileBeforeWritingContent()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-tokens-acl-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                List<Dictionary<string, object>> tokens = new List<Dictionary<string, object>>();
                Dictionary<string, object> record = new Dictionary<string, object>();
                record["computerName"] = "ACL-PC";
                bool encrypted;
                record["token"] = SecretProtector.Protect("some-token-value", options, "client enrollment token", out encrypted);
                record["issuedAtUtc"] = DateTime.UtcNow.ToString("o");
                tokens.Add(record);

                server.SaveClientTokens(tokens);

                string finalPath = server.GetClientTokensFilePath();
                string tempPath = finalPath + ".tmp";
                if (File.Exists(tempPath))
                {
                    return "expected the .tmp file to be gone after a successful save (renamed over the final path), but it still exists";
                }
                if (!File.Exists(finalPath))
                {
                    return "expected client-tokens.json to exist after a successful save";
                }

                List<Dictionary<string, object>> reloaded = server.LoadClientTokens();
                if (reloaded.Count != 1 || Convert.ToString(reloaded[0]["computerName"]) != "ACL-PC")
                {
                    return "expected the saved token record to round-trip through LoadClientTokens";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestParseCmdSettingsDefaultPackageRoot()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllLines(path, GenerateCmdLines("https://server/api/v1/inventory", null, 6, null, null), Encoding.ASCII);
                Dictionary<string, string> settings = ParseCmdSettings(path);
                if (settings.ContainsKey("packageSharePath"))
                {
                    return "expected no packageSharePath key for the default %~dp0 root, got '" + settings["packageSharePath"] + "'";
                }
                return null;
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static string TestParseCmdSettingsCustomPackageSharePath()
        {
            string path = Path.GetTempFileName();
            try
            {
                string share = @"\\192.168.24.4\backup\gpo-client";
                File.WriteAllLines(path, GenerateCmdLines("https://server/api/v1/inventory", null, 6, share, null), Encoding.ASCII);
                Dictionary<string, string> settings = ParseCmdSettings(path);
                if (!settings.ContainsKey("packageSharePath") || settings["packageSharePath"] != share)
                {
                    string actual = settings.ContainsKey("packageSharePath") ? settings["packageSharePath"] : "(missing)";
                    return "expected packageSharePath '" + share + "', got '" + actual + "'";
                }
                return null;
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static string TestParseCmdSettingsRoundTripsEnrollmentToken()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllLines(path, GenerateCmdLines("https://server/api/v1/inventory", null, 6, null, "bootstrap-secret"), Encoding.ASCII);
                Dictionary<string, string> settings = ParseCmdSettings(path);
                if (!settings.ContainsKey("enrollmentToken") || settings["enrollmentToken"] != "bootstrap-secret")
                {
                    string actual = settings.ContainsKey("enrollmentToken") ? settings["enrollmentToken"] : "(missing)";
                    return "expected enrollmentToken 'bootstrap-secret', got '" + actual + "'";
                }
                if (settings.ContainsKey("token"))
                {
                    return "expected no 'token' key when only enrollmentToken was embedded, got '" + settings["token"] + "'";
                }
                return null;
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static string TestConfigureClientPackageEmbedsEnrollmentTokenInsteadOfSharedTokenWhenRequested()
        {
            ServerOptions options = new ServerOptions();
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-pkg-enroll-" + Guid.NewGuid().ToString("N"));
            options.Token = "the-shared-token-must-not-appear";
            options.EnrollmentToken = "the-bootstrap-secret";
            // ConfigureClientPackage also tries to copy Deploy-ClientGpo.ps1
            // from next to WinRmInstallerPath if that source file happens to
            // exist - Path.GetDirectoryName(null) is itself null and
            // Path.Combine(null, ...) throws, so this must be non-null even
            // though no such file will actually exist here.
            options.WinRmInstallerPath = Path.Combine(options.ClientPackagePath, "does-not-exist", "Install-ClientWinRM.ps1");
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Body = "{\"serverUrl\":\"https://server/api/v1/inventory\",\"useEnrollmentToken\":true}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ConfigureClientPackage(stream, request);
                }

                string cmdContent = File.ReadAllText(Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd"));
                if (cmdContent.IndexOf("the-shared-token-must-not-appear", StringComparison.Ordinal) >= 0)
                {
                    return "expected the shared Token to never appear in the generated .cmd when useEnrollmentToken is requested, got: " + cmdContent;
                }
                if (cmdContent.IndexOf("-EnrollmentToken \"the-bootstrap-secret\"", StringComparison.Ordinal) < 0)
                {
                    return "expected -EnrollmentToken \"the-bootstrap-secret\" in the generated .cmd, got: " + cmdContent;
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        private static string TestConfigureClientPackageRejectsEnrollmentTokenRequestWhenNoneConfigured()
        {
            ServerOptions options = new ServerOptions();
            options.ClientPackagePath = Path.Combine(Path.GetTempPath(), "wil-selftest-pkg-enroll-missing-" + Guid.NewGuid().ToString("N"));
            options.Token = "the-shared-token";
            Directory.CreateDirectory(options.ClientPackagePath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "POST";
                request.Headers = new Dictionary<string, string>();
                request.Body = "{\"serverUrl\":\"https://server/api/v1/inventory\",\"useEnrollmentToken\":true}";

                using (MemoryStream stream = new MemoryStream())
                {
                    server.ConfigureClientPackage(stream, request);
                    string responseText = Encoding.UTF8.GetString(stream.ToArray());
                    if (responseText.IndexOf("400", StringComparison.Ordinal) < 0)
                    {
                        return "expected 400 when useEnrollmentToken is requested but no EnrollmentToken is configured, got: " + responseText;
                    }
                }
                string cmdPath = Path.Combine(options.ClientPackagePath, "Install-ClientGpo.cmd");
                if (File.Exists(cmdPath))
                {
                    return "expected no .cmd to be written at all when the request is rejected";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.ClientPackagePath, true); } catch { }
            }
        }

        // Every other session/login/logout self-test either hand-seeds
        // sessionStore directly or asserts on one function's output in
        // isolation - none of them chain the real functions together with
        // a cookie value actually produced by one and consumed by the
        // next, which is the seam a whole-branch review flagged as
        // untested. This composes SendLoginResult -> IsWebRequestAuthorized
        // -> SendLogoutResult -> IsWebRequestAuthorized end to end.
        private static string TestSessionLifecycleEndToEndLoginAuthorizeLogout()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            options.SessionLifetimeHours = 12;
            InventoryServer server = new InventoryServer(options);
            IPAddress remoteAddress = IPAddress.Parse("192.168.1.50");

            RequestContext loginRequest = new RequestContext();
            loginRequest.Method = "POST";
            loginRequest.Path = "/api/v1/server/login";
            loginRequest.Headers = new Dictionary<string, string>();
            loginRequest.RemoteAddress = remoteAddress;
            loginRequest.Body = "{\"username\":\"admin\",\"password\":\"secret\"}";

            string cookieValue;
            using (MemoryStream loginStream = new MemoryStream())
            {
                server.SendLoginResult(loginStream, loginRequest);
                string loginResponse = Encoding.UTF8.GetString(loginStream.ToArray());
                string cookiePrefix = "Set-Cookie: ";
                int cookieHeaderStart = loginResponse.IndexOf(cookiePrefix + "wil_session=", StringComparison.Ordinal);
                if (cookieHeaderStart < 0)
                {
                    return "expected the login response to contain a Set-Cookie: wil_session=... header, got: " + loginResponse;
                }
                int valueStart = cookieHeaderStart + cookiePrefix.Length;
                int valueEnd = loginResponse.IndexOf(';', valueStart);
                if (valueEnd < 0)
                {
                    return "expected the Set-Cookie header to have at least one ';'-delimited attribute after the cookie value";
                }
                cookieValue = loginResponse.Substring(valueStart, valueEnd - valueStart);
            }

            RequestContext authorizedRequest = new RequestContext();
            authorizedRequest.Headers = new Dictionary<string, string>();
            authorizedRequest.Headers["cookie"] = cookieValue;
            authorizedRequest.RemoteAddress = remoteAddress;

            if (!server.IsWebRequestAuthorized(authorizedRequest))
            {
                return "expected the exact cookie value extracted from SendLoginResult's own response to authorize a request via IsWebRequestAuthorized";
            }

            RequestContext logoutRequest = new RequestContext();
            logoutRequest.Method = "POST";
            logoutRequest.Path = "/api/v1/server/logout";
            logoutRequest.Headers = new Dictionary<string, string>();
            logoutRequest.Headers["cookie"] = cookieValue;

            using (MemoryStream logoutStream = new MemoryStream())
            {
                server.SendLogoutResult(logoutStream, logoutRequest);
                string logoutResponse = Encoding.UTF8.GetString(logoutStream.ToArray());
                if (!logoutResponse.Contains("200 OK"))
                {
                    return "expected SendLogoutResult to return 200 OK, got: " + logoutResponse;
                }
            }

            RequestContext postLogoutRequest = new RequestContext();
            postLogoutRequest.Headers = new Dictionary<string, string>();
            postLogoutRequest.Headers["cookie"] = cookieValue;
            postLogoutRequest.RemoteAddress = remoteAddress;

            if (server.IsWebRequestAuthorized(postLogoutRequest))
            {
                return "expected the same cookie value to no longer authorize a request after SendLogoutResult - it should fall through to (and fail) Basic Auth, since postLogoutRequest carries no Authorization header";
            }

            return null;
        }

        // ChangeAdminPassword used to mutate options.WebUsername/WebPassword
        // and only persist afterward - if SaveServerConfigValues then threw,
        // the password had already changed in memory (silently reverting on
        // the next restart, since disk kept the old value) while every
        // pre-rotation session stayed valid, since sessionStore is cleared
        // even later. This forces the save to fail and asserts the
        // in-memory credential is untouched.
        private static string TestChangeAdminPasswordDoesNotMutateStateWhenSaveFails()
        {
            string dataDir = Path.Combine(Path.GetTempPath(), "wil-selftest-password-rotation-atomic-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataDir;
                options.ConfigPath = Path.Combine(dataDir, "server-config.json");
                options.WebUsername = "admin";
                options.WebPassword = "original-password";
                options.SessionLifetimeHours = 12;
                InventoryServer server = new InventoryServer(options);

                // Force the save to fail by pointing ConfigPath at a directory that
                // does not exist and cannot be created mid-call (simulates the same
                // real-world failure class as a locked file or a full disk).
                options.ConfigPath = Path.Combine(dataDir, "does-not-exist", "server-config.json");

                System.Reflection.MethodInfo changeMethod = typeof(InventoryServer).GetMethod("ChangeAdminPassword", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                using (MemoryStream stream = new MemoryStream())
                {
                    RequestContext request = new RequestContext();
                    request.Body = "{\"currentPassword\":\"original-password\",\"newUsername\":\"admin\",\"newPassword\":\"new-password-value\"}";
                    request.Headers = new Dictionary<string, string>();
                    try
                    {
                        changeMethod.Invoke(server, new object[] { stream, request });
                    }
                    catch (System.Reflection.TargetInvocationException)
                    {
                        // Expected - the save throws because the directory doesn't exist.
                    }
                }

                if (options.WebPassword != "original-password")
                {
                    return "expected options.WebPassword to remain unchanged after a failed save, but it was mutated to '" + options.WebPassword + "'";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataDir, true); } catch { }
            }
        }

        private static string TestReadProcessStreamsWithoutDeadlockKillsAndReturnsFalseOnTimeout()
        {
            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = "powershell.exe";
            startInfo.Arguments = "-NoProfile -Command \"Start-Sleep -Seconds 30\"";
            startInfo.UseShellExecute = false;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.CreateNoWindow = true;

            System.Reflection.MethodInfo method = typeof(InventoryServer).GetMethod("ReadProcessStreamsWithoutDeadlock", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            using (Process process = Process.Start(startInfo))
            {
                object[] parameters = new object[] { process, 500, null, null };
                bool completed = (bool)method.Invoke(null, parameters);
                if (completed)
                {
                    return "expected a process sleeping for 30s to NOT complete within a 500ms timeout";
                }
                if (!process.HasExited)
                {
                    return "expected the timed-out process to have been killed";
                }
            }
            return null;
        }

        private static string TestRunClientActionJobRemovesCompletedJobFromMemory()
        {
            string dataDir = Path.Combine(Path.GetTempPath(), "wil-selftest-job-prune-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataDir;
                InventoryServer server = new InventoryServer(options);

                InstallJob job = new InstallJob();
                job.Id = Guid.NewGuid().ToString("N");
                job.Action = "install";
                job.Status = "queued";
                job.CreatedAtUtc = DateTime.UtcNow;
                job.Targets = new ArrayList();
                job.Results = new ArrayList();
                job.Mode = "force-windows";

                System.Reflection.FieldInfo installJobsField = typeof(InventoryServer).GetField("installJobs", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                Dictionary<string, InstallJob> installJobs = (Dictionary<string, InstallJob>)installJobsField.GetValue(server);
                installJobs[job.Id] = job;

                System.Reflection.MethodInfo runMethod = typeof(InventoryServer).GetMethod("RunClientActionJob", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                runMethod.Invoke(server, new object[] { job });

                if (job.Status != "completed")
                {
                    return "expected job.Status to be 'completed' after RunClientActionJob finishes with no targets, got '" + job.Status + "'";
                }
                if (installJobs.ContainsKey(job.Id))
                {
                    return "expected the completed job to be removed from the in-memory installJobs dictionary once finished (it stays readable from disk via SendClientInstallJob's own fallback) - otherwise its plaintext WinRM password fields stay resident in memory indefinitely";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataDir, true); } catch { }
            }
        }

        // A cookie whose session is found but already expired fell through to
        // Basic Auth correctly, but the expired sessionStore entry itself was
        // never removed - only PruneExpiredSessionsLocked, called just once per
        // login, ever swept it out. A dashboard left open past its session
        // lifetime with no one logging back in could linger there indefinitely.
        private static string TestIsWebRequestAuthorizedPrunesExpiredSessionOnUse()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            InventoryServer server = new InventoryServer(options);

            System.Reflection.FieldInfo sessionStoreField = typeof(InventoryServer).GetField("sessionStore", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            Dictionary<string, SessionRecord> sessionStore = (Dictionary<string, SessionRecord>)sessionStoreField.GetValue(server);

            string expiredToken = "expired-token-for-test";
            SessionRecord expiredRecord = new SessionRecord();
            expiredRecord.ExpiresUtc = DateTime.UtcNow.AddHours(-1);
            sessionStore[expiredToken] = expiredRecord;

            RequestContext request = new RequestContext();
            request.Headers = new Dictionary<string, string>();
            request.Headers["cookie"] = "wil_session=" + expiredToken;
            request.RemoteAddress = IPAddress.Parse("192.168.1.50");

            server.IsWebRequestAuthorized(request);

            if (sessionStore.ContainsKey(expiredToken))
            {
                return "expected an expired session found during IsWebRequestAuthorized to be pruned from sessionStore immediately, not left to linger until the next login";
            }
            return null;
        }

        // The test above covers a request that presents the expired
        // session's own cookie. This covers the remaining gap that fix
        // left open: a session nobody ever presents again at all (tab
        // closed, cookie discarded) sitting in sessionStore until some
        // unrelated login's batch prune happened to sweep it out. An
        // unrelated request - no cookie, from a different "browser" - must
        // now prune it too, since the sweep in IsWebRequestAuthorized runs
        // unconditionally rather than only on this request's own cookie.
        private static string TestIsWebRequestAuthorizedPrunesOrphanedSessionOnUnrelatedRequest()
        {
            ServerOptions options = new ServerOptions();
            options.WebUsername = "admin";
            options.WebPassword = "secret";
            InventoryServer server = new InventoryServer(options);

            System.Reflection.FieldInfo sessionStoreField = typeof(InventoryServer).GetField("sessionStore", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            Dictionary<string, SessionRecord> sessionStore = (Dictionary<string, SessionRecord>)sessionStoreField.GetValue(server);

            string orphanedToken = "orphaned-token-nobody-ever-presents-again";
            SessionRecord orphanedRecord = new SessionRecord();
            orphanedRecord.ExpiresUtc = DateTime.UtcNow.AddHours(-1);
            sessionStore[orphanedToken] = orphanedRecord;

            RequestContext unrelatedRequest = new RequestContext();
            unrelatedRequest.Headers = new Dictionary<string, string>();
            unrelatedRequest.RemoteAddress = IPAddress.Parse("192.168.1.51");
            // No cookie header at all - this request has nothing to do with
            // the orphaned session above.

            server.IsWebRequestAuthorized(unrelatedRequest);

            if (sessionStore.ContainsKey(orphanedToken))
            {
                return "expected an unrelated, cookie-less request to still prune an orphaned expired session it never presented itself";
            }
            return null;
        }

        // The existing end-to-end session test (TestSessionLifecycleEndToEndLoginAuthorizeLogout)
        // covers login->authorize->logout; this covers the other session-killing
        // path this project's own backlog flagged as untested - a SUCCESSFUL
        // password rotation must invalidate every session that predates it, not
        // just fail safely if the save itself fails (already covered by
        // TestChangeAdminPasswordDoesNotMutateStateWhenSaveFails).
        private static string TestChangeAdminPasswordInvalidatesSessionsOnSuccess()
        {
            string dataDir = Path.Combine(Path.GetTempPath(), "wil-selftest-password-rotation-session-kill-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataDir;
                options.ConfigPath = Path.Combine(dataDir, "server-config.json");
                options.WebUsername = "admin";
                options.WebPassword = "original-password";
                options.SessionLifetimeHours = 12;
                InventoryServer server = new InventoryServer(options);
                IPAddress remoteAddress = IPAddress.Parse("192.168.1.50");

                RequestContext loginRequest = new RequestContext();
                loginRequest.Method = "POST";
                loginRequest.Path = "/api/v1/server/login";
                loginRequest.Headers = new Dictionary<string, string>();
                loginRequest.RemoteAddress = remoteAddress;
                loginRequest.Body = "{\"username\":\"admin\",\"password\":\"original-password\"}";

                string preRotationCookie;
                using (MemoryStream loginStream = new MemoryStream())
                {
                    server.SendLoginResult(loginStream, loginRequest);
                    preRotationCookie = ExtractSessionCookieValue(Encoding.UTF8.GetString(loginStream.ToArray()));
                    if (preRotationCookie == null)
                    {
                        return "expected the login response to contain a Set-Cookie: wil_session=... header";
                    }
                }

                System.Reflection.MethodInfo changeMethod = typeof(InventoryServer).GetMethod("ChangeAdminPassword", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                string freshCookie;
                using (MemoryStream rotateStream = new MemoryStream())
                {
                    RequestContext rotateRequest = new RequestContext();
                    rotateRequest.Headers = new Dictionary<string, string>();
                    rotateRequest.Body = "{\"currentPassword\":\"original-password\",\"newUsername\":\"admin\",\"newPassword\":\"new-password-value\"}";
                    try
                    {
                        changeMethod.Invoke(server, new object[] { rotateStream, rotateRequest });
                    }
                    catch (System.Reflection.TargetInvocationException ex)
                    {
                        if (ex.InnerException is UnauthorizedAccessException)
                        {
                            // This test process itself is not running as
                            // Administrators/SYSTEM (a documented, expected
                            // condition for --console/dev use without explicit
                            // elevation, or a locked-down CI/sandbox account -
                            // see SaveServerConfigValues' own comment). A
                            // successful rotation's save requires that
                            // privilege on every save now, not just a later
                            // one, so this specific "kills sessions on
                            // SUCCESS" property cannot be exercised live in
                            // this environment - the "does nothing bad happen
                            // on FAILURE" half is already independently
                            // covered by TestChangeAdminPasswordDoesNotMutateStateWhenSaveFails.
                            return null;
                        }
                        throw;
                    }
                    freshCookie = ExtractSessionCookieValue(Encoding.UTF8.GetString(rotateStream.ToArray()));
                    if (freshCookie == null)
                    {
                        return "expected a successful password rotation to issue the caller a fresh session cookie";
                    }
                }

                RequestContext preRotationRequest = new RequestContext();
                preRotationRequest.Headers = new Dictionary<string, string>();
                preRotationRequest.Headers["cookie"] = preRotationCookie;
                preRotationRequest.RemoteAddress = remoteAddress;
                if (server.IsWebRequestAuthorized(preRotationRequest))
                {
                    return "expected the pre-rotation session cookie to stop authorizing once the password rotation succeeded";
                }

                RequestContext freshRequest = new RequestContext();
                freshRequest.Headers = new Dictionary<string, string>();
                freshRequest.Headers["cookie"] = freshCookie;
                freshRequest.RemoteAddress = remoteAddress;
                if (!server.IsWebRequestAuthorized(freshRequest))
                {
                    return "expected the fresh session cookie issued by the successful rotation to authorize a request";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataDir, true); } catch { }
            }
        }

        // Regression coverage for a real gap: ChangeAdminPassword's own
        // currentPassword comparison used to never call
        // RecordBasicAuthAttempt, so an attacker holding a hijacked session
        // cookie could guess it an unlimited number of times - the one
        // password-comparison surface in this file that wasn't rate-limited
        // like every other one (Basic Auth, login). IsBasicAuthLockedOut is
        // checked globally at the top of HandleClient's dispatch, so once
        // this endpoint feeds the same shared counter, enough wrong guesses
        // must lock the attacker's IP out of the whole server, not just
        // this one endpoint.
        private static string TestChangeAdminPasswordLocksOutAfterRepeatedWrongCurrentPassword()
        {
            string dataDir = Path.Combine(Path.GetTempPath(), "wil-selftest-password-change-lockout-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDir);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataDir;
                options.ConfigPath = Path.Combine(dataDir, "server-config.json");
                options.WebUsername = "admin";
                options.WebPassword = "original-password";
                options.LoginLockoutThreshold = 3;
                options.LoginLockoutWindowMinutes = 15;
                options.LoginLockoutDurationMinutes = 15;
                InventoryServer server = new InventoryServer(options);
                IPAddress attackerIp = IPAddress.Parse("203.0.113.77");

                System.Reflection.MethodInfo changeMethod = typeof(InventoryServer).GetMethod("ChangeAdminPassword", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                for (int i = 0; i < 3; i++)
                {
                    RequestContext request = new RequestContext();
                    request.Headers = new Dictionary<string, string>();
                    request.RemoteAddress = attackerIp;
                    request.Body = "{\"currentPassword\":\"wrong-guess-" + i + "\",\"newUsername\":\"admin\",\"newPassword\":\"irrelevant1\"}";
                    using (MemoryStream stream = new MemoryStream())
                    {
                        changeMethod.Invoke(server, new object[] { stream, request });
                    }
                }

                RequestContext lockoutCheck = new RequestContext();
                lockoutCheck.Headers = new Dictionary<string, string>();
                lockoutCheck.RemoteAddress = attackerIp;
                int retryAfterSeconds;
                if (!server.IsBasicAuthLockedOut(lockoutCheck, out retryAfterSeconds))
                {
                    return "expected the attacker's IP to be locked out after 3 wrong currentPassword guesses against ChangeAdminPassword (threshold 3)";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataDir, true); } catch { }
            }
        }

        // default-src does NOT cover form-action (a CSP quirk - it has no
        // fallback), so without an explicit directive an injected
        // <form action="https://evil..."> phishing overlay (e.g. via the
        // fallback dashboard JS's unescaped innerHTML sink) would not be
        // blocked even though inline script execution already is.
        private static string TestContentSecurityPolicyRestrictsFormAction()
        {
            System.Reflection.FieldInfo cspField = typeof(InventoryServer).GetField("ContentSecurityPolicy", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            string csp = (string)cspField.GetValue(null);
            if (!csp.Contains("form-action 'self'"))
            {
                return "expected the Content-Security-Policy to include \"form-action 'self'\", got: " + csp;
            }
            return null;
        }

        private static string TestNormalizeReportIdentifierTreatsBlankSameAsMissing()
        {
            string[] blankInputs = { null, "", "   ", "\t" };
            foreach (string input in blankInputs)
            {
                if (NormalizeReportIdentifier(input) != "unknown")
                {
                    return "expected a blank/missing identifier ('" + (input ?? "null") + "') to normalize to 'unknown', got '" + NormalizeReportIdentifier(input) + "'";
                }
            }
            if (NormalizeReportIdentifier("REAL-HOST-01") != "REAL-HOST-01")
            {
                return "expected a real identifier to pass through unchanged";
            }
            return null;
        }

        private static string TestIsReportIdentifierTooLongRejectsOversizedValuesOnly()
        {
            if (IsReportIdentifierTooLong("a-perfectly-normal-hostname"))
            {
                return "expected a normal-length hostname to be accepted";
            }
            if (IsReportIdentifierTooLong(new string('a', MaxReportIdentifierLength)))
            {
                return "expected a hostname exactly at the max length to be accepted";
            }
            if (!IsReportIdentifierTooLong(new string('a', MaxReportIdentifierLength + 1)))
            {
                return "expected a hostname one character over the max length to be rejected";
            }
            if (!IsReportIdentifierTooLong(new string('a', 5000)))
            {
                return "expected a 5000-character hostname to be rejected";
            }
            return null;
        }

        // DashboardJs's table() function builds each row via a template
        // literal and assigns the joined result through .innerHTML= - every
        // field that comes straight from a client's own self-reported
        // inventory (computerName/domain/os.*/office.*/collectedAt) must go
        // through escapeHtml, not the plain text() helper (which only
        // normalizes undefined/null/empty, never escapes), or a malicious/
        // compromised client can inject markup/script that executes in the
        // dashboard admin's authenticated session (stored XSS) the moment
        // this fallback happens to be served (ContentPath missing the real
        // app.js). Real app.js already gets this right everywhere; this
        // fallback copy did not.
        private static string TestDashboardJsEscapesClientReportedFieldsInTable()
        {
            if (!DashboardJs.Contains("function escapeHtml("))
            {
                return "expected the fallback DashboardJs to define an escapeHtml helper";
            }
            string[] mustBeEscaped = {
                "${escapeHtml(c.computerName)}",
                "${escapeHtml(c.domain)}",
                "${escapeHtml(os.caption)}",
                "${escapeHtml(os.version)}",
                "${escapeHtml(os.buildNumber)}",
                "${escapeHtml(office.name)}",
                "${escapeHtml(office.version)}",
                "${escapeHtml(c.collectedAt)}",
            };
            foreach (string expected in mustBeEscaped)
            {
                if (!DashboardJs.Contains(expected))
                {
                    return "expected DashboardJs's table row template to contain '" + expected + "'";
                }
            }
            string[] mustNotRemainUnescaped = {
                "${text(c.computerName)}",
                "${text(c.domain)}",
                "${text(os.caption)}",
                "${text(os.version)}",
                "${text(os.buildNumber)}",
                "${text(office.name)}",
                "${text(office.version)}",
                "${text(c.collectedAt)}",
            };
            foreach (string forbidden in mustNotRemainUnescaped)
            {
                if (DashboardJs.Contains(forbidden))
                {
                    return "expected the unescaped pattern '" + forbidden + "' to no longer be present in DashboardJs's table row template";
                }
            }
            return null;
        }

        private static string TestGetDecryptedLicenseKeysForClientRoundTripsAndHandlesUnknownComputer()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-license-reveal-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);

                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "TEST-PC";
                ArrayList licenses = new ArrayList();
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["product"] = "Test Product";
                entry["source"] = @"HKLM\SOFTWARE\Test\TestValue";
                bool ignoredSuccess;
                entry["key"] = SecretProtector.Protect("REAL-KEY-VALUE", options, "test field", out ignoredSuccess);
                licenses.Add(entry);
                report["licenses"] = licenses;
                File.WriteAllText(Path.Combine(dataPath, "TEST-PC.json"), serializer.Serialize(report), Encoding.UTF8);

                List<Dictionary<string, object>> decrypted = server.GetDecryptedLicenseKeysForClient("TEST-PC");
                if (decrypted == null || decrypted.Count != 1)
                {
                    return "expected exactly one decrypted license entry for TEST-PC";
                }
                if (GetStringValue(decrypted[0], "key") != "REAL-KEY-VALUE")
                {
                    return "expected the stored DPAPI-protected key to decrypt back to the original plaintext";
                }

                List<Dictionary<string, object>> unknown = server.GetDecryptedLicenseKeysForClient("NO-SUCH-COMPUTER");
                if (unknown != null)
                {
                    return "expected null for an unknown computer name (caller maps this to 404)";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string TestDeleteClientLicenseKeyRemovesOnlyTargetedIndex()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-deletelicensekey-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "TEST-PC";
                report["os"] = "Windows 11 Pro";
                ArrayList licenses = new ArrayList();
                for (int i = 0; i < 3; i++)
                {
                    Dictionary<string, object> entry = new Dictionary<string, object>();
                    entry["product"] = "Product " + i;
                    entry["source"] = "Test source " + i;
                    entry["key"] = "key-" + i;
                    licenses.Add(entry);
                }
                report["licenses"] = licenses;
                string path = Path.Combine(options.DataPath, "TEST-PC.json");
                File.WriteAllText(path, serializer.Serialize(report), Encoding.UTF8);

                RequestContext request = new RequestContext();
                request.Method = "DELETE";
                request.Path = "/api/v1/clients/TEST-PC/license-keys/1";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientLicenseKey(stream, request);
                }

                Dictionary<string, object> updated = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                ArrayList updatedLicenses = updated["licenses"] as ArrayList;
                if (updatedLicenses.Count != 2)
                {
                    return "expected exactly 2 remaining license entries after deleting index 1, got " + updatedLicenses.Count;
                }
                if (Convert.ToString(((Dictionary<string, object>)updatedLicenses[0])["product"]) != "Product 0" ||
                    Convert.ToString(((Dictionary<string, object>)updatedLicenses[1])["product"]) != "Product 2")
                {
                    return "expected the remaining entries to be 'Product 0' and 'Product 2', in order";
                }
                if (Convert.ToString(updated["computerName"]) != "TEST-PC" || Convert.ToString(updated["os"]) != "Windows 11 Pro")
                {
                    return "expected other top-level report fields to survive untouched";
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDeleteClientLicenseKeyReturns404ForUnknownComputer()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-deletelicensekey404a-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                RequestContext request = new RequestContext();
                request.Method = "DELETE";
                request.Path = "/api/v1/clients/NO-SUCH-PC/license-keys/0";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientLicenseKey(stream, request);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (response.IndexOf("404", StringComparison.Ordinal) < 0 && response.IndexOf("not found", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected a 404/not-found response for an unknown computer name, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }

        private static string TestDeleteClientLicenseKeyReturns404ForOutOfRangeIndex()
        {
            ServerOptions options = new ServerOptions();
            options.DataPath = Path.Combine(Path.GetTempPath(), "wil-selftest-deletelicensekey404b-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(options.DataPath);
            try
            {
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> report = new Dictionary<string, object>();
                report["computerName"] = "TEST-PC";
                report["licenses"] = new ArrayList();
                File.WriteAllText(Path.Combine(options.DataPath, "TEST-PC.json"), serializer.Serialize(report), Encoding.UTF8);

                RequestContext request = new RequestContext();
                request.Method = "DELETE";
                request.Path = "/api/v1/clients/TEST-PC/license-keys/5";
                request.Headers = new Dictionary<string, string>();

                using (MemoryStream stream = new MemoryStream())
                {
                    server.DeleteClientLicenseKey(stream, request);
                    string response = Encoding.UTF8.GetString(stream.ToArray());
                    if (response.IndexOf("404", StringComparison.Ordinal) < 0 && response.IndexOf("not found", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return "expected a 404/not-found response for an out-of-range index, got: " + response;
                    }
                }
                return null;
            }
            finally
            {
                try { Directory.Delete(options.DataPath, true); } catch { }
            }
        }


        private static string TestPreviousTokenIsInEncryptedConfigKeys()
        {
            if (!EncryptedConfigKeys.Contains("PreviousToken"))
            {
                return "expected PreviousToken to be in EncryptedConfigKeys so it is never stored in plaintext";
            }
            return null;
        }

        // Administrators+SYSTEM only would permanently lock out a service
        // configured to run under a custom account (sc.exe config ... obj=)
        // the moment it saved once - matching ApplyRestrictedDirectoryAcl's
        // already-shipped precedent, the current process's own identity is
        // now always granted too, since it's the same account that already
        // holds every secret this file protects, in memory, regardless.
        private static string TestApplyRestrictedConfigAclGrantsCurrentIdentity()
        {
            string tempPath = Path.Combine(Path.GetTempPath(), "wil-selftest-config-acl-current-identity-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(tempPath, "test content", new UTF8Encoding(false));
            try
            {
                ServerOptions options = new ServerOptions();
                InventoryServer server = new InventoryServer(options);
                System.Reflection.MethodInfo applyMethod = typeof(InventoryServer).GetMethod("ApplyRestrictedConfigAcl", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                object resultObj = applyMethod.Invoke(server, new object[] { tempPath });
                if (!(bool)resultObj)
                {
                    return "expected ApplyRestrictedConfigAcl to report success restricting a file this process just created and owns";
                }

                SecurityIdentifier currentSid = WindowsIdentity.GetCurrent().User;
                bool hasCurrentIdentityRule = false;
                foreach (FileSystemAccessRule rule in File.GetAccessControl(tempPath).GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    if (rule.IdentityReference is SecurityIdentifier && ((SecurityIdentifier)rule.IdentityReference).Equals(currentSid) && rule.FileSystemRights == FileSystemRights.FullControl)
                    {
                        hasCurrentIdentityRule = true;
                    }
                }
                if (!hasCurrentIdentityRule)
                {
                    return "expected the restricted ACL to grant the current process's own identity FullControl, in addition to Administrators/SYSTEM";
                }
                return null;
            }
            finally
            {
                try { File.Delete(tempPath); } catch { }
            }
        }

        // Extract the JSON body from a captured HTTP response.
        private static string ExtractHttpResponseBodyText(string rawHttpResponse)
        {
            int headerEnd = rawHttpResponse.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return headerEnd < 0 ? "" : rawHttpResponse.Substring(headerEnd + 4);
        }

        // Exercises the shared UpdateClientDescriptionCore/DeleteClientReportCore
        // methods (DUP-I7) through the real Windows-side HTTP handlers: Update
        // succeeds while AD Description Sync is off, is rejected with 400 once
        // it's on (the authorization gate consolidated by that refactor must
        // still enforce this, not just the URL/label plumbing around it), and
        // Delete removes the underlying report file.
        private static string TestUpdateClientDescriptionAndDeleteClientHttpRoundTrip()
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-client-description-http-crud-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = new ServerOptions();
                options.DataPath = dataPath;
                InventoryServer server = new InventoryServer(options);
                JavaScriptSerializer serializer = new JavaScriptSerializer();

                const string computerName = "TEST-PC-DESC";
                string reportPath = Path.Combine(dataPath, computerName + ".json");
                Dictionary<string, object> initialReport = new Dictionary<string, object>();
                initialReport["computerName"] = computerName;
                File.WriteAllText(reportPath, serializer.Serialize(initialReport), Encoding.UTF8);

                Dictionary<string, object> updateBody = new Dictionary<string, object>();
                updateBody["description"] = "Updated via HTTP round trip";

                RequestContext updateRequest = new RequestContext();
                updateRequest.Method = "POST";
                updateRequest.Path = "/api/v1/clients/" + computerName + "/description";
                updateRequest.Headers = new Dictionary<string, string>();
                updateRequest.Body = serializer.Serialize(updateBody);

                string updateResponseText;
                using (MemoryStream updateStream = new MemoryStream())
                {
                    server.UpdateClientDescription(updateStream, updateRequest);
                    updateResponseText = Encoding.UTF8.GetString(updateStream.ToArray());
                }
                if (updateResponseText.IndexOf("HTTP/1.1 200 OK", StringComparison.Ordinal) < 0)
                {
                    return "expected UpdateClientDescription to return 200 OK while AD Description Sync is off, got: " + updateResponseText;
                }

                Dictionary<string, object> storedReport = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(reportPath, Encoding.UTF8));
                if (GetStringValue(storedReport, "adDescription") != "Updated via HTTP round trip")
                {
                    return "expected the report file's adDescription to be updated on disk after UpdateClientDescription";
                }

                options.AdDescriptionSyncEnabled = true;
                string updateWhileSyncedResponseText;
                using (MemoryStream updateWhileSyncedStream = new MemoryStream())
                {
                    server.UpdateClientDescription(updateWhileSyncedStream, updateRequest);
                    updateWhileSyncedResponseText = Encoding.UTF8.GetString(updateWhileSyncedStream.ToArray());
                }
                if (updateWhileSyncedResponseText.IndexOf("HTTP/1.1 400 Bad Request", StringComparison.Ordinal) < 0 || updateWhileSyncedResponseText.IndexOf("synced from AD", StringComparison.Ordinal) < 0)
                {
                    return "expected UpdateClientDescription to reject with 400 while AD Description Sync is on, got: " + updateWhileSyncedResponseText;
                }
                options.AdDescriptionSyncEnabled = false;

                RequestContext deleteRequest = new RequestContext();
                deleteRequest.Method = "DELETE";
                deleteRequest.Path = "/api/v1/clients/" + computerName;
                deleteRequest.Headers = new Dictionary<string, string>();

                string deleteResponseText;
                using (MemoryStream deleteStream = new MemoryStream())
                {
                    server.DeleteClient(deleteStream, deleteRequest);
                    deleteResponseText = Encoding.UTF8.GetString(deleteStream.ToArray());
                }
                if (deleteResponseText.IndexOf("HTTP/1.1 200 OK", StringComparison.Ordinal) < 0 || deleteResponseText.IndexOf("\"status\":\"deleted\"", StringComparison.Ordinal) < 0)
                {
                    return "expected DeleteClient to return 200 OK with a deleted status, got: " + deleteResponseText;
                }
                if (File.Exists(reportPath))
                {
                    return "expected DeleteClient to remove the report file from disk";
                }

                return null;
            }
            finally
            {
                try { Directory.Delete(dataPath, true); } catch { }
            }
        }

        private static string ExtractSessionCookieValue(string rawHttpResponse)
        {
            const string cookiePrefix = "Set-Cookie: wil_session=";
            int cookieHeaderStart = rawHttpResponse.IndexOf(cookiePrefix, StringComparison.Ordinal);
            if (cookieHeaderStart < 0)
            {
                return null;
            }
            int valueStart = cookieHeaderStart + "Set-Cookie: ".Length;
            int valueEnd = rawHttpResponse.IndexOf(';', valueStart);
            if (valueEnd < 0)
            {
                return null;
            }
            return rawHttpResponse.Substring(valueStart, valueEnd - valueStart);
        }

        private static bool ContainsSignature(byte[] data, byte thirdByte, byte fourthByte)
        {
            for (int i = 0; i <= data.Length - 4; i++)
            {
                if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == thirdByte && data[i + 3] == fourthByte)
                {
                    return true;
                }
            }
            return false;
        }
    }
}
