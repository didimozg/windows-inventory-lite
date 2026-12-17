using System;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static bool TryResolveDeploymentCredentials(ServerOptions settings, bool global, ref string username, ref string password, out string source, out string error)
        {
            source = "service-identity";
            error = null;
            username = username ?? "";
            password = password ?? "";
            if (username.Length != 0 || password.Length != 0)
            {
                source = "manual";
            }
            else if (global && (!String.IsNullOrEmpty(settings.ClientUpdateUsername) || !String.IsNullOrEmpty(settings.ClientUpdatePassword)))
            {
                username = settings.ClientUpdateUsername ?? "";
                password = settings.ClientUpdatePassword ?? "";
                source = "saved-winrm";
            }
            else if (global && settings.AdSyncEnabled)
            {
                if (settings.AdUseServiceIdentity) { source = "ad-service-identity"; return true; }
                username = settings.AdUsername ?? "";
                password = settings.AdPassword ?? "";
                source = "saved-ad";
                if (username.Length == 0 && password.Length == 0)
                {
                    error = "Global AD credentials are enabled but no account is saved.";
                    return false;
                }
            }
            if ((username.Length == 0) != (password.Length == 0))
            {
                error = "Both username and password are required for the selected credential source: " + source + ".";
                return false;
            }
            return true;
        }

        private static string TestDeploymentCredentialPrecedence()
        {
            ServerOptions settings = new ServerOptions();
            settings.ClientUpdateUsername = "winrm"; settings.ClientUpdatePassword = "fixture-password";
            settings.AdSyncEnabled = true; settings.AdUsername = "ad"; settings.AdPassword = "fixture-password";
            string username = "manual", password = "fixture-password", source, error;
            if (!TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error) || source != "manual" || username != "manual") return "Manual account did not take precedence.";
            username = password = "";
            if (!TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error) || source != "saved-winrm" || username != "winrm") return "Saved WinRM precedence failed.";
            settings.ClientUpdateUsername = settings.ClientUpdatePassword = ""; username = password = "";
            if (!TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error) || source != "saved-ad" || username != "ad") return "AD fallback failed.";
            username = password = ""; settings.AdUseServiceIdentity = true;
            if (!TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error) || source != "ad-service-identity" || username != "") return "AD service identity failed.";
            username = password = "";
            if (!TryResolveDeploymentCredentials(settings, false, ref username, ref password, out source, out error) || source != "service-identity") return "Manual mode used a global account.";
            username = "incomplete"; password = "";
            if (TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error) || error == null) return "Incomplete credentials were accepted.";
            settings.ClientUpdateUsername = "incomplete"; username = password = "";
            if (TryResolveDeploymentCredentials(settings, true, ref username, ref password, out source, out error)) return "Incomplete saved account silently fell back.";
            return null;
        }
    }
}
