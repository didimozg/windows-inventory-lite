using System;
using System.Net;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private static Uri ResolveCabRedirect(Uri current, string location, int redirectsFollowed)
        {
            if (redirectsFollowed >= 5) throw new InvalidOperationException("WSUS CAB download exceeded five redirects.");
            if (String.IsNullOrEmpty(location)) throw new InvalidOperationException("WSUS CAB redirect has no Location header.");
            Uri next;
            if (!Uri.TryCreate(current, location, out next)) throw new InvalidOperationException("Invalid WSUS CAB redirect URL.");
            string reason;
            if (!String.IsNullOrEmpty(next.UserInfo) || !next.IsDefaultPort || !IsAllowedWsusDownloadUrl(next.AbsoluteUri, out reason))
            {
                throw new InvalidOperationException("WSUS CAB redirect must target an allowed Microsoft HTTPS download host.");
            }
            return next;
        }

        private HttpWebResponse OpenDownloadResponse(string url, int timeoutMs, bool allowCabRedirects)
        {
            Uri current = new Uri(url);
            for (int redirects = 0; ; redirects++)
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(current);
                if (current.Scheme == Uri.UriSchemeHttps) ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;
                request.Timeout = timeoutMs;
                request.ReadWriteTimeout = timeoutMs;
                request.AllowAutoRedirect = false;
                IWebProxy proxy = BuildOutboundProxy();
                if (proxy != null) request.Proxy = proxy;
                HttpWebResponse response = (HttpWebResponse)request.GetResponse();
                int statusCode = (int)response.StatusCode;
                if (statusCode < 300 || statusCode >= 400) return response;
                using (response)
                {
                    if (!allowCabRedirects) throw new InvalidOperationException("Server responded with a redirect (" + statusCode + ") instead of the file - refusing to follow it to an unvalidated host.");
                    if (statusCode != 301 && statusCode != 302 && statusCode != 303 && statusCode != 307 && statusCode != 308)
                    {
                        throw new InvalidOperationException("Unsupported WSUS CAB redirect status.");
                    }
                    current = ResolveCabRedirect(current, response.Headers["Location"], redirects);
                }
            }
        }
    }
}
