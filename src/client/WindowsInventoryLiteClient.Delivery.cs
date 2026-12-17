using System;
using System.Net;
using System.Net.Sockets;
using System.IO;
using System.Text;
using System.Threading;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryCollector
    {
        private string PostInventoryWithRetry(string json)
        {
            Random jitter = new Random();
            return DeliverInventory(delegate { return PostJson(options.ServerUrl, json, options.Token); },
                delegate(int milliseconds)
                {
                    DebugLogger.Log(options, "Server", "Inventory delivery failed temporarily; retrying the saved snapshot in " + milliseconds / 1000 + " seconds.");
                    if (stopping == null) { Thread.Sleep(milliseconds); return false; }
                    return stopping.WaitOne(milliseconds, false);
                }, delegate(int ceiling) { return jitter.Next(ceiling); });
        }

        internal static string DeliverInventory(Func<string> send, Func<int, bool> wait, Func<int, int> jitter)
        {
            int[] delays = new int[] { 30000, 120000, 300000 };
            for (int attempt = 0; ; attempt++)
            {
                try { return send(); }
                catch (WebException ex)
                {
                    HttpWebResponse response = ex.Response as HttpWebResponse;
                    int status = response == null ? 0 : (int)response.StatusCode;
                    bool transient = IsTransientInventoryFailure(ex.Status, status);
                    // Error responses also own connections and must be closed before waiting.
                    if (ex.Response != null) ex.Response.Close();
                    if (!transient || attempt >= delays.Length)
                    {
                        if (status != 0) throw new InvalidOperationException("Server returned HTTP " + status, ex);
                        throw;
                    }
                    if (wait(delays[attempt] + jitter(5001)))
                        throw new OperationCanceledException("Inventory delivery stopped during service shutdown.");
                }
            }
        }

        internal static bool IsTransientInventoryFailure(WebExceptionStatus transport, int status)
        {
            if (status != 0)
                return status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504;
            return transport == WebExceptionStatus.Timeout || transport == WebExceptionStatus.ConnectFailure
                || transport == WebExceptionStatus.NameResolutionFailure || transport == WebExceptionStatus.ProxyNameResolutionFailure
                || transport == WebExceptionStatus.ConnectionClosed || transport == WebExceptionStatus.KeepAliveFailure
                || transport == WebExceptionStatus.ReceiveFailure || transport == WebExceptionStatus.SendFailure;
        }

        private static string TestInventoryDeliveryRetries()
        {
            int attempts = 0;
            int waits = 0;
            int[] expected = new int[] { 30000, 120000, 300000 };
            string snapshot = "unchanged inventory";
            string result = DeliverInventory(delegate
            {
                attempts++;
                if (attempts < 4) throw new WebException("offline", WebExceptionStatus.ConnectFailure);
                return snapshot;
            }, delegate(int delay)
            {
                if (delay != expected[waits++]) throw new InvalidOperationException("Incorrect retry delay.");
                return false;
            }, delegate(int ceiling) { return 0; });
            if (result != snapshot || attempts != 4 || waits != 3) return "Retry did not recover within its limit.";
            attempts = 0;
            try
            {
                DeliverInventory(delegate { attempts++; throw new WebException("offline", WebExceptionStatus.Timeout); },
                    delegate(int delay) { return false; }, delegate(int ceiling) { return ceiling - 1; });
                return "Exhausted delivery unexpectedly succeeded.";
            }
            catch (WebException) { if (attempts != 4) return "Retry limit was not enforced."; }
            attempts = 0;
            try
            {
                DeliverInventory(delegate { attempts++; throw new WebException("offline", WebExceptionStatus.ConnectFailure); },
                    delegate(int delay) { return true; }, delegate(int ceiling) { return 0; });
                return "Cancelled delivery unexpectedly succeeded.";
            }
            catch (OperationCanceledException) { if (attempts != 1) return "Delivery continued after cancellation."; }
            foreach (int status in new int[] { 400, 401, 403, 404, 413 })
                if (IsTransientInventoryFailure(WebExceptionStatus.ProtocolError, status)) return "Permanent rejection would be retried.";
            foreach (int status in new int[] { 408, 429, 500, 502, 503, 504 })
                if (!IsTransientInventoryFailure(WebExceptionStatus.ProtocolError, status)) return "Transient rejection would not be retried.";
            if (IsTransientInventoryFailure(WebExceptionStatus.TrustFailure, 0)
                || IsTransientInventoryFailure(WebExceptionStatus.SecureChannelFailure, 0)) return "TLS failure would be retried.";
            return null;
        }

        private static string TestInventoryDeliveryHttp()
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            string url = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + "/inventory";
            string[] bodies = new string[3];
            Exception serverFailure = null;
            Thread server = new Thread(delegate()
            {
                try
                {
                    for (int index = 0; index < 3; index++)
                    using (TcpClient client = listener.AcceptTcpClient())
                    {
                        client.ReceiveTimeout = 5000;
                        client.SendTimeout = 5000;
                        using (NetworkStream stream = client.GetStream())
                        using (StreamReader reader = new StreamReader(stream, Encoding.ASCII))
                        {
                            int length = 0;
                            string line;
                            while (!String.IsNullOrEmpty(line = reader.ReadLine()))
                                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) length = Int32.Parse(line.Substring(15).Trim());
                            char[] body = new char[length];
                            int read = 0;
                            while (read < length)
                            {
                                int count = reader.Read(body, read, length - read);
                                if (count == 0) throw new IOException("Incomplete fixture request.");
                                read += count;
                            }
                            bodies[index] = new string(body);
                            string status = index == 0 ? "503 Service Unavailable" : index == 1 ? "200 OK" : "401 Unauthorized";
                            byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                            stream.Write(response, 0, response.Length);
                        }
                    }
                }
                catch (Exception ex) { serverFailure = ex; }
            });
            server.IsBackground = true;
            server.Start();
            try
            {
                int waits = 0;
                string json = "{\"clientVersion\":\"fixture\"}";
                string response = DeliverInventory(delegate { return PostJson(url, json, "fixture-token"); },
                    delegate(int delay) { waits++; return false; }, delegate(int ceiling) { return 0; });
                if (response != "{}" || waits != 1) return "HTTP 503 did not recover on the next attempt.";
                try
                {
                    DeliverInventory(delegate { return PostJson(url, json, "fixture-token"); },
                        delegate(int delay) { throw new InvalidOperationException("HTTP 401 must not retry."); }, delegate(int ceiling) { return 0; });
                    return "HTTP 401 unexpectedly succeeded.";
                }
                catch (InvalidOperationException ex)
                {
                    if (!ShouldClearTokenForReenrollment("bootstrap", ex.Message)) return "HTTP 401 did not reach enrollment recovery.";
                }
                if (!server.Join(6000)) return "HTTP fixture did not complete.";
                if (serverFailure != null) return serverFailure.ToString();
                if (bodies[0] != json || bodies[1] != json || bodies[2] != json) return "Delivery changed the saved snapshot.";
                return null;
            }
            finally { listener.Stop(); server.Join(6000); }
        }
    }
}
