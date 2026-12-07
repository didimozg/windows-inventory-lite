using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private sealed class RequestParseException : InvalidOperationException
        {
            internal RequestParseException(string message) : base(message) { }
        }

        private static RequestContext ReadRequest(Stream stream)
        {
            const int MaxHeaderBytes = 65536;
            const int MaxBodyBytes = 16 * 1024 * 1024;
            using (MemoryStream buffer = new MemoryStream())
            {
                byte[] temp = new byte[4096];
                int headerEnd = -1;
                int scanOffset = 0;
                while (headerEnd < 0)
                {
                    if (buffer.Length >= MaxHeaderBytes) throw new RequestParseException("Request headers exceed the 64 KB size limit.");
                    int read = stream.Read(temp, 0, Math.Min(temp.Length, MaxHeaderBytes - (int)buffer.Length));
                    if (read <= 0) throw new RequestParseException("Connection closed before the request headers were complete.");
                    buffer.Write(temp, 0, read);
                    headerEnd = FindHeaderEnd(buffer.GetBuffer(), (int)buffer.Length, scanOffset);
                    scanOffset = Math.Max(0, (int)buffer.Length - 3);
                }
                byte[] raw = buffer.ToArray();
                string[] lines = Encoding.ASCII.GetString(raw, 0, headerEnd).Split(new string[] { "\r\n" }, StringSplitOptions.None);
                string[] firstLine = lines[0].Split(' ');
                if (firstLine.Length != 3 || firstLine[0].Length == 0 || !firstLine[1].StartsWith("/", StringComparison.Ordinal)
                    || (firstLine[2] != "HTTP/1.1" && firstLine[2] != "HTTP/1.0"))
                {
                    throw new RequestParseException("Invalid HTTP request line.");
                }
                RequestContext request = new RequestContext();
                request.Method = firstLine[0].ToUpperInvariant();
                request.Path = firstLine[1];
                request.Headers = new Dictionary<string, string>();
                for (int i = 1; i < lines.Length; i++)
                {
                    int colon = lines[i].IndexOf(':');
                    if (colon <= 0) throw new RequestParseException("Invalid HTTP header.");
                    string name = lines[i].Substring(0, colon).ToLowerInvariant();
                    if (name.Trim() != name) throw new RequestParseException("Whitespace in HTTP header name.");
                    if (request.Headers.ContainsKey(name) && (name == "content-length" || name == "transfer-encoding" || name == "host"))
                    {
                        throw new RequestParseException("Duplicate HTTP framing header.");
                    }
                    request.Headers[name] = lines[i].Substring(colon + 1).Trim();
                }
                if (request.Headers.ContainsKey("transfer-encoding"))
                {
                    throw new RequestParseException("Transfer-Encoding is not supported; send Content-Length.");
                }
                int contentLength = 0;
                if (request.Headers.ContainsKey("content-length") && !Int32.TryParse(request.Headers["content-length"], NumberStyles.None, CultureInfo.InvariantCulture, out contentLength))
                {
                    throw new RequestParseException("Invalid Content-Length.");
                }
                if (contentLength > MaxBodyBytes) throw new RequestParseException("Request body exceeds the 16 MB size limit.");
                int bodyOffset = headerEnd + 4;
                using (MemoryStream body = new MemoryStream())
                {
                    int bufferedBytes = raw.Length - bodyOffset;
                    if (bufferedBytes > 0 && !request.Headers.ContainsKey("content-length"))
                    {
                        throw new RequestParseException("Content-Length is required for a request body.");
                    }
                    if (bufferedBytes > 0) body.Write(raw, bodyOffset, Math.Min(bufferedBytes, contentLength));
                    while (body.Length < contentLength)
                    {
                        int read = stream.Read(temp, 0, Math.Min(temp.Length, contentLength - (int)body.Length));
                        if (read <= 0) throw new RequestParseException("Connection closed before the request body was complete.");
                        body.Write(temp, 0, read);
                    }
                    request.Body = Encoding.UTF8.GetString(body.ToArray());
                }
                return request;
            }
        }
    }
}
