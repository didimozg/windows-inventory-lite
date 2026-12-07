using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private sealed class CabResponseProbe : Stream
        {
            internal bool FailBodyWrite;
            internal long BodyBytes;
            internal string Header;

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (Header == null)
                {
                    Header = Encoding.ASCII.GetString(buffer, offset, count);
                    return;
                }
                if (FailBodyWrite)
                {
                    throw new IOException("Simulated client disconnect.");
                }
                if (count > 81920)
                {
                    throw new InvalidOperationException("CAB response exceeded the 80 KiB chunk limit.");
                }
                for (int i = 0; i < count; i++)
                {
                    if (buffer[offset + i] != (byte)((BodyBytes + i) % 251))
                    {
                        throw new InvalidOperationException("CAB response body differs from the source file.");
                    }
                }
                BodyBytes += count;
            }

            public override bool CanRead { get { return false; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
        }

        private static string TestCabDownloadUsesBoundedChunks()
        {
            return TestCabDownloadMemoryContract(false);
        }

        private static string TestCabDownloadClosesFileAfterWriteFailure()
        {
            return TestCabDownloadMemoryContract(true);
        }

        private static string TestCabDownloadMemoryContract(bool disconnect)
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-cab-memory-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = ServerOptions.Parse(new string[] { "--data", dataPath, "--token", "cab-memory-test-token" });
                InventoryServer server = new InventoryServer(options);
                Directory.CreateDirectory(server.GetWsusDirectory());
                string path = server.GetWsusCabPath();
                const int length = 1024 * 1024 + 17;
                byte[] chunk = new byte[8192];
                using (FileStream file = File.Create(path))
                {
                    for (int position = 0; position < length; )
                    {
                        int count = Math.Min(chunk.Length, length - position);
                        for (int i = 0; i < count; i++) chunk[i] = (byte)((position + i) % 251);
                        file.Write(chunk, 0, count);
                        position += count;
                    }
                }
                RequestContext request = new RequestContext();
                request.Headers = new Dictionary<string, string>();
                request.Headers["x-inventory-token"] = options.Token;
                using (CabResponseProbe response = new CabResponseProbe())
                {
                    response.FailBodyWrite = disconnect;
                    bool failed = false;
                    try { server.DownloadWsusCab(response, request); }
                    catch (IOException) { failed = true; }
                    if (disconnect != failed) return "unexpected response-write failure state";
                    if (response.Header == null || !response.Header.StartsWith("HTTP/1.1 200 OK\r\n", StringComparison.Ordinal)
                        || response.Header.IndexOf("Content-Length: " + length, StringComparison.Ordinal) < 0
                        || response.Header.IndexOf("filename=\"wsusscn2.cab\"", StringComparison.Ordinal) < 0)
                    {
                        return "CAB response headers changed";
                    }
                    if (!disconnect && response.BodyBytes != length) return "CAB body was truncated";
                }
                // An exclusive open fails on Windows if the handler leaked its read handle.
                using (FileStream exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
                return null;
            }
            finally
            {
                Directory.Delete(dataPath, true);
            }
        }

        private static string TestIngestionLogRetentionDuringWriteFailure()
        {
            return TestLogRetentionDuringWriteFailure(false);
        }

        private static string TestSoftwareLogRetentionDuringWriteFailure()
        {
            return TestLogRetentionDuringWriteFailure(true);
        }

        private static string TestLogRetentionDuringWriteFailure(bool software)
        {
            string dataPath = Path.Combine(Path.GetTempPath(), "wil-log-memory-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataPath);
            try
            {
                ServerOptions options = ServerOptions.Parse(new string[] { "--data", dataPath });
                options.IngestionRejectionLogMaxEntries = 100;
                options.SoftwareJobAttemptLogMaxEntries = 100;
                options.IngestionRejectionLogRetentionDays = 30;
                options.SoftwareJobAttemptLogRetentionDays = 30;
                InventoryServer server = new InventoryServer(options);
                server.reverseDnsCache[IPAddress.Loopback] = "localhost";
                string blockerPath = Path.Combine(dataPath, "_logs");
                File.WriteAllText(blockerPath, "Test fixture: a file blocks log-directory creation.");
                RequestContext request = new RequestContext();
                request.RemoteAddress = IPAddress.Loopback;
                if (software)
                {
                    SoftwareJobAttempt expired = new SoftwareJobAttempt();
                    expired.TimestampUtc = DateTime.UtcNow.AddDays(-60);
                    server.softwareJobAttemptLog.Add(expired);
                }
                else
                {
                    IngestionRejectionEntry expired = new IngestionRejectionEntry();
                    expired.TimestampUtc = DateTime.UtcNow.AddDays(-60);
                    server.ingestionRejectionLog.Add(expired);
                }
                for (int i = 0; i < 1000; i++)
                {
                    if (software)
                    {
                        SoftwareJobAttempt entry = new SoftwareJobAttempt();
                        entry.TimestampUtc = DateTime.UtcNow;
                        entry.ComputerName = "TEST-PC";
                        entry.EntryId = "test-" + i;
                        entry.Status = "failed";
                        server.RecordSoftwareJobAttempt(entry);
                        if (server.softwareJobAttemptLog.Count > 150) return "software log exceeded its count plus rewrite slack";
                        if (server.softwareJobAttemptLog[0].TimestampUtc < DateTime.UtcNow.AddDays(-30)) return "software log retained expired entries";
                    }
                    else
                    {
                        server.RecordIngestionRejection(request, "windows-inventory", "test-" + i);
                        if (server.ingestionRejectionLog.Count > 150) return "ingestion log exceeded its count plus rewrite slack";
                        if (server.ingestionRejectionLog[0].TimestampUtc < DateTime.UtcNow.AddDays(-30)) return "ingestion log retained expired entries";
                    }
                }

                File.Delete(blockerPath);
                if (software)
                {
                    server.RecordSoftwareJobAttempt(server.softwareJobAttemptLog[server.softwareJobAttemptLog.Count - 1]);
                    if (server.softwareJobAttemptLogNeedsRewrite) return "software log did not recover after disk access returned";
                    if (File.ReadAllLines(server.GetSoftwareJobAttemptLogPath()).Length != server.softwareJobAttemptLog.Count) return "software recovery did not persist the retained snapshot";
                }
                else
                {
                    server.RecordIngestionRejection(request, "windows-inventory", "recovered");
                    if (server.ingestionRejectionLogNeedsRewrite) return "ingestion log did not recover after disk access returned";
                    if (File.ReadAllLines(server.GetIngestionRejectionLogPath()).Length != server.ingestionRejectionLog.Count) return "ingestion recovery did not persist the retained snapshot";
                }
                return null;
            }
            finally
            {
                Directory.Delete(dataPath, true);
            }
        }
    }
}
