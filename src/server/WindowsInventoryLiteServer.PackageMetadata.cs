using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private sealed class PackageVersionEntry
        {
            public long Length;
            public DateTime Written;
            public string Version;
        }

        private static readonly object PackageVersionsLock = new object();
        private static readonly Dictionary<string, PackageVersionEntry> PackageVersions = new Dictionary<string, PackageVersionEntry>(StringComparer.OrdinalIgnoreCase);

        private static string GetExeVersion(string path)
        {
            return ReadPackageVersion(path, delegate(string file)
            {
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(file);
                Version parsed;
                if (Version.TryParse(info.FileVersion, out parsed) && parsed.Build >= 0) return parsed.ToString(3);
                // Old packages without resources retain their existing --version contract.
                return GetExeVersionLegacy(file);
            });
        }

        private static string ReadPackageVersion(string path, Func<string, string> read)
        {
            try
            {
                path = Path.GetFullPath(path);
                FileInfo file = new FileInfo(path);
                lock (PackageVersionsLock)
                {
                    if (!file.Exists) { PackageVersions.Remove(path); return null; }
                    PackageVersionEntry cached;
                    if (PackageVersions.TryGetValue(path, out cached) && cached.Length == file.Length && cached.Written == file.LastWriteTimeUtc) return cached.Version;
                    string version = read(path);
                    // Failure is not cached: a partially copied package may become readable later.
                    if (String.IsNullOrEmpty(version)) return null;
                    FileInfo after = new FileInfo(path);
                    if (!after.Exists || after.Length != file.Length || after.LastWriteTimeUtc != file.LastWriteTimeUtc) return null;
                    if (PackageVersions.Count >= 32) PackageVersions.Clear();
                    PackageVersions[path] = new PackageVersionEntry { Length = file.Length, Written = file.LastWriteTimeUtc, Version = version };
                    return version;
                }
            }
            catch { return null; }
        }

        private static string TestPackageMetadataCache()
        {
            string directory = Path.Combine(Path.GetTempPath(), "wil-metadata-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                int reads = 0;
                Func<string, string> reader = delegate(string path) { reads++; return "1.2.3"; };
                string file = Path.Combine(directory, "client.exe"); File.WriteAllText(file, "first");
                if (ReadPackageVersion(file, reader) != "1.2.3" || ReadPackageVersion(file, reader) != "1.2.3" || reads != 1) return "Unchanged package metadata was reread.";
                File.WriteAllText(file, "longer replacement"); ReadPackageVersion(file, reader);
                if (reads != 2) return "Replacement did not invalidate metadata.";
                File.SetLastWriteTimeUtc(file, File.GetLastWriteTimeUtc(file).AddSeconds(2)); ReadPackageVersion(file, reader);
                if (reads != 3) return "Timestamp did not invalidate metadata.";
                File.Delete(file);
                if (ReadPackageVersion(file, reader) != null) return "Deleted package remained cached.";
                for (int index = 0; index < 40; index++)
                {
                    file = Path.Combine(directory, index + ".exe"); File.WriteAllText(file, "fixture"); ReadPackageVersion(file, reader);
                }
                lock (PackageVersionsLock) { if (PackageVersions.Count > 32) return "Package cache is unbounded."; }
                return null;
            }
            finally
            {
                lock (PackageVersionsLock) { PackageVersions.Clear(); }
                Directory.Delete(directory, true);
            }
        }
    }
}
