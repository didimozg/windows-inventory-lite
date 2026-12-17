using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WindowsInventoryLite
{
    internal sealed partial class InventoryServer
    {
        private readonly object assetRegisterLock = new object();
        private const int AssetRegisterMaxBytes = 16777216;
        private static readonly string[] AssetTypes = { "desktop", "laptop", "monitor", "printer", "dock", "peripheral", "other" };
        private static readonly string[] AssetStates = { "draft", "active", "spare", "repair", "lost", "retired" };

        private sealed class AssetRegisterException : Exception
        {
            public readonly int Status;
            public AssetRegisterException(int status, string message) : base(message) { Status = status; }
        }

        private string AssetRegisterPath { get { return Path.Combine(options.DataPath, "_register", "equipment.json"); } }

        private static Dictionary<string, object> EmptyAssetRegister()
        {
            return new Dictionary<string, object> {
                { "schemaVersion", 1 }, { "revision", 0L }, { "assets", new ArrayList() },
                { "workplaces", new ArrayList() }, { "assignments", new ArrayList() }, { "audit", new ArrayList() }
            };
        }

        private Dictionary<string, object> ReadAssetRegister()
        {
            if (!File.Exists(AssetRegisterPath)) return EmptyAssetRegister();
            try
            {
                if (new FileInfo(AssetRegisterPath).Length > AssetRegisterMaxBytes) throw new InvalidDataException();
                Dictionary<string, object> register = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(AssetRegisterPath, Encoding.UTF8));
                if (register == null || Convert.ToInt32(register["schemaVersion"]) != 1 || Convert.ToInt64(register["revision"]) < 0) throw new InvalidDataException();
                foreach (string collection in new string[] { "assets", "workplaces", "assignments", "audit" })
                {
                    ArrayList rows = register[collection] as ArrayList;
                    if (rows == null) throw new InvalidDataException();
                    HashSet<string> ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (object row in rows)
                    {
                        Dictionary<string, object> record = row as Dictionary<string, object>;
                        string id = record == null ? null : GetStringValue(record, "id");
                        if (String.IsNullOrEmpty(id) || !ids.Add(id)) throw new InvalidDataException();
                    }
                }
                ValidateStoredAssetRegister(register);
                return register;
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is InvalidDataException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is InvalidOperationException
                    || ex is KeyNotFoundException || ex is FormatException || ex is OverflowException)) throw;
                // Never turn an unreadable register into an empty register that a save could erase.
                throw new AssetRegisterException(503, "Equipment register is unavailable or damaged. Restore a verified backup before editing it.");
            }
        }

        private static void ValidateStoredAssetRegister(Dictionary<string, object> register)
        {
            ArrayList assets = (ArrayList)register["assets"], workplaces = (ArrayList)register["workplaces"], assignments = (ArrayList)register["assignments"];
            if (!(register["revision"] is int || register["revision"] is long) || assets.Count > 5000 || workplaces.Count > 1000 || assignments.Count > 20000 || ((ArrayList)register["audit"]).Count > 1000)
                throw new InvalidDataException();
            Dictionary<string, Dictionary<string, object>> assetIndex = new Dictionary<string, Dictionary<string, object>>();
            Dictionary<string, Dictionary<string, object>> workplaceIndex = new Dictionary<string, Dictionary<string, object>>();
            HashSet<string> numbers = new HashSet<string>(StringComparer.OrdinalIgnoreCase), active = new HashSet<string>();
            foreach (Dictionary<string, object> asset in assets)
            {
                string id = GetStringValue(asset, "id"), number = GetStringValue(asset, "inventoryNumber"), state = GetStringValue(asset, "state");
                if (String.IsNullOrEmpty(GetStringValue(asset, "name")) || Array.IndexOf(AssetTypes, GetStringValue(asset, "type")) < 0 || Array.IndexOf(AssetStates, state) < 0
                    || number == null || (state != "draft" && number.Trim().Length == 0) || (number.Length > 0 && !numbers.Add(number.Trim()))) throw new InvalidDataException();
                assetIndex.Add(id, asset);
            }
            foreach (Dictionary<string, object> workplace in workplaces)
            {
                if (String.IsNullOrEmpty(GetStringValue(workplace, "name")) || !workplace.ContainsKey("archived") || !(workplace["archived"] is bool)) throw new InvalidDataException();
                workplaceIndex.Add(GetStringValue(workplace, "id"), workplace);
            }
            foreach (Dictionary<string, object> assignment in assignments)
            {
                string assetId = GetStringValue(assignment, "assetId"), workplaceId = GetStringValue(assignment, "workplaceId");
                if (assetId == null || !assetIndex.ContainsKey(assetId) || workplaceId == null || (workplaceId.Length > 0 && !workplaceIndex.ContainsKey(workplaceId))
                    || String.IsNullOrEmpty(GetStringValue(assignment, "startedAtUtc")) || String.IsNullOrEmpty(GetStringValue(assignment, "reason"))) throw new InvalidDataException();
                if (String.IsNullOrEmpty(GetStringValue(assignment, "endedAtUtc")))
                    if (!active.Add(assetId) || GetStringValue(assetIndex[assetId], "state") == "retired" ||
                        (workplaceId.Length > 0 && Object.Equals(workplaceIndex[workplaceId]["archived"], true))) throw new InvalidDataException();
            }
        }

        private static string AssetText(Dictionary<string, object> payload, string key, int limit, bool required)
        {
            object value;
            if (!payload.TryGetValue(key, out value) || value == null) value = "";
            string text = value as string;
            if (text == null || text.Length > limit) throw new AssetRegisterException(400, key + " must be text with at most " + limit + " characters.");
            text = text.Trim();
            foreach (char character in text)
                if (Char.IsControl(character) && !((key == "notes" || key == "reason") && (character == '\r' || character == '\n' || character == '\t'))) throw new AssetRegisterException(400, key + " contains unsupported control characters.");
            if (required && text.Length == 0) throw new AssetRegisterException(400, key + " is required.");
            return text;
        }

        private static long AssetRevision(Dictionary<string, object> payload)
        {
            object value;
            if (!payload.TryGetValue("revision", out value) || !(value is int || value is long) || Convert.ToInt64(value) < 0)
                throw new AssetRegisterException(400, "A non-negative integer revision is required.");
            return Convert.ToInt64(value);
        }

        private static Dictionary<string, object> AssetFind(ArrayList records, string id, string name)
        {
            foreach (Dictionary<string, object> record in records)
                if (GetStringValue(record, "id") == id) return record;
            throw new AssetRegisterException(404, name + " was not found.");
        }

        private static Dictionary<string, object> ActiveAssetAssignment(Dictionary<string, object> register, string assetId)
        {
            Dictionary<string, object> found = null;
            foreach (Dictionary<string, object> assignment in (ArrayList)register["assignments"])
                if (GetStringValue(assignment, "assetId") == assetId && String.IsNullOrEmpty(GetStringValue(assignment, "endedAtUtc")))
                {
                    if (found != null) throw new AssetRegisterException(503, "Equipment register has conflicting active assignments.");
                    found = assignment;
                }
            return found;
        }

        private static void ValidateAssetPayloadKeys(Dictionary<string, object> payload, string operation)
        {
            string fields = operation == "asset" ? "revision id name type inventoryNumber manufacturer model serialNumber state notes observedComputerName sourceMonitorIndex sourceCollectedAt sourceReceiptAtUtc" :
                operation == "workplace" ? "revision id name site building room responsible notes archived" : "revision assetId workplaceId responsible reason";
            HashSet<string> allowed = new HashSet<string>(fields.Split(' '), StringComparer.Ordinal);
            foreach (string key in payload.Keys) if (!allowed.Contains(key)) throw new AssetRegisterException(400, "Unsupported field: " + key);
        }

        private Dictionary<string, object> AssetObservationSeed(Dictionary<string, object> payload)
        {
            string computer = AssetText(payload, "observedComputerName", 253, false);
            if (computer.Length == 0)
            {
                if (payload.ContainsKey("sourceMonitorIndex")) throw new AssetRegisterException(400, "Select a reported computer before selecting a monitor.");
                return null;
            }
            if (!IsValidWindowsPushTarget(computer)) throw new AssetRegisterException(400, "Invalid observed computer name.");
            Dictionary<string, object> report;
            lock (reportFileLock) { report = ReadReportSnapshot(Path.Combine(options.DataPath, SanitizeFileName(computer) + ".json")); }
            if (report == null || !String.Equals(GetStringValue(report, "computerName"), computer, StringComparison.OrdinalIgnoreCase))
                throw new AssetRegisterException(409, "The selected computer report is no longer available. Reload the computer list.");
            string received = GetStringValue(report, "lastInventoryReceivedAtUtc");
            if (!String.IsNullOrEmpty(received) && AssetText(payload, "sourceReceiptAtUtc", 80, false) != received)
                throw new AssetRegisterException(409, "The selected computer report changed. Reload the computer list before creating this card.");
            Dictionary<string, object> source = report;
            object indexValue;
            int index = -1;
            if (payload.TryGetValue("sourceMonitorIndex", out indexValue) && indexValue != null)
            {
                if (!(indexValue is int) || (int)indexValue < 0 || (int)indexValue > 31) throw new AssetRegisterException(400, "Invalid monitor selection.");
                index = (int)indexValue;
                ArrayList monitors = report.ContainsKey("monitors") ? report["monitors"] as ArrayList : null;
                if (monitors == null || index >= monitors.Count || !(monitors[index] is Dictionary<string, object>) ||
                    AssetText(payload, "sourceCollectedAt", 80, true) != GetStringValue(report, "collectedAt"))
                    throw new AssetRegisterException(409, "Monitor observations changed. Reload the computer list before creating this card.");
                source = (Dictionary<string, object>)monitors[index];
            }
            Dictionary<string, object> seed = new Dictionary<string, object>();
            seed["computerName"] = GetStringValue(report, "computerName");
            seed["collectedAt"] = GetStringValue(report, "collectedAt");
            seed["serverReceivedAtUtc"] = received;
            seed["monitorIndex"] = index;
            seed["observedAtUtc"] = index >= 0 ? GetStringValue(report, "monitorObservedAt") ?? GetStringValue(report, "collectedAt") : GetStringValue(report, "collectedAt");
            seed["lastKnown"] = index >= 0 && report.ContainsKey("monitorDataStale") && Object.Equals(report["monitorDataStale"], true);
            foreach (string field in new string[] { "manufacturer", "model", "serialNumber", "manufacturerCode", "instanceName" })
            {
                string text = GetStringValue(source, field) ?? "";
                seed[field] = text.Length > 512 ? text.Substring(0, 512) : text;
            }
            if (index >= 0 && source.ContainsKey("diagonalInches")) seed["diagonalInches"] = source["diagonalInches"];
            return seed;
        }

        private void ApplyAssetCard(Dictionary<string, object> register, Dictionary<string, object> payload, string id, string now)
        {
            ArrayList assets = (ArrayList)register["assets"];
            bool creating = String.IsNullOrEmpty(id);
            Dictionary<string, object> card = creating ? new Dictionary<string, object>() : AssetFind(assets, id, "Asset");
            string type = AssetText(payload, "type", 20, true), state = AssetText(payload, "state", 20, true);
            string number = AssetText(payload, "inventoryNumber", 80, state != "draft");
            if (Array.IndexOf(AssetTypes, type) < 0 || Array.IndexOf(AssetStates, state) < 0) throw new AssetRegisterException(400, "Invalid equipment type or state.");
            foreach (Dictionary<string, object> existing in assets)
                if (number.Length > 0 && GetStringValue(existing, "id") != id && String.Equals(GetStringValue(existing, "inventoryNumber"), number, StringComparison.OrdinalIgnoreCase))
                    throw new AssetRegisterException(409, "This inventory number already belongs to another asset.");
            if (!creating && state == "retired" && ActiveAssetAssignment(register, id) != null)
                throw new AssetRegisterException(409, "Return the asset before retiring it so its assignment history is preserved.");
            Dictionary<string, object> seed = creating ? AssetObservationSeed(payload) : null;
            if (seed != null && ((Convert.ToInt32(seed["monitorIndex"]) >= 0 && type != "monitor") ||
                (Convert.ToInt32(seed["monitorIndex"]) < 0 && type != "desktop" && type != "laptop")))
                throw new AssetRegisterException(400, "Use monitor observations for monitor cards and system-unit observations for desktop/laptop cards. Other equipment can be entered manually.");
            if (!creating && (payload.ContainsKey("sourceMonitorIndex") || payload.ContainsKey("observedComputerName") || payload.ContainsKey("sourceCollectedAt") || payload.ContainsKey("sourceReceiptAtUtc")))
                throw new AssetRegisterException(400, "Observation links are fixed at creation; reported facts are separate from editable card fields.");
            card["name"] = AssetText(payload, "name", 160, true);
            card["type"] = type; card["state"] = state; card["inventoryNumber"] = number;
            foreach (string field in new string[] { "manufacturer", "model", "serialNumber", "notes" })
            {
                string text = AssetText(payload, field, field == "notes" ? 2000 : 160, false);
                string suggested = seed == null ? "" : GetStringValue(seed, field) ?? "";
                if (creating && text.Length == 0 && field != "notes") text = suggested.Length > 160 ? suggested.Substring(0, 160) : suggested;
                card[field] = text;
            }
            if (creating)
            {
                if (assets.Count >= 5000) throw new AssetRegisterException(409, "The equipment register has reached its 5000-card limit.");
                card["id"] = Guid.NewGuid().ToString("N"); card["createdAtUtc"] = now;
                card["observationSeed"] = seed;
                card["observedComputerName"] = seed == null ? "" : GetStringValue(seed, "computerName");
                assets.Add(card);
            }
            card["updatedAtUtc"] = now;
            payload["id"] = card["id"];
        }

        private static void ApplyWorkplaceCard(Dictionary<string, object> register, Dictionary<string, object> payload, string id, string now)
        {
            ArrayList workplaces = (ArrayList)register["workplaces"];
            bool creating = String.IsNullOrEmpty(id);
            Dictionary<string, object> card = creating ? new Dictionary<string, object>() : AssetFind(workplaces, id, "Workplace");
            object archivedValue;
            bool archived = false;
            if (payload.TryGetValue("archived", out archivedValue))
            {
                if (!(archivedValue is bool)) throw new AssetRegisterException(400, "archived must be a boolean.");
                archived = (bool)archivedValue;
            }
            if (archived && !creating)
                foreach (Dictionary<string, object> assignment in (ArrayList)register["assignments"])
                    if (GetStringValue(assignment, "workplaceId") == id && String.IsNullOrEmpty(GetStringValue(assignment, "endedAtUtc")))
                        throw new AssetRegisterException(409, "Return or transfer assigned assets before archiving this workplace.");
            foreach (string field in new string[] { "name", "site", "building", "room", "responsible", "notes" })
                card[field] = AssetText(payload, field, field == "notes" ? 2000 : 160, field == "name");
            card["archived"] = archived;
            if (creating)
            {
                if (workplaces.Count >= 1000) throw new AssetRegisterException(409, "The register has reached its 1000-workplace limit.");
                card["id"] = Guid.NewGuid().ToString("N"); card["createdAtUtc"] = now; workplaces.Add(card);
            }
            card["updatedAtUtc"] = now;
            payload["id"] = card["id"];
        }

        private static void ApplyAssetTransfer(Dictionary<string, object> register, Dictionary<string, object> payload, string now, string actor)
        {
            string assetId = AssetText(payload, "assetId", 32, true), workplaceId = AssetText(payload, "workplaceId", 32, false);
            string responsible = AssetText(payload, "responsible", 160, false), reason = AssetText(payload, "reason", 500, true);
            Dictionary<string, object> asset = AssetFind((ArrayList)register["assets"], assetId, "Asset");
            if (GetStringValue(asset, "state") == "retired") throw new AssetRegisterException(409, "Retired assets cannot be assigned.");
            Dictionary<string, object> workplace = workplaceId.Length == 0 ? null : AssetFind((ArrayList)register["workplaces"], workplaceId, "Workplace");
            if (workplace != null && Object.Equals(workplace["archived"], true)) throw new AssetRegisterException(409, "Archived workplaces cannot receive equipment.");
            Dictionary<string, object> current = ActiveAssetAssignment(register, assetId);
            if ((current == null && workplaceId.Length == 0 && responsible.Length == 0) ||
                (current != null && GetStringValue(current, "workplaceId") == workplaceId && GetStringValue(current, "responsible") == responsible))
                throw new AssetRegisterException(409, "This transfer would not change the assignment.");
            ArrayList assignments = (ArrayList)register["assignments"];
            if ((workplaceId.Length > 0 || responsible.Length > 0) && assignments.Count >= 20000)
                throw new AssetRegisterException(409, "Assignment history is full. Export and plan archival before adding more assignments.");
            if (current != null) { current["endedAtUtc"] = now; current["endReason"] = reason; current["endedBy"] = actor; }
            if (workplaceId.Length > 0 || responsible.Length > 0)
                assignments.Add(new Dictionary<string, object> {
                    { "id", Guid.NewGuid().ToString("N") }, { "assetId", assetId }, { "workplaceId", workplaceId },
                    { "workplaceName", workplace == null ? "" : GetStringValue(workplace, "name") },
                    { "room", workplace == null ? "" : GetStringValue(workplace, "room") }, { "responsible", responsible },
                    { "startedAtUtc", now }, { "endedAtUtc", "" }, { "reason", reason }, { "actor", actor }
                });
            asset["updatedAtUtc"] = now;
        }

        private Dictionary<string, object> MutateAssetRegister(string operation, string id, Dictionary<string, object> payload, Action<string, string> persist)
        {
            ValidateAssetPayloadKeys(payload, operation);
            long revision = AssetRevision(payload);
            lock (assetRegisterLock)
            {
                Dictionary<string, object> register = ReadAssetRegister();
                if (revision != Convert.ToInt64(register["revision"])) throw new AssetRegisterException(409, "The register changed in another session. Reload it and review your changes before saving again.");
                string now = DateTime.UtcNow.ToString("o"), actor = String.IsNullOrEmpty(options.WebUsername) ? "local-admin" : options.WebUsername;
                if (operation == "asset") ApplyAssetCard(register, payload, id, now);
                else if (operation == "workplace") ApplyWorkplaceCard(register, payload, id, now);
                else ApplyAssetTransfer(register, payload, now, actor);
                register["revision"] = checked(revision + 1);
                register["updatedAtUtc"] = now;
                ArrayList audit = (ArrayList)register["audit"];
                audit.Add(new Dictionary<string, object> {
                    { "id", Guid.NewGuid().ToString("N") }, { "revision", register["revision"] }, { "timestampUtc", now },
                    { "action", operation == "transfer" ? "transfer" : operation + (String.IsNullOrEmpty(id) ? "-created" : "-updated") },
                    { "recordId", operation == "transfer" ? GetStringValue(payload, "assetId") : GetStringValue(payload, "id") }, { "actor", actor }
                });
                while (audit.Count > 1000) audit.RemoveAt(0);
                string json = CreateJsonSerializer().Serialize(register);
                if (Encoding.UTF8.GetByteCount(json) > AssetRegisterMaxBytes) throw new AssetRegisterException(409, "Equipment register size limit reached. Export and plan archival before adding records.");
                Directory.CreateDirectory(Path.GetDirectoryName(AssetRegisterPath));
                persist(AssetRegisterPath, json);
                return register;
            }
        }

        private bool TryHandleAssetRegisterRoute(Stream stream, RequestContext request)
        {
            string path = request.Path.Split('?')[0];
            bool assetRoute = path == "/api/v1/assets" || path.StartsWith("/api/v1/assets/", StringComparison.Ordinal);
            bool workplaceRoute = path == "/api/v1/workplaces" || path.StartsWith("/api/v1/workplaces/", StringComparison.Ordinal);
            bool transferRoute = path == "/api/v1/asset-transfers";
            if (!assetRoute && !workplaceRoute && !transferRoute) return false;
            try
            {
                string prefix = assetRoute ? "/api/v1/assets" : "/api/v1/workplaces";
                string id = transferRoute || path == prefix ? "" : path.Substring(prefix.Length + 1);
                if (request.Method == "GET" && !transferRoute)
                {
                    Dictionary<string, object> register;
                    lock (assetRegisterLock) { register = ReadAssetRegister(); }
                    // Snapshots are request-local. Never hold the register lock while
                    // writing to a slow/disconnected browser.
                    if (id.Length > 0)
                    {
                        Dictionary<string, object> record = AssetFind((ArrayList)register[assetRoute ? "assets" : "workplaces"], id, assetRoute ? "Asset" : "Workplace");
                        ArrayList history = new ArrayList();
                        foreach (Dictionary<string, object> assignment in (ArrayList)register["assignments"])
                            if (GetStringValue(assignment, assetRoute ? "assetId" : "workplaceId") == id) history.Add(assignment);
                        SendJson(stream, CreateJsonSerializer().Serialize(new Dictionary<string, object> { { "revision", register["revision"] }, { "record", record }, { "assignments", history } }));
                    }
                    else SendJson(stream, CreateJsonSerializer().Serialize(register));
                }
                else if ((request.Method == "POST" && id.Length == 0) || (request.Method == "PUT" && id.Length > 0 && !transferRoute))
                {
                    Dictionary<string, object> payload;
                    try { payload = CreateJsonSerializer().Deserialize<Dictionary<string, object>>(request.Body); }
                    catch (ArgumentException) { throw new AssetRegisterException(400, "Expected a JSON object."); }
                    catch (InvalidOperationException) { throw new AssetRegisterException(400, "Expected a JSON object."); }
                    if (payload == null) throw new AssetRegisterException(400, "Expected a JSON object.");
                    Dictionary<string, object> register = MutateAssetRegister(transferRoute ? "transfer" : assetRoute ? "asset" : "workplace", id, payload, WriteReportAtomically);
                    SendJson(stream, CreateJsonSerializer().Serialize(register));
                }
                else SendJsonError(stream, "Unsupported equipment register method. Use state changes instead of deleting history.", 405);
            }
            catch (AssetRegisterException ex) { SendJsonError(stream, ex.Message, ex.Status); }
            catch (IOException) { SendJsonError(stream, "Equipment register could not be saved. No change was committed; check server storage.", 503); }
            catch (UnauthorizedAccessException) { SendJsonError(stream, "Equipment register storage access was denied.", 503); }
            return true;
        }
    }
}
