# Monitor inventory pilot

Server/dashboard 2.1.0; Windows client 0.21.0. The pilot prioritizes manufacturer, model and physical diagonal. It does not implement the separate asset/workplace register.

## Collection

The Windows agent queries `root\wmi` for active `WmiMonitorID` and `WmiMonitorBasicDisplayParams` records. It joins them by case-insensitive instance name, not enumeration order or model name. Identical monitors attached through different instances remain separate observations. No external tool, internet lookup or extra polling timer is required.

EDID arrays are decoded as bounded, NUL-terminated text. A small static vendor-code table supplies readable names for common manufacturers, including Samsung, Philips and ViewSonic. An explicit brand prefix in the model name can supply a readable label for an unknown vendor code. Other codes stay visible without guessing a manufacturer. The raw code remains in `manufacturerCode`.

Diagonal in inches is `sqrt(widthCm^2 + heightCm^2) / 2.54`, rounded to one decimal place. EDID dimensions are rounded to whole centimeters, so the UI labels the result approximate. Zero, absent or invalid dimensions produce a null value. The collector does not infer screen size from model digits, resolution or aspect ratio.

Both WMI queries request only active records. Each query uses a five-second connection timeout, a five-second enumeration timeout and an elapsed-time guard. Provider calls must honor their WMI timeouts; these are not an independent process watchdog. Enumeration and emitted output are capped at 32 records. COM-backed objects and collections are disposed. Failed/unsupported providers do not fail the ordinary inventory cycle.

## Report fields

```json
{
  "monitorCollectionStatus": "ok",
  "monitors": [{
    "manufacturer": "Samsung",
    "manufacturerCode": "SAM",
    "model": "Example model",
    "diagonalInches": 24.0,
    "active": true,
    "source": "wmi-edid"
  }]
}
```

Records also contain an instance name and optional product code and serial number. These identifiers are diagnostic observations, not permanent asset IDs. The pilot does not collect desktop resolution, primary-display selection or window arrangement.

- `ok`: both queries completed, including a valid result with no active monitors.
- `partial`: one query failed or enumeration reached a safety limit; available records are still included.
- `unavailable`: neither query completed successfully. Some records may still have been read before an enumeration failure.

The server accepts reports from older clients without monitor fields. It validates collection shape, text/boolean types, diagonal range and the 32-record limit. A failed scan, empty partial scan or legacy report retains the previous observation and marks it `monitorDataStale`. `monitorObservedAt` preserves the original server observation time in that case. A successful empty scan clears old observations. Nonempty partial scans replace the current observation with the available subset and show a warning. This is not a historical monitor registry.

Clients details display the manufacturer, model and approximate diagonal, plus serial number when supplied. Search includes monitor manufacturer/model. Missing fields, unsupported collection and stale observations have distinct messages. Existing top-level table columns are unchanged.

## Local pilot

```powershell
.\src\Build-Client.ps1 -TargetFramework Net40 -OutputPath .\build\WindowsInventoryLiteClient-net40.exe
.\build\WindowsInventoryLiteClient-net40.exe --monitor-pilot |
    Out-File -LiteralPath .\monitor-pilot.json -Encoding utf8
$LASTEXITCODE
```

The diagnostic command prints only monitor data, client version and collection time. It does not send inventory, install a service or apply a self-update. Exit 0 means both queries completed; exit 2 means partial or unavailable results. Use the Net35 build on its supported target computers.

Test one ordinary workstation, multiple identical displays, a laptop/internal panel, a dock or adapter and a headless/RDP case. Compare count, model and approximate size with physical devices. Test under the deployed service identity as well as an interactive account: a successful interactive scan does not prove identical service-session coverage. Virtual displays and panel manufacturer codes may differ from the brand on the enclosure. Missing or duplicate serial numbers are permitted.

When deploying the pilot, update the server/dashboard first, then selected Windows agents. Monitor collection becomes part of each normal inventory report; no extra installation parameter is needed. Existing self-update fields, including `config.update.version`, remain unchanged.

## References

- [Microsoft: WmiMonitorID](https://learn.microsoft.com/en-us/windows/win32/wmicoreprov/wmimonitorid)
- [Microsoft: WmiMonitorBasicDisplayParams](https://learn.microsoft.com/en-us/windows/win32/wmicoreprov/wmimonitorbasicdisplayparams)
- [UEFI PNP vendor registry](https://uefi.org/PNP_ID_List)
