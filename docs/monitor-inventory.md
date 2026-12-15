# Monitor inventory

Server/dashboard 2.2.0; Windows client 0.22.0. The collector prioritizes manufacturer, model and approximate physical diagonal. It does not implement the separate asset/workplace register.

## Sources and fallback

The Windows agent queries active `WmiMonitorID` and `WmiMonitorBasicDisplayParams` records in `root\wmi`. It joins them by case-insensitive instance name. If WMI is unavailable, empty or missing required display information, the collector enumerates present monitor-class devices with SetupAPI `DIGCF_PRESENT` and reads their `Device Parameters\EDID` registry value. It does not scan all historical monitor registry keys.

The registry parser validates the 128-byte EDID base header, version, checksum and packed manufacturer identifier, and decodes the display-name and serial descriptors. Unsupported, truncated or invalid data stays unknown. WMI and registry observations are correlated by device instance, removing WMI's numeric instance suffix. Separate devices with identical names remain separate observations. Missing WMI fields can be enriched; known values are preserved. No internet lookup, external executable or extra polling timer is needed.

A short static vendor table supplies readable names for common codes. An explicit brand in the reported model name can supply a label for an unknown code. Other codes remain visible without guessing a manufacturer. `manufacturerCode` preserves the original code.

Diagonal in inches is `sqrt(widthCm^2 + heightCm^2) / 2.54`, rounded to one decimal. EDID dimensions are rounded to whole centimeters, so the UI labels the result approximate. Zero or missing dimensions remain unknown. Model digits, resolution and aspect ratio are not used to guess size.

WMI connection and enumeration timeouts are five seconds per phase; elapsed-time guards and 32-record limits bound enumeration/output. Present-device enumeration also has a five-second elapsed guard and a 32-device limit. These controls depend on the provider/native calls returning; they are not a process watchdog. WMI collections, objects, registry keys and SetupAPI device lists are released.

## Fields and status

`monitors` is an array of observations with optional `manufacturer`, `manufacturerCode`, `model`, `diagonalInches`, `productCode`, `serialNumber`, and `instanceName`. `source` is `wmi-edid`, `registry-edid` or `wmi-edid+registry-edid`. WMI can report `active:true`; registry observations use `present:true` and `active:null`, since presence does not establish desktop activation. No desktop resolution or primary-display selection is collected.

`monitorCollectionStatus` describes effective collection:

- `ok`: WMI completed successfully or present-device EDID supplied a complete usable fallback. A successful empty observation is possible.
- `partial`: only part of the collection succeeded or present devices could not all be read/validated.
- `unavailable`: neither source provided usable observations after WMI failed.

`monitorCollectionDiagnostics` records `wmiIdentity`, `wmiDimensions` and `registryEdid`, each with status, record count and a reason when available. WMI reasons include class/namespace errors, access denial or safety limits. Registry reasons include SetupAPI errors and present devices without valid readable EDID. Ordinary collection can mark registry fallback `not-needed`.

The server validates optional fields and preserves compatibility with older reports. Failed scans, empty partial scans and legacy reports retain the previous observation with `monitorDataStale:true`; `monitorObservedAt` preserves its timestamp. Successful empty scans clear previous observations. Nonempty partial observations replace the available subset and show a warning. This is not an asset history or a reliable fleet-wide unique-device count.

## Dashboard

Expanded Clients details show manufacturer, model, approximate size and any reported serial number. Search includes manufacturer/model.

Hardware > Monitors groups observations by manufacturer, model and size. Monitor count counts individual records, including two identical monitors on one computer; computer count counts distinct computers. Expand the computer count for per-computer quantities and last-known markers. The section supports sorting, search, pagination and CSV export. Coverage text distinguishes successful empty, partial, unavailable, legacy and retained data.

## Local pilot

```powershell
.\build\WindowsInventoryLiteClient-net40.exe --monitor-pilot |
    Out-File -LiteralPath .\monitor-pilot.json -Encoding utf8
$LASTEXITCODE
```

Use Net35 on its supported target systems. The command inspects WMI and present-device registry EDID even if WMI already succeeded, prints monitor JSON with diagnostics, and does not upload data, modify services or self-update. Exit 0 means effective collection succeeded; exit 2 means partial/unavailable data.

Test ordinary PCs, multiple identical displays, laptops, docks and RDP/headless cases. Compare count/model/size with physical devices. A successful interactive scan does not prove identical service-session coverage. `ok` plus an empty list means the sources supplied no usable attached-display observations; it does not prove there is no physical monitor. `unavailable` alone does not identify RDP as the cause. Virtual displays can lack EDID, and panel vendor names can differ from the enclosure brand.

For empty/unavailable results, retain the source diagnostics and compare an elevated local-console run with the RDP/service context where possible. Update server/dashboard first, then selected agents. Existing self-update acknowledgement fields, including `config.update.version`, remain unchanged.

## References

- [Microsoft: WmiMonitorID](https://learn.microsoft.com/en-us/windows/win32/wmicoreprov/wmimonitorid)
- [Microsoft: physical dimensions](https://learn.microsoft.com/en-us/windows/win32/wmicoreprov/wmimonitorbasicdisplayparams)
- [Microsoft: SetupDiGetClassDevs and DIGCF_PRESENT](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupdigetclassdevsw)
- [UEFI PNP vendor registry](https://uefi.org/PNP_ID_List)
