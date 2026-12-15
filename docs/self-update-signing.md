# Windows agent self-update signing

The Windows client validates the advertised SHA-256 hash. If `--require-signed-self-update` is enabled, it also verifies a detached RSA/SHA256 PKCS#1 v1.5 signature against the public key embedded in the client source. Both Net35 and Net40 packages must be signed after their final build.

## Key management

Generate an RSA key on the release builder, protect its private XML file with an appropriate ACL and keep it outside the repository and server package directories. Store a backup. Place its public modulus and exponent in the Windows client's pinned-key constants before distributing that client build. Replacing a pinned key requires a planned client upgrade.

```powershell
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(2048)
[IO.File]::WriteAllText('C:\secure-location\wil-self-update-private-key.xml', $rsa.ToXmlString($true))
$public = $rsa.ExportParameters($false)
[Convert]::ToBase64String($public.Modulus)
[Convert]::ToBase64String($public.Exponent)
$rsa.Dispose()
```

## Sign a build

```powershell
.\src\Build-Server.ps1
.\src\Sign-ClientRelease.ps1 -BinaryPath .\build\WindowsInventoryLiteClient-net35.exe -PrivateKeyPath C:\secure-location\wil-self-update-private-key.xml
.\src\Sign-ClientRelease.ps1 -BinaryPath .\build\WindowsInventoryLiteClient-net40.exe -PrivateKeyPath C:\secure-location\wil-self-update-private-key.xml
```

Deploy the matching `.sig` files beside their executables in the agent package directory. The server advertises package metadata under `config.update`, including the shared `version` field required by older Windows agents. Signatures and hashes must describe the exact bytes served to clients.

## Client enforcement

Install clients with `-RequireHttpsSelfUpdate`, `-AllowHttpSelfUpdateFallback` and `-RequireSignedSelfUpdate` according to the deployment policy. The fallback option is separate from HTTPS enforcement. Clients verify normal certificate trust and do not bypass validation for self-signed or expired certificates. Keep the server's Windows self-update opt-in disabled until package trust and endpoint policy are configured.
