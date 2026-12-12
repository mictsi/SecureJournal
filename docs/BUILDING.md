# Building Secure Journal

## Prerequisites

- `.NET SDK 10.0.405`, exactly as pinned in `global.json`. A .NET 10 or later host also checks the ignored `.artifacts/dotnet` directory for a local SDK if the system installation lacks this version.
- The [post-quantum tests](POST_QUANTUM_ENCRYPTION.md) run with managed ML-KEM on hosts without native support. Set `SECUREJOURNAL_REQUIRE_MLKEM_TESTS=true` to require native interoperability coverage as CI does.
- PowerShell (examples below use Windows PowerShell/PowerShell)
- Optional: trusted local HTTPS dev certificate
  - `dotnet dev-certs https --trust`

## Repository Layout (Current)

Package versions are maintained in `Directory.Packages.props`, including transitive
pins. Restore the checked-in lockfiles with `dotnet restore SecureJournal.Tests/SecureJournal.Tests.csproj --locked-mode`.
All NuGet vulnerability severities are audited; advisories and an unavailable audit
feed fail restore. Updating a dependency requires regenerating and reviewing the
lockfiles. SDK roll-forward is disabled because SDK changes can alter implicit
dependencies and cause `NU1004` failures during locked restore. Update
`global.json`, the Docker SDK image, and lockfiles together when upgrading the SDK.

Microsoft.Build.Framework and Microsoft.NET.StringTools remain on 18.9.6, the
latest compatible versions for this .NET 10 application. Newer releases use
.NET 11 runtime assets; their package reference metadata alone is insufficient
to establish runtime compatibility.

Frontend asset integrity is checked with `python3 scripts/verify-frontend-assets.py`.
The pinned TinyMCE distribution includes a rebuilt DOMPurify module because the
upstream editor release bundles an older sanitizer. Its exact source hashes,
licenses, and reproducible build instructions are in
`SecureJournal.Web/wwwroot/lib/tinymce/THIRD-PARTY-BUILD.txt` and `scripts/frontend/`.
Run `npm --prefix scripts/frontend audit --audit-level=low` to audit that build
tooling. A TinyMCE or DOMPurify update must regenerate the bundle and its integrity
manifest; simply changing a package version is insufficient.

To rebuild the patched editor after restoring the pinned NuGet package:

```sh
npm ci --ignore-scripts --prefix scripts/frontend
python3 scripts/verify-frontend-assets.py --sync-tinymce
python3 scripts/verify-frontend-assets.py
npm exec --prefix scripts/frontend -- playwright install chromium
npm run test:sanitizer --prefix scripts/frontend
```

The container uses .NET 10.0.16 on Alpine 3.24 with ICU and timezone data, runs
as UID/GID 10001, applies Alpine security package upgrades during the build, and retains SQLite's Linux-musl native asset. Rebuild with
`docker build --pull` to refresh the base image when security updates are released.

- `SecureJournal.Core/` - shared domain/application contracts
- `SecureJournal.Web/` - Blazor Server app
- `SecureJournal.Tests/` - xUnit tests (service tests + integration tests)
- `scripts/` - local startup + deployment helpers

## Configuration Templates

Sanitized config templates are included for bootstrapping environments:

- `SecureJournal.Web/appsettings.template.json`
- `SecureJournal.Web/appsettings.Development.template.json`

Copy values from the templates into the active `appsettings*.json` files and replace placeholders before running.

## Restore / Build

From the repository root:

```powershell
dotnet restore SecureJournal.Tests\SecureJournal.Tests.csproj --locked-mode
dotnet build SecureJournal.Web\SecureJournal.Web.csproj --no-restore
```

## Tests

After restoring the test project above, run:

```powershell
dotnet test SecureJournal.Tests\SecureJournal.Tests.csproj --no-restore -m:1 --logger "console;verbosity=minimal"
```

Notes:

- The test project is located at the repository root (`SecureJournal.Tests/`).
- Project references build the application automatically. Use the SDK selected by
  `global.json`; the previous web-assets workaround is no longer necessary.
- Provider compatibility tests exercise SQLite storage, SQL Server/PostgreSQL SQL
  generation, and Azure authentication-provider loading. They do not replace tests
  against your deployed SQL Server or PostgreSQL database.

## Hot Reload

```powershell
dotnet watch --project SecureJournal.Web run
```

## Recommended Local Start Scripts

```powershell
.\scripts\start.ps1
.\scripts\start-clean.ps1
```

These scripts:

- load appsettings
- show the bootstrap administrator username without printing its password
- optionally delete the SQLite DB (`start-clean.ps1`)
- delete both local SQLite databases (`SecureJournal` app DB + `Identity` DB) when using `start-clean.ps1`
- restore locked dependencies with vulnerability auditing, then run the app

Runtime hotfix notes:

- The app now exposes `GET /health` with `200 OK` for App Service Health Check probes.
- Authentication middleware is activated only when Identity auth + Identity DB are both enabled, avoiding startup crashes in non-identity configurations.

## Optional Troubleshooting File Logging

You can enable buffered file logging for local troubleshooting:

```json
{
  "Logging": {
    "File": {
      "Enabled": true,
      "Path": "logs/securejournal.dev.log",
      "MinimumLevel": "Debug"
    }
  }
}
```

The logger writes asynchronously using a buffered queue and periodic flushes to reduce request-path I/O overhead.

## Continuous Build And Security Checks

The pull-request/push workflow also runs weekly to catch new advisories:

- `.github/workflows/ci.yml`
- `.github/workflows/tag-build.yml`

Both workflows restore locked NuGet dependencies, audit frontend maintenance
packages, verify bundled assets, run tests, build the final Docker image, and scan
it with the pinned, checksum-verified Trivy release. The image scan includes all
severities and unfixed findings; findings or scanner failures prevent publishing.
The pull-request workflow also runs browser sanitizer regressions. The tag workflow
runs on numeric tags (for example `0.24.2`) and `v*` tags, and uploads the published
web artifact.

`.github/workflows/dependency-submission.yml` refreshes GitHub's NuGet dependency
inventory after pushes to the default branch, weekly, or on a manual default-branch
run. It performs locked restore and vulnerability auditing, then reads the three
NuGet lockfiles using a Python standard-library script. Snapshots contain resolved
versions and dependency edges, including central transitive pins. Each manifest is
associated with its actual `.csproj` path so the submitted inventory supersedes
stale static analysis for that project. Project references are excluded from NuGet
packages; the test project's packages are marked as development dependencies.
The script rejects unsupported lockfile formats and incomplete inventories.

The submission job is the only workflow job with `contents: write`; it does not
run for pull requests or non-default branches. Checkout does not persist credentials,
and the submission token is passed only to the GitHub API step. No third-party
scanner is downloaded or executed. npm continues to use its checked-in lockfile
for GitHub's supported static dependency analysis.

Run the offline snapshot regression tests with
`python3 scripts/test-nuget-dependency-snapshot.py`.

## Docker Build

Build image from repository root:

```powershell
docker build -t securejournal:local .
```

Set `Security__JournalEncryptionKey` and `BootstrapAdmin__Password` in your
shell or secret manager. Reuse the same named volumes on every run.

```powershell
docker run --rm -p 8080:8080 `
  -v securejournal-data:/data -v securejournal-keys:/data/keys `
  -e ConnectionStrings__SecureJournalSqlite="Data Source=/data/securejournal.db" `
  -e Security__JournalEncryptionKey -e BootstrapAdmin__Password `
  securejournal:local
```

The [ML-KEM seed](POST_QUANTUM_ENCRYPTION.md) is created in `/data/keys`
on first use. Back it up separately from the journal key.

Rootless container runtime:

- The image runs as non-root user `10001:10001`.
- For custom host bind-mounts, ensure the target directories are writable by `UID/GID 10001`.

## Azure App Service Scripts

Provision Azure resources and Entra app registrations:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\provision-azure.ps1 `
  -SubscriptionId "<subscription-guid>" `
  -ResourceGroupName "rg-securejournal-prod" `
  -Location "eastus" `
  -NamePrefix "securejournal" `
  -OidcGroupMembershipClaims "SecurityGroup"
```

Deploy application package to App Service:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\deploy-appservice.ps1 `
  -SubscriptionId "<subscription-guid>" `
  -ResourceGroupName "rg-securejournal-prod" `
  -Location "eastus" `
  -AppServicePlanName "securejournal-asp-prod" `
  -WebAppName "securejournal-web-prod" `
  -JournalEncryptionKey "<strong-encryption-key>" `
  -AdminPassword "<bootstrap-admin-password>"
```

## Generate Env Vars From AppSettings

Use the helper script to flatten `appsettings*.json` into environment variables:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\generate-env-from-appsettings.ps1 `
  -AppSettingsPath SecureJournal.Web\appsettings.template.json `
  -Format dotenv `
  -OutputPath .artifacts\generated\securejournal.env
```

PowerShell export format:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\generate-env-from-appsettings.ps1 `
  -Format powershell `
  -OutputPath .artifacts\generated\securejournal.env.ps1
```

## Release Artifact (Local)

You can produce a local release artifact zip from the repository root:

```powershell
dotnet restore SecureJournal.Web\SecureJournal.Web.csproj --locked-mode
dotnet publish SecureJournal.Web\SecureJournal.Web.csproj -c Release -o .artifacts\publish\web --no-restore
Compress-Archive -Path .artifacts\publish\web\* -DestinationPath .artifacts\releases\securejournal-web-v0.8.0.zip -Force
```

This zip is suitable for attaching to a GitHub release.
