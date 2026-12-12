# Local Deployment And Configuration

This page explains how to run the application locally and how to configure it, including example connection strings for SQLite, SQL Server, and PostgreSQL.

## Security update deployment notes

Docker Compose now requires `SECUREJOURNAL_JOURNAL_ENCRYPTION_KEY` and
`SECUREJOURNAL_BOOTSTRAP_ADMIN_PASSWORD`; there are no default secrets. Keep the
existing encryption key when upgrading an installation so its records remain
readable. Container builds exclude active appsettings files, private keys, and
environment files. Supply deployment configuration through environment variables
or mounted configuration files.

Forwarded headers are accepted only from explicitly trusted proxies. Loopback is
trusted by default. When HTTPS terminates at a non-loopback reverse proxy, configure
its IP in `ForwardedHeaders__KnownProxies__0`, or its trusted CIDR in
`ForwardedHeaders__KnownNetworks__0` (additional entries use `__1`, `__2`, etc.).
Use the actual proxy addresses for the deployment; do not trust every network.
Check sign-in callbacks and HTTPS redirects after configuring the proxy.

Local accounts are locked temporarily after repeated failed sign-ins. Local role
changes take effect from stored application membership, including in open browser
sessions. Signing out or expiring the server session invalidates open circuits;
password resets and disabled/deleted accounts revoke their sessions as well.

## 1. AppSettings Files

Primary configuration files:

- `SecureJournal.Web/appsettings.json`
- `SecureJournal.Web/appsettings.Development.json`
- `SecureJournal.Web/appsettings.template.json` (sanitized template)
- `SecureJournal.Web/appsettings.Development.template.json` (sanitized template)

Current repository state:

- The sample/dev setup uses `appsettings*.json` for local configuration.
- Do not commit real secrets. Prefer `dotnet user-secrets`, environment variables, or a secret manager for non-local environments.

Recommended workflow:

1. Start from the sanitized `*.template.json` files.
2. Copy values into the active `appsettings*.json` files.
3. Replace all placeholders (connection strings, encryption keys, OIDC secrets, bootstrap admin password).
4. Override sensitive values from environment variables in shared/staging/production environments.

## 2. Important Settings

### Connection Strings

- `ConnectionStrings:SecureJournalSqlite`
- `ConnectionStrings:SecureJournalSqlServer`
- `ConnectionStrings:SecureJournalPostgres`
- `ConnectionStrings:SecureJournalIdentitySqlite`
- `ConnectionStrings:SecureJournalIdentitySqlServer`
- `ConnectionStrings:SecureJournalIdentityPostgres`

### Persistence

- `Persistence:Provider` = `Sqlite` | `SqlServer` | `PostgreSql`
- `Persistence:EnableProductionAppDatabase`
- `Persistence:EnableProductionIdentityDatabase`
- `Persistence:AutoMigrateOnStartup`
- `Persistence:AppConnectionString` (optional direct app-db connection string override)
- `Persistence:IdentityConnectionString` (optional direct identity-db connection string override)

### Security

- `Security:JournalEncryptionKey`
- `Security:PostQuantum:Enabled` defaults to `true`. Remove an explicit `false` from older settings to use the default.
- `Security:PostQuantum:KeyDirectory` overrides the automatic seed directory. `Security:PostQuantum:PrivateSeedPath` selects an existing seed file and takes precedence. See the [setup and backup procedure](POST_QUANTUM_ENCRYPTION.md).
- `Security:LocalPasswordMinLength`
- `Security:LocalPasswordRequireUppercase`
- `Security:LocalPasswordRequireLowercase`
- `Security:LocalPasswordRequireDigit`
- `Security:LocalPasswordRequireNonAlphanumeric`
- `Security:SessionCookieName`
- `Security:SessionCookieHours`
- `Security:EnableJsSessionCookieFallback` (default `false`)
- `Security:JsSessionCookieFallbackMaxAgeSeconds` (bounded `30`-`900`, default `120`)

### Authentication

- `Authentication:EnableLocalLogin`
- `Authentication:EnableOidc`
- `Authentication:EnableAspNetIdentity`
- `Authentication:OidcProviderName`
- `Authentication:Oidc:*`
- `Authentication:Oidc:LogClaimsWhenIssuerSubjectMissing` (optional diagnostics; default `false`)
- `Authentication:Oidc:LogTokensWhenIssuerSubjectMissing` (optional diagnostics; reports token presence with the value redacted; default `false`)
- `Authentication:Oidc:GroupClaimType`
- `Authentication:Oidc:RoleGroupMappings:*`

### Application Insights

- `ApplicationInsights:Enabled` (default `false`)
- `ApplicationInsights:ConnectionString` (default empty)

Enable Azure Application Insights telemetry by setting `ApplicationInsights:Enabled` to `true` and providing a valid connection string. This is optional and can be configured via environment variables for cloud deployments.

## 2.1 Environment Variable Configuration (Docker / Azure App Service)

The app can be configured fully through environment variables.

Recommended standard format (works in Docker, App Service, and most orchestrators):

- `Security__JournalEncryptionKey`
- `Persistence__Provider`
- `Persistence__AppConnectionString`
- `Persistence__IdentityConnectionString`
- `ConnectionStrings__SecureJournalSqlite` (or other provider-specific names)
- `BootstrapAdmin__Username`
- `BootstrapAdmin__DisplayName`
- `BootstrapAdmin__Password`

Azure App Service connection-string prefixes are also supported:

- `SQLCONNSTR_*`
- `SQLAZURECONNSTR_*`
- `POSTGRESQLCONNSTR_*`
- `MYSQLCONNSTR_*`
- `CUSTOMCONNSTR_*`

Examples:

- `SQLCONNSTR_SecureJournalSqlServer`
- `POSTGRESQLCONNSTR_SecureJournalPostgres`
- `CUSTOMCONNSTR_SecureJournalSqlite`

Optional shorthand variables are also supported:

- `SECUREJOURNAL_JOURNAL_ENCRYPTION_KEY`
- `SECUREJOURNAL_APP_CONNECTION_STRING`
- `SECUREJOURNAL_IDENTITY_CONNECTION_STRING`
- `SECUREJOURNAL_BOOTSTRAP_ADMIN_PASSWORD`

Helper script:

- `scripts/generate-env-from-appsettings.ps1` can generate `.env` or PowerShell env exports from `appsettings*.json`.

### Logging

- `Logging:Console:Enabled`
- `Logging:SqlQueries:Enabled`
- `Logging:File:Enabled`
- `Logging:File:Path`
- `Logging:File:MinimumLevel`

### OIDC Role -> Group Mapping (Configuration)

You can predefine how external OIDC groups map to application roles.

Current config shape:

```json
{
  "Authentication": {
    "Oidc": {
      "GroupClaimType": "groups",
      "RoleGroupMappings": {
        "Administrator": [ "SecureJournal-Admins" ],
        "Auditor": [ "SecureJournal-Auditors" ],
        "ProjectUser": [ "SecureJournal-ProjectUsers", "SecureJournal-Operators" ]
      }
    }
  }
}
```

Notes:

- Keys under `RoleGroupMappings` must match application role names:
  - `Administrator`
  - `Auditor`
  - `ProjectUser`
- Values are one or more external group identifiers (name or object ID depending on your OIDC provider/claims setup).
- `GroupClaimType` defaults to `groups`.
- This configuration is used by the OIDC claims transformation to grant application roles from external group claims.
- For Microsoft Entra ID, configure the app registration to emit group claims in ID tokens (`groupMembershipClaims`), otherwise group-based role mapping may not resolve as expected.
- OIDC sign-in now requires stable external identity claims (`iss` + `sub`) and an explicit mapped application role.
- Username collisions with local accounts are rejected (no username-based role inheritance).

## 2.2 Azure App Service Automation Scripts

The repository includes deployment scripts for Azure App Service:

- `scripts/provision-azure.ps1`
- `scripts/deploy-appservice.ps1`

`provision-azure.ps1` provisions resource group dependencies and can create App Service + Entra app registrations in one run. It also supports Entra OIDC group-claim configuration via:

- `-OidcGroupMembershipClaims SecurityGroup` (or `All`, `DirectoryRole`, `ApplicationGroup`, `None`)

Example:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\provision-azure.ps1 `
  -SubscriptionId "<subscription-guid>" `
  -ResourceGroupName "rg-securejournal-prod" `
  -Location "eastus" `
  -NamePrefix "securejournal" `
  -OidcGroupMembershipClaims "SecurityGroup"
```

`deploy-appservice.ps1` publishes `SecureJournal.Web`, sets App Service application settings using current configuration keys (`Authentication__*`, `Security__*`, `BootstrapAdmin__*`, `Logging__*`), and deploys a zip package.

### Azure App Service Health Check

For production App Service deployments, configure the platform health probe path to:

- `/health`

Expected behavior:

- Returns HTTP `200 OK` when the instance is healthy.
- Does not require user authentication.

App Service portal setting:

- Web App -> Monitoring -> Health check -> Path = `/health`

### Authentication Middleware Hotfix (Startup Safety)

Current startup behavior protects mixed/partial auth configurations:

- Authentication middleware and auth endpoints are enabled only when both are true:
  - `Authentication:EnableAspNetIdentity=true`
  - `Persistence:EnableProductionIdentityDatabase=true`
- If Identity auth is requested but Identity DB support is disabled, the app logs a warning and keeps starting.

This prevents startup failures caused by missing authentication services in non-identity deployments.

Example:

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

### Bootstrap Admin

- `BootstrapAdmin:Username`
- `BootstrapAdmin:DisplayName`
- `BootstrapAdmin:Password`
- `BootstrapAdmin:SyncPasswordOnStartup`

Security note:

- Set a non-default bootstrap admin password before first use.

## 3. Connection String Examples

## SQLite (current working provider)

```json
{
  "ConnectionStrings": {
    "SecureJournalSqlite": "Data Source=securejournal.dev.db"
  }
}
```

Notes:

- With the default relative path, the DB file is created in the app working directory (typically repository root when started from scripts).
- When `Persistence:EnableProductionAppDatabase=true`, the app uses the EF Core provider-backed app-data store (same connection string family and provider switch).

## SQL Server (configuration example)

```json
{
  "ConnectionStrings": {
    "SecureJournalSqlServer": "Server=localhost;Database=SecureJournal;Trusted_Connection=True;TrustServerCertificate=True;"
  }
}
```

Alternative SQL auth example:

```json
{
  "ConnectionStrings": {
    "SecureJournalSqlServer": "Server=localhost,1433;Database=SecureJournal;User ID=securejournal;Password=ChangeMe123!;Encrypt=True;TrustServerCertificate=True;"
  }
}
```

## PostgreSQL (configuration example)

```json
{
  "ConnectionStrings": {
    "SecureJournalPostgres": "Host=localhost;Port=5432;Database=securejournal;Username=securejournal;Password=ChangeMe123!;SSL Mode=Prefer;Trust Server Certificate=true"
  }
}
```

Important:

- SQL Server and PostgreSQL values are supported through EF Core provider switching (`Persistence:Provider`).
- The same provider selection applies to the app-data store and Identity store when their corresponding enable flags are set.
- You may use the same physical database for app-data and Identity (separate EF contexts). Startup schema initialization handles missing tables per context when migrations are not yet present.

## 3.1 Production Mode (Identity + OIDC + Provider-Backed Persistence)

The repository includes a configurable production-capable stack:

- ASP.NET Core Identity (EF Core store)
- OIDC authentication (`AddOpenIdConnect`, enabled by config)
- OIDC group-to-role claims mapping (`RoleGroupMappings`)
- provider-switched app-data and Identity `DbContext` support (`Sqlite`, `SqlServer`, `PostgreSql`)
- bootstrap Identity admin seeding from `BootstrapAdmin`

Feature flags (current repository defaults are enabled for local SQLite):

```json
{
  "Persistence": {
    "EnableProductionAppDatabase": true,
    "EnableProductionIdentityDatabase": true,
    "Provider": "Sqlite",
    "AutoMigrateOnStartup": false
  },
  "Authentication": {
    "EnableAspNetIdentity": true,
    "EnableOidc": false
  }
}
```

Startup schema behavior when `Persistence:AutoMigrateOnStartup=false`:

- The app attempts EF schema creation for each context.
- If app-data and Identity share one database, startup checks for missing context tables and creates the missing schema for that context.
- Explicit EF Core migrations are still recommended for production environments.

## 4. Local Startup

Recommended:

```powershell
.\scripts\start.ps1
```

Clean DB and restart:

```powershell
.\scripts\start-clean.ps1
```

`start-clean.ps1` removes both local SQLite databases (app-data and Identity) before starting.

Manual run:

```powershell
dotnet restore SecureJournal.Web\SecureJournal.Web.csproj --locked-mode
dotnet run --project SecureJournal.Web --launch-profile https --no-restore
```

Docker Compose run:

```powershell
docker compose up --build
```

The provided `docker-compose.yml` maps:

- app HTTP port: `8080`
- persistent DB data volume: `securejournal-data`
- The `securejournal-keys` volume holds the ML-KEM seed at `/data/keys/journal-mlkem.key`. Preserve it on upgrades.
- logs volume: `securejournal-logs`
- non-root runtime user: `10001:10001` (rootless app process)

Login/logout behavior:

- Local login POST and logout POST are protected by antiforgery validation.
- Logout is POST-only (`/auth/logout`), so UI clients should submit a form instead of linking to a GET endpoint.

## 5. Login And First Use

1. Start the app.
2. Open `https://localhost:7224/` (default script profile).
3. Log in with the bootstrap admin credentials from appsettings.
4. Use admin pages to create users, groups, projects, and mappings.
5. Use `My Projects` for project-specific journal browsing/search.

Current admin page responsibilities:

- `/admin/user-accounts`: create user accounts
- `/admin/users` (`User management`): manage memberships, toggle enable/disable, delete users, and reset passwords for local users (from `Manage user`)

Current `My Projects` behavior:

- Entry rows are displayed in a single-line, columnar layout with alternating row backgrounds for readability.
- Entry list supports date sorting (`Newest first` / `Oldest first`).
- After creating an entry in `/journal`, users are redirected back to `/projects` with the created project preselected.
- Each row includes a `View` action that opens `/projects/entry/{recordId}` for full entry details and Back navigation.

Current `Audit Search` behavior:

- The results table includes a dedicated `Integrity` column for checksum display and checksum validation actions.
- Audit result rows use alternating row backgrounds to improve scanability.

## 6. Local "Deployment" (Published Output)

If you want a local publish folder build:

```powershell
dotnet restore SecureJournal.Web\SecureJournal.Web.csproj --locked-mode
dotnet publish SecureJournal.Web\SecureJournal.Web.csproj -c Release -o .artifacts\publish\web --no-restore
```

Run the published app locally:

```powershell
dotnet .\.artifacts\publish\web\SecureJournal.Web.dll
```

Notes:

- Copy/update `appsettings*.json` in the publish folder as needed.
- You can start from `appsettings.template.json` / `appsettings.Development.template.json` when preparing environment-specific publish configs.
- For local testing with HTTPS, prefer the built-in dev profile (`dotnet run`) and startup scripts.
- Relative file-log paths (for `Logging:File:Path`) resolve from the app content root.
- File logging is buffered and intended for troubleshooting; configure rotation/retention externally if enabled long-term.
