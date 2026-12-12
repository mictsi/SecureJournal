# 0.26.0 - 2026-12-12

## ML-KEM enabled by default
- Protect new entries and attachments with ML-KEM-768 and AES-256-GCM in Docker and manual installations. Keep existing AES-GCM records readable.
- Generate and reuse a seed on first start, preserve external seed mounts and stop startup if the original seed is missing for v2 entries.
- Persist the seed in a dedicated Compose volume and leave file permissions to the host.
- Use Bouncy Castle 2.7.0 for ML-KEM on hosts without native support.
- See the [0.26.0 upgrade and backup notes](docs/release_notes/v0.26.0.md).

# 0.25.0 - 2026-12-12

## Optional post-quantum encryption
- Add ML-KEM-768 key protection for new journal fields, attachment names and file contents while preserving AES-256-GCM reads of existing records.
- Validate the encryption configuration and sample each stored format before reporting healthy.
- Add a Docker Compose override for a read-only private seed and require native ML-KEM tests in CI.
- Update Microsoft.Data.SqlClient.SNI.runtime to 6.0.4 and allow local discovery of the pinned .NET 10 SDK.
- See the [0.25.0 release notes](docs/release_notes/v0.25.0.md) for setup and recovery guidance.

# 0.24.3 - 2026-12-10

## Dependency maintenance
- Update .NET 10 LTS runtime/servicing packages to 10.0.16 and exact SDK pin to 10.0.405.
- Select SQL client 6.1.8 LTS with its integrated Entra authentication; keep EF Core and PostgreSQL provider on their .NET 10 lines.
- Refresh compatible stable sanitizers, identity/telemetry libraries, test tooling, TinyMCE 8.11.1, DOMPurify 3.5.1, Sekura 3.2.3, Playwright 1.66.0, and Trivy 0.77.0.
- Rebuild both editor core and Silver theme sanitizer modules and regenerate dependency locks and frontend integrity metadata.
- Apply Alpine security updates, including the BusyBox fix; correct Compose schema initialization for fresh databases.
- Validation: 189 application tests, 8 dependency-reporting tests, editor browser checks, and container startup checks pass; NuGet, npm, and image audits are clean.
- Full notes: [0.24.3](docs/release_notes/v0.24.3.md).

# 0.24.2 - 2026-11-06

## Security and maintenance
- Update to .NET SDK 10.0.403, ASP.NET runtime 10.0.14, and current compatible NuGet dependencies.
- Disable SDK roll-forward and regenerate lockfiles to fix scheduled GitHub CI restores failing with `NU1004`.
- Update HtmlSanitizer, AngleSharp, Markdig, Azure.Core, MSAL, and OpenTelemetry HTTP instrumentation.
- Refresh TinyMCE 8.10.1 with the existing DOMPurify 3.4.17 sanitizer rebuild, Sekura 3.2.2, and Playwright 1.65.0.
- Update the pinned setup-dotnet action to 6.1.0 and checksum-verified Trivy scanner to 0.76.2.
- Retain Microsoft.Build.Framework and Microsoft.NET.StringTools 18.9.6 for .NET 10 runtime compatibility.
- Validation: 189 automated tests and frontend asset integrity checks passed; NuGet, npm, and final-container scans found no known vulnerabilities.
- Full dependency details and upgrade guidance: [0.24.2](docs/release_notes/v0.24.2.md).

# 0.24.1 - 2026-10-25

## Release
- Bump the application version to 0.24.1 following the Quick read and project favorites release.
- No application behavior, dependency, configuration, or database schema changes since 0.24.0.
- Full notes: [0.24.1](docs/release_notes/v0.24.1.md).

# 0.24.0 - 2026-10-25

## Highlights
- Replace expanded Quick read lists with a paged entry list on the left and one selected reader pane on the right; phones use list/detail navigation.
- Preserve selected entry, filters, page, and reading view in return links; reset reader scroll when switching entries.
- Add per-user project favorites, separate Favorite buttons on project cards/headers, and Show favorites beside Show my projects.
- Keep favorite filters searchable and pageable, with clear empty states and safe focus after removing a result.
- Persist favorites with current-session/project-access checks, composite uniqueness, and user/project deletion cleanup across all supported database providers.
- Validation: 185 automated tests, browser workflow/accessibility checks, and live PostgreSQL/SQL Server schema, isolation, cascade, and concurrency checks passed.
- Full notes: [0.24.0](docs/release_notes/v0.24.0.md).

# 0.23.0 - 2026-10-25

## Highlights
- Fix the project when adding an entry from its journal, including the primary navigation link; posted drafts cannot change that project.
- Keep entry date, author, and subject on a compact desktop row. Show entry expands full details and files inline.
- Add a pageable Quick read mode with full descriptions, notes, and downloads; preserve reading mode, filters, and page in return links.
- Arrange audit results as Date, Project, Who, Status, Action, and Message, retaining View details and integrity checks.
- Increase the per-file limit to 10 MiB and safely upgrade existing database constraints. Total remains 20 MiB per entry and up to 10 files.
- Validation: 171 automated tests, browser workflow/layout checks, and live PostgreSQL/SQL Server schema upgrade checks passed.
- Full notes: [0.23.0](docs/release_notes/v0.23.0.md).

# 0.22.0 - 2026-10-25

## Highlights
- Replace body directory columns with centered search, paged results, and focused user/project/group cards using Sekura 3.2.1 patterns.
- Rework project journals, audit actions, administration, and entry reading; preserve search context and unsaved drafts.
- Add multiple-file and drag-and-drop uploads with progress, cancel/retry/remove, encrypted storage, and protected downloads.
- Export selected journal records and files together in ZIP archives with an integrity manifest.
- Handle malformed query values without page errors and improve mobile, theme, keyboard, and enlarged-text layouts.
- Recheck current authorization for cached export downloads after session or role changes.
- Validation: 160 automated tests and browser workflow checks passed; NuGet, npm, and final-image scans found no known vulnerabilities.
- Full notes and database upgrade guidance: [0.22.0](docs/release_notes/v0.22.0.md).

# 0.21.1 - 2026-10-25

## Fixes
- Keep journal action labels on one line in desktop tables; phone layouts can still wrap whole buttons when needed.
- Full notes: [0.21.1](docs/release_notes/v0.21.1.md).

# 0.21.0 - 2026-10-25

## Highlights
- Simplified project journals, navigation, export review, and administrative workflows.
- Preserved drafts across filtering and wizard navigation, added explicit confirmations, and improved phone layouts.
- Fixed identified markup sanitization, redirect, session, permission, proxy-trust, and sensitive-logging issues.
- Updated dependencies, frontend assets, .NET tooling, and the container runtime to current compatible releases.

## Release and upgrade
- Added a canonical application version, dependency lockfiles, automated update proposals, and CI vulnerability gates.
- Builds require .NET SDK 10.0.402. Docker Compose requires explicit encryption and administrator secrets; preserve an existing installation's encryption key.
- Configure trusted reverse proxies explicitly when TLS terminates outside the application.
- Validation: 118 automated tests, browser workflow and mobile checks, sanitizer regressions, and container startup checks passed. NuGet, npm, and final-image scans reported no known vulnerabilities.
- Full notes: [0.21.0](docs/release_notes/v0.21.0.md).

# v0.10.2 - 2026-03-06

## Highlights
- Moved the current user context out of `My Projects` and merged it into `My Settings`.

## Details
- Removed the standalone `Current user` context panel from `/projects` to keep project browsing focused.
- Extended `/login` (`My Settings`) → `My information` with user context data, including group memberships.
- Preserved role-based visibility for group memberships:
  - Administrators see resolved group names.
  - Non-administrators see `Hidden (admin only)` when memberships exist.
  - Users with no memberships see `None`.

# v0.10.1 - 2026-03-05

## Highlights
- Refactored Projects page layout and styles for improved usability and responsiveness.

## Details
- The Projects page now features an improved layout and responsive design for easier project browsing and management.
- Minor UI and style adjustments to enhance user experience.

# v0.10.0 - 2026-03-05

## Highlights
- Refactored Project Management page layout and styles for improved usability.
- Enhanced Group Management layout and styles for better responsiveness and clarity.
- Updated group membership labels for clarity and consistency.
- Refactored User Management styles for improved layout and responsiveness.
- Implemented group user management with filtering, sorting, and pagination.
- Updated navigation link label from 'User Memberships' to 'User Management'.
- Removed redundant header label from MainLayout.

## Details
- Project Management and Group Management pages now feature improved layouts and responsive design for easier administration.
- Group user management now supports advanced filtering, sorting, and paging for large user lists.
- All group and user membership labels have been standardized for clarity.
- Navigation and layout changes improve overall admin workflow and reduce UI clutter.
- Minor fixes and refactors to layout components and labels.

# v0.9.4 - 2026-03-05

## Highlights
- Admin Create Project flow updated to a route-driven wizard with step navigation and improved group/member assignment.

## Details
- The admin Create Project flow is now a multi-step wizard:
  - Step 1: Define project
  - Step 2: Configure group permissions (existing vs new groups)
  - Step 3: Optionally assign members to new groups
  - Step 4: Persist everything only on final submit
- Supports step navigation (back/cancel) and returns to the start page after completion.

# v0.9.1 - 2026-03-04

## Highlights
- Standardized user-facing date display format to `yyyy-MM-dd` in key project and audit UI views.

## Details
- Updated date-only display formatting in:
  - `My Projects` journal entry created date
  - `Journal Entry Details` created/deleted dates
  - `Project Trash` deleted/scheduled deletion dates
  - `Audit` timestamp and related journal entry created date
- No schema, API, or persistence changes.

# v0.9.0 - 2026-03-04

# v0.9.3 - 2026-03-04

## Maintenance Release
- No breaking changes or new features.
- Includes minor code, documentation, or deployment improvements since v0.9.2.
- All tests pass and diagnostics are clean.

## Validation
- Full solution build and test run succeeded.

# v0.9.2 - 2026-03-04

## Features
- Added search and paging to the admin Trash page (`/admin/projects/trash`).
- Search supports partial matches on project code and name.
- Page size selector and Previous/Next navigation for large trash lists.
- Page indicator and result count summary for improved admin UX.

## Improvements
- Paging auto-corrects after restore or reload.
- No changes to restore or permanent deletion logic.

## Validation
- All tests pass (39/39 succeeded).

## Highlights
- Replaced immediate project deletion with a retention workflow based on project trash and scheduled purge.
- Soft-deleted projects are immediately disabled and hidden from project-user journal visibility and write paths.
- Added administrator trash management UI and restore support prior to scheduled permanent deletion.

## Details
- Added project lifecycle metadata fields:
  - `IsSoftDeleted`
  - `DeletedAtUtc`
  - `ScheduledDeletionAtUtc`
- Added app-service APIs:
  - `DeleteProject(Guid projectId)`
  - `RestoreProject(Guid projectId)`
  - `GetDeletedProjects()`
- `DeleteProject` now soft-deletes, disables access immediately, and schedules permanent deletion for `UtcNow + 30 days`.
- `RestoreProject` clears deletion metadata and restores access.
- Added automatic purge path for retention-expired trashed projects with permanent-deletion audit events.
- Updated access control so soft-deleted projects are excluded from project listings, readable project resolution, and project-user journal access.
- Updated persistence layers (SQLite + EF-backed store) with new soft-delete metadata fields, schema upgrade logic, and retention cleanup removal support.
- Added admin UI updates:
  - Trash navigation link (admin only)
  - New page: `/admin/projects/trash`
  - Delete action in Project Management to move projects to trash
- Added focused tests for trash/restore/access-blocking and retention-expired purge behavior.

# v0.8.10 - 2026-03-03

## Highlights
- Major performance improvements: Added SQL indexes for all major tables and columns used in filtering, sorting, and joins.
- Improved query speed after cache removal.
- General code and deployment optimizations.

## Details
- Added indexes for: `app_users`, `projects`, `groups_ref`, `user_groups`, `project_groups`, `journal_entries`, `audit_logs`.
- No manual SQL script execution required; indexes are created automatically on startup.
- Updated deployment and release automation scripts.

# v0.8.5 - 2026-03-01
# v0.8.7 - 2026-03-02

- Minor release: maintenance, dependency updates, and small bug fixes.
- No breaking changes; safe to upgrade from v0.8.6.
- Remove custom inline `code` chip styling and neutralize `code` elements to avoid Bootstrap color bleed.
- Remove the "Access" column from "My Projects" and align table cells to top-left for consistent layout.
- Replace remaining `<code>` usages in UI pages that caused unexpected styling.
- Rework User Management into a two-column responsive layout (users on left; manage user above manage user groups on right); add spacing between username and display name columns.
- Minor CSS and component cleanup related to the above changes.

# v0.8.6 - 2026-03-01

- Redesign User Management: two-column layout with left Users list and right stacked cards: Roles, Security, Groups, Danger zone.
- Implemented paging and filtering for user group memberships on the Groups card.
- Improved spacing and layout consistency for the administration pages.
- Tests updated and passing for related changes.


# Changelog

## 0.8.4 - 2026-03-01

### Hotfix

- Fixed `My Projects` visibility so only projects the current user can actually access are listed.
- Removed unintended auditor-wide project listing behavior from both project list retrieval paths:
  - `GetProjects()`
  - `GetProjects(ProjectListQuery request)`
- Added regression coverage to verify unauthorized projects are not returned in either standard or paged project list queries.

## 0.8.3 - 2026-02-28

### Hotfix

- Added platform health probe endpoint at `/health` returning `200 OK` for Azure App Service Health Check.
- Fixed startup failure in mixed auth configurations by enabling authentication/authorization middleware and auth endpoints only when both are enabled:
  - `Authentication:EnableAspNetIdentity=true`
  - `Persistence:EnableProductionIdentityDatabase=true`
- Added startup warning (instead of crash) for misaligned identity/auth flags.
- Updated operational documentation (`README`, `docs/BUILDING.md`, `docs/LOCAL_DEPLOYMENT_AND_CONFIGURATION.md`, and `INSTALL_INSTRUCTIONS.md`) with health-check and startup-safety guidance.

## 0.8.2 - 2026-02-28

### Hotfix

- Updated audit checksum generation and validation to use canonical material across key audit fields instead of details-only hashing:
  - `Timestamp (UTC)`
  - `User`
  - `Action`
  - `Entity` and `EntityId`
  - `Project`
  - `Outcome`
  - `Details`
- Added shared canonical checksum material builder for consistency between creation and validation paths.
- Added manual checksum utility script: `scripts/compute-audit-checksum.ps1`.

## 0.8.1 - 2026-02-28

### Hotfix

- Fixed SQL Server write failures on legacy `journal_entries` schemas where removed `category_*` columns remained `NOT NULL` by adding startup compatibility handling that backfills nulls and applies default constraints.
- Removed deterministic journal encryption key fallback behavior and now require an explicit non-placeholder `Security:JournalEncryptionKey` value in all environments.
- Refined `Audit Search` results table sizing/wrapping behavior with compact fixed-width timestamp/action/outcome columns, `Details` at `25%`, and improved multi-line wrapping for long values.

## 0.8.0 - 2026-02-28

### UX and Workflow Updates

- Removed `Export Output Preview` from `/exports` and kept export generation/download flow focused on direct file delivery.
- Refined landing/login branding and auth entry UX:
  - removed visual card/box treatment around the landing login content and logo
  - adjusted spacing around logo and OIDC action
  - updated OIDC button label to `Login with OpenID`.
- Updated project/admin list defaults to page size `20` across core admin views for more consistent paging behavior.
- Improved project and group management table layouts/wrapping behavior for better readability on narrower widths.

### Journal and Data Model Simplification

- Removed journal entry `Action` from create flow, view models, entry details, exports, and persistence mapping.
- Added SQLite schema upgrade path to migrate legacy `journal_entries` tables containing `category_*` columns to the new schema.
- Removed `ProjectOwnerName` from project contracts/domain/UI/store mappings and aligned project metadata screens to `Project owner`, `Project owner email`, and `Project owner phone`.

### Security and Runtime Hardening

- Added forwarded headers support (`X-Forwarded-For`, `X-Forwarded-Proto`) for reverse-proxy deployments.
- Tightened CSP `connect-src` behavior to allow `ws:` only in Development and `wss:` in non-development environments.
- Enforced secure session cookie flags in session-cookie coordinator paths.
- Enabled SQLite foreign key PRAGMA and added FK constraints in bootstrap schema definitions where applicable.

### UI Reliability

- Hid Blazor unhandled error banner by default and kept it fixed-bottom only when shown.
- Updated journal entry detail rendering to use simple markup preview formatting consistently with create/edit views.

## 0.7.0 - 2026-02-28

### Administration UX and Data Management

- Added server-side filtered/sorted/paged admin query models and store query flows for projects, groups, users, and access-assignment grids.
- Added dedicated admin pages for creation workflows:
  - `/admin/projects/create`
  - `/admin/groups/create`
- Added row-level project metadata editing in `Project Management`, including a new `UpdateProject` application-service API.
- Reworked `User management` into a three-column layout (`Users`, `Manage user groups`, `Manage user`) and added assigned/unassigned filtering in the group-membership panel.

### Navigation and Page Flow

- Updated primary navigation with nested admin shortcuts:
  - `Create project` under `My Projects`
  - `Create group` under `Create project`.
- Updated `My Projects` layout to a two-column flex view with `Project Journal Entries` in the right column.
- Added search and paging to the `My Projects` project list (left column).

### Persistence and Query Reliability

- Fixed EF Core translation failures in admin membership/access queries by reshaping problematic join/order query patterns.
- Added assigned-state filtering support to user/group and project/group access queries across EF and SQLite store paths.
- Reduced initialization query timeout risk by improving load ordering and adding supporting indexes in persistence initialization paths.

### Tooling and Test Data

- Added SQL Server high-volume seed script for load testing: `scripts/seed-load-testdata-sqlserver.sql`.
- Updated `.gitignore` with current local/review workspace exclusions.

## 0.6.4 - 2026-02-28

### Security Hardening

- Enforced secure authentication cookies in production by setting `CookieSecurePolicy.Always`.
- Added CSV formula-injection neutralization in export formatting for values beginning with spreadsheet formula prefixes.
- Added bounded JavaScript session-cookie fallback controls (`Security:EnableJsSessionCookieFallback`, `Security:JsSessionCookieFallbackMaxAgeSeconds`) and max-age clamping.
- Reduced sync-over-async deadlock risk by introducing explicit synchronous code paths and async-only enforcement for Identity-backed auth/user operations.

### Reconnect Reliability

- Moved `<ReconnectModal />` mounting to the app root (`App.razor`) to keep reconnect UI available independent of layout composition.
- Added reconnect diagnostics logging and safer retry/resume fallback behavior in `ReconnectModal.razor.js`.

### UI and Navigation

- Updated primary navigation so `My Settings` is the final link in the main navigation group (renamed from `Account`).
- Reworked `/login` into a settings-focused layout with two flex columns and left-column card order:
  - `My information`
  - `Change Password`
  - `Login`
- Centered the landing page `Secure Journal` heading and replaced the inline SVG brand graphic with a static PNG logo.
- Updated favicon and added logo usage in `README.md`.

### Dependencies

- Upgraded bundled Bootstrap assets to `v5.3.8`.

## 0.6.3 - 2026-02-27

### Reliability and Async Fixes

- Replaced fire-and-forget identity operations in user enable/disable/delete flows with awaited async calls to prevent hung admin operations.
- Added async user-state APIs (`EnableUserAsync`, `DisableUserAsync`, `DeleteUserAsync`) and updated `User management` UI handlers to await these operations.
- Improved identity user lockout/delete synchronization error handling by executing it inline in the same awaited control flow.

### Security Hardening

- Added fail-fast validation for `BootstrapAdmin:Password` in Production:
  - missing/empty password now throws during startup
  - default/placeholder bootstrap password values are rejected in Production.
- Switched session token generation to `RandomNumberGenerator` in `PrototypeSessionRegistry`.
- Switched cookie ticket store key generation to `RandomNumberGenerator` in `InMemoryAuthenticationTicketStore`.
- Added periodic/on-access expired-ticket eviction in `InMemoryAuthenticationTicketStore` to reduce stale ticket accumulation.

### Testing

- Added regression tests for Production bootstrap password fail-fast behavior.
- Added tests for async user-state APIs and secure session token characteristics.
- Added tests for in-memory ticket-store key format and expired-entry cleanup behavior.

## 0.6.2 - 2026-02-27

### UI and Theme Fixes

- Refined light/dark design tokens in `app.css` to improve contrast consistency across backgrounds, cards, and input surfaces.
- Fixed table text readability by explicitly setting table foreground variables for normal, striped, active, and hover states.
- Added dark-theme table cell (`td`/`th`) color enforcement to prevent low-contrast text in mixed Bootstrap/table rendering paths.

## 0.6.1 - 2026-02-27

### UI Fixes

- Fixed login and home OIDC sign-in button visibility in light theme by replacing low-contrast button styling with a dedicated `btn-oidc` style.
- Added theme-aware `btn-oidc` CSS for consistent contrast and readable hover/focus states in both light and dark modes.

## 0.6.0 - 2026-02-27

### User Management and Access Control

- Added administrator support to disable and re-enable users in `User management`.
- Added administrator support to delete users from `User management`.
- Enforced disabled-user access blocking across local login, OIDC resolution, and authenticated request validation paths.
- Updated `User management` to use a single toggle action (`Enable user` / `Disable user`) based on selected-user state.

### Password Management UX

- Moved local password reset workflow into `User management` under `Manage user` for selected-user context.
- Enforced local-only password reset behavior in the UI and handler flow (external users cannot be reset).
- Updated `User Accounts` page scope to focus on account creation, with reset now centralized in `User management`.

### Reconnect UX

- Restored and hardened Blazor reconnection UX by mounting `ReconnectModal` in layout and ensuring reconnect state CSS classes are applied reliably in client script.
- Improved reconnect modal readability fallback styles for high-contrast text/buttons in both themes.

## 0.5.0 - 2026-02-27

### User and Access Management

- Reworked administration UX by splitting local account lifecycle into a dedicated `User Accounts` page and keeping access governance (roles/groups) focused in `User Management`.
- Added batch-style save flow for role/group membership updates to avoid per-click async navigation instability for OIDC/Entra users.
- Simplified role and group assignment experience with user-centric selection and checkbox-driven membership editing.
- Added support for assigning/removing multiple roles per user and removing users from groups through the unified management workflow.

### Reliability and Diagnostics

- Fixed `EditForm` model initialization issues that could crash `/admin/user-accounts` rendering.
- Improved Blazor reconnect/lost-connection UI styling for readability and clearer retry behavior.
- Added/expanded OIDC diagnostics toggles to log claims/tokens when issuer/subject mapping fails.
- Improved checksum validation UX by surfacing validity status inline next to the action control.

### Persistence and Data Operations

- Extended persistence/store logic and tests for multi-role and group membership updates across in-memory, SQLite, and EF-backed flows.
- Added SQL Server utility script `scripts/cleanup-sqlserver.sql` for controlled app-data cleanup (with optional Identity data cleanup mode).
- Added deployment guardrails so App Service deployments fail fast if no usable journal encryption key is available.

### DevOps and Deployment

- Simplified Azure provisioning/deployment scripts around SecureJournal runtime needs:
  - deterministic web app naming in `provision-azure.ps1` (no random suffixes for app name)
  - appsettings flattening/override cleanup in `deploy-appservice.ps1`
  - improved safety validation before apply/deploy.

## 0.4.5 - 2026-02-27

### Reliability and Error Handling

- Hardened local auth endpoints (`/auth/local-login`, `/auth/logout`) to gracefully handle antiforgery validation failures and return user-safe redirects instead of surfacing server errors.
- Added startup critical logging for production database initialization failures to improve diagnosis during boot failures.
- Hardened OIDC setup and runtime behavior:
  - fail-fast validation for required OIDC configuration when `Authentication:EnableOidc=true`
  - support for `Authentication:Oidc:RequireHttpsMetadata` and `SignedOutCallbackPath`
  - explicit OIDC remote/authentication failure handlers with safe redirects and structured logging
- Improved SQLite resiliency under contention by adding `busy_timeout` plus transient connection open retries for lock/busy scenarios.
- Hardened reconnect modal JavaScript against missing DOM elements and unavailable `window.Blazor` runtime methods.

## 0.4.4 - 2026-02-27

### DevOps and Deployment

- Added `scripts/provision-azure.ps1` to provision Azure dependencies for App Service deployments, including:
  - resource group, storage/table, key vault, App Service plan/web app
  - optional Entra app registrations for app access + OIDC
  - OIDC app `groupMembershipClaims` configuration for group claims in ID tokens
- Added `scripts/deploy-appservice.ps1` to publish and deploy `SecureJournal.Web` to Azure App Service with current `Authentication:*`, `BootstrapAdmin:*`, `Security:*`, and `Logging:*` settings.
- Updated GitHub `Tag Build` workflow to include Docker image build validation (`docker build`) on tagged releases.

### Documentation

- Updated README and deployment/build/install docs to cover Azure provisioning/deployment scripts and Entra ID token group-claim configuration.

## 0.4.2 - 2026-02-27

### Hotfix

- Restored static web asset compression (`CompressionEnabled=true`) after removing duplicate checked-in Blazor runtime files under `wwwroot/_framework`.
- Updated tag-build workflow restore/build/test/publish steps to run cleanly with compression enabled.
- Removed local startup-script `_framework` sync behavior that could recreate static asset collisions.
- Added configuration switches for logging behavior:
  - `Logging:Console:Enabled`
  - `Logging:SqlQueries:Enabled`
- Fixed left navigation theme behavior so the sidebar and nav links switch correctly in light mode.

## 0.4.1 - 2026-02-27

### Hotfix

- Fixed CI and tagged-release build failures caused by static web asset compression collisions (`ApplyCompressionNegotiation` duplicate-key error).
- Enabled static web asset compression at project level (`CompressionEnabled=true`).
- Updated tag-build workflow to build/publish with compression enabled.

## 0.4.0 - 2026-02-27

### DevOps and Deployment

- Added GitHub Actions tag-build workflow (`.github/workflows/tag-build.yml`) that runs on new `v*` tags and uploads published web artifacts
- Added Docker support (`Dockerfile`, `docker-compose.yml`, `.dockerignore`)
- Updated Docker runtime to run as non-root user (`10001:10001`)
- Added README workflow badge for tag-build status
- Added environment-variable-first configuration support for Docker/Azure App Service deployment, including App Service connection-string prefix fallbacks
- Added `scripts/generate-env-from-appsettings.ps1` to generate `.env` or PowerShell env exports from `appsettings*.json`

### Documentation

- Updated README, build/install, and local deployment docs with CI, container, rootless runtime, and environment-variable guidance
- Updated release notes for `v0.4.0`

## 0.3.0 - 2026-02-27

### UI / UX

- Refined `My Projects` journal listing into a flex-based, single-line row layout with improved readability
- Added dedicated column headers for the custom project entry list and normalized row typography/alignment
- Added project entry details page (`/projects/entry/{recordId}`) with Back navigation to the selected project context
- Added date sort control (`Newest first` / `Oldest first`) for project journal entries
- Added `Add Journal Entry` action in `My Projects` and automatic post-create redirect from `/journal` back to `/projects?projectId=...`
- Removed project-entry checksum display from `My Projects` entry rows per current UI behavior
- Updated `Audit Search` results to move checksum and checksum-validation actions into a dedicated `Integrity` column
- Added alternating row backgrounds (zebra striping) across table/list views to improve scanability

### Documentation

- Updated README capability list and usage notes for the new journal browsing flow
- Updated install/build/local deployment docs with current page behavior and navigation
- Updated specification UI requirements to document sortable project entries, single-entry detail view, integrity column layout, and alternating row styling
- Added release notes for `0.3.0`

## 0.2.0 - 2026-02-26

### Security

- Added antiforgery protection to local login and converted logout to POST-only with CSRF protection
- Hardened OIDC user resolution to bind external identities by `iss` + `sub` and reject username-collision privilege inheritance
- Added regression and integration tests for OIDC identity binding and CSRF-protected auth endpoints

### Reliability and Performance

- Reduced sync-over-async deadlock risk in auth/current-user flows and moved major Blazor auth/user operations to async paths
- Fixed local principal username normalization regression for Identity users (`admin` vs email fallback)
- Added optional buffered file logging (`Logging:File:*`) for troubleshooting with lower request-path I/O overhead

### Persistence and Compatibility

- Persisted external OIDC identity fields (`ExternalIssuer`, `ExternalSubject`) in app-user storage
- Added best-effort schema upgrades for existing SQLite / EF-backed app-user tables to support external identity columns

### UI / UX

- Compacted top header layout and simplified current-user display

### Testing and Repo Layout

- Moved test project to repository root (`SecureJournal.Tests/`)
- Added CSRF integration tests and expanded OIDC security coverage

### Documentation

- Updated README, build, install, local deployment, and specification docs for 0.2.0 behavior and configuration
