# Post-quantum journal encryption

Secure Journal uses ML-KEM-768 and AES-256-GCM by default for new journal fields,
attachment names and file contents. Docker Compose, standalone containers,
`dotnet run`, startup scripts and published builds use the same encryption format.
Existing AES-256-GCM records stay readable with the original journal key. The app
leaves those records in place and requires no schema migration.

**Back up the journal key and the ML-KEM seed separately.** Both are required
to recover new records. Test a restore in an isolated environment before relying
on your backups. The app never sends the seed to the browser.

## First start and upgrades

Keep `Security:JournalEncryptionKey` unchanged on upgrades. On a new installation,
use a cryptographically random 32-byte value encoded as Base64. Remove any old
`Security:PostQuantum:Enabled=false` setting to use the new default. An explicit
`false` still opts out on a database with only v1 data.

If the database has no v2 entries and no seed exists, Secure Journal generates
64 random bytes and saves them as `journal-mlkem.key`. Concurrent starts sharing
one directory use the same file. Startup logs its location when created. The
operating system determines file permissions. Secure the storage location
outside the web root and keep it across deployments.

| Launch method | Default seed location |
| --- | --- |
| Docker Compose | `/data/keys/journal-mlkem.key` on the separate `securejournal-keys` volume |
| Standalone Docker | `/data/keys/journal-mlkem.key` in the mounted data or keys volume |
| Manual, Linux | `$XDG_DATA_HOME/SecureJournal/keys/journal-mlkem.key` or `~/.local/share/SecureJournal/keys/journal-mlkem.key` |
| Manual, Windows | `%LOCALAPPDATA%\SecureJournal\keys\journal-mlkem.key` |
| Other manual runs | `SecureJournal/keys/journal-mlkem.key` under the service account's .NET local application data directory |

Compose uses the keys volume automatically. For [standalone Docker](BUILDING.md#docker-build),
mount persistent storage at `/data` or `/data/keys` and reuse the volume on every
run. Never remove the keys volume when updating a container. Manual installs can
set `Security__PostQuantum__KeyDirectory` to an absolute, persistent directory.
Use distinct directories to isolate deployments running under one account.

.NET uses its [native ML-KEM provider](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography)
when available. On hosts without native ML-KEM, the app uses the same algorithm
through [Bouncy Castle](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0).
Both implementations can read each other's v2 records using the same two secrets.

## Existing seeds and shared databases

If you already use ML-KEM, keep your original seed. Set
`Security__PostQuantum__PrivateSeedPath` to its absolute path inside the service.
The app reads this file in preference to the automatic key directory. The file
must contain exactly 64 raw bytes. The app never creates or replaces it.

For Compose with an existing external seed, keep using the override and set
`SECUREJOURNAL_MLKEM_SEED_FILE` to its absolute path on the host.

```sh
docker compose -f docker-compose.yml -f docker-compose.post-quantum.yml up -d --build
```

All instances sharing one database must use the **same seed and journal key**.
For multiple replicas, use a shared secret mount from the start. Stop old
writers before upgrading. For ephemeral hosts or services without a persistent
profile, use a mounted seed or a persistent key directory.

Check `/health`, read an old record, save a test entry with an attachment, restart
and read both again. Confirm the new subject, file name and content begin with
`v2.` in storage. Verify a download and an export from an authorized account.

## Recovery and limitations

If a v2 journal already exists and the automatic seed is missing, startup
stops before creating a replacement. Restore the original seed from backup.
Startup also decrypts a sample subject per format before serving requests.
Every encrypted field is authenticated on read. If startup fails, check the
mount, file size and original secrets. **Do not regenerate the seed.**

After the first v2 write, keep the feature enabled on a compatible build. There
is no automatic key rotation, downgrade or bulk re-encryption. A rollback to a
v1-only build requires a matching pre-upgrade backup and will omit later writes.
Protect any exports separately. CSV, JSON, ZIP contents, audit details, projects,
checksums, sizes and other database metadata remain outside this encryption mode.
TLS and identity configuration are unchanged.

The running service needs access to both secrets. This protects stored records
if an attacker obtains a database copy and just one secret. A compromised running
service can still access plaintext. Existing v1 records still rely on the original
key alone. Plan for about 1.45 kB of extra encoded text per encrypted field and
additional CPU cost during journal searches and exports.

## Storage format for maintainers

[ML-KEM](https://csrc.nist.gov/pubs/sp/800/227/final) establishes a fresh
32-byte shared secret per field. The app combines ML-KEM-768 with
HKDF-SHA256 and AES-256-GCM. The following envelope is specific to Secure
Journal and has an independent OpenSSL compatibility test.

- `v2.` precedes unpadded Base64url of the 1,088-byte encapsulation, 12-byte
  nonce, 16-byte authentication tag and encrypted UTF-8 bytes in that order.
- HKDF takes the shared secret followed by the 32-byte journal key. Its salt is
  the UTF-8 string `SecureJournal/v2/ML-KEM-768/HKDF-SHA256/AES-256-GCM` and
  its info is the encapsulation. It produces a 32-byte AES key.
- Authenticated data contains two big-endian UUIDs and the one-byte
  `JournalField` value. Journal fields use project and entry IDs. Files use
  entry and attachment IDs. Keep these IDs and field numbers stable on restore.
- Legacy `v1.` reads use the original AES-GCM format without those bindings.
  A v2 authentication failure never retries as v1.

Run the regression tests below. CI also sets `SECUREJOURNAL_REQUIRE_MLKEM_TESTS=true` to require native and managed interoperability coverage.

```sh
dotnet test SecureJournal.Tests/SecureJournal.Tests.csproj --filter 'FullyQualifiedName~PostQuantum'
```
