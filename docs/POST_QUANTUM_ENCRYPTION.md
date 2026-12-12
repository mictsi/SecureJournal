# Post-quantum journal encryption

Secure Journal can protect new journal fields, attachment names and file contents
with ML-KEM-768 and AES-256-GCM. This mode is off by default. Existing AES-256-GCM
records stay readable and keep their original encryption. Enabling the feature
requires no schema change and does not rewrite existing data.

**Keep both secrets for the lifetime of the data and its backups.** Losing the
journal key or the ML-KEM seed makes new records unrecoverable. Store the two
secrets separately from each other and from the database. Test recovery on an
isolated copy before enabling writes in production.

## Enable the feature

1. Use a host with [native .NET ML-KEM support](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography).
   Linux requires OpenSSL 3.5 or later with ML-KEM-768 available. The included
   Alpine runtime supports it.
2. Keep the existing `Security:JournalEncryptionKey` unchanged. For a fresh install,
   use a cryptographically random 32-byte value encoded as Base64.
3. Generate one independent **64-byte binary seed** with a secure random generator.
   Use the same seed across all instances and restarts. The following example
   creates a new file outside the repository and refuses to overwrite an existing one.

   ```sh
   export SECUREJOURNAL_MLKEM_SEED_FILE="$HOME/.config/securejournal/journal-mlkem.key"
   (
     set -eu
     set -C
     umask 077
     mkdir -p "$(dirname "$SECUREJOURNAL_MLKEM_SEED_FILE")"
     openssl rand 64 > "$SECUREJOURNAL_MLKEM_SEED_FILE"
   )
   ```

4. Back up the seed securely. Grant read access only to the service and authorized
   operators. Use a read-only secret mount outside the web root. For the default
   Docker user, grant UID 10001 read access on the host file, for example with
   `setfacl -m u:10001:r "$SECUREJOURNAL_MLKEM_SEED_FILE"` on Linux with ACL support.
   Adjust for host UID mapping if using rootless containers.
5. Stop old writers and configure every instance together. For Docker Compose,
   retain the existing journal key and bootstrap settings and run the following
   command with the exported file path on every deployment.

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.post-quantum.yml up -d --build
   ```

   For other hosts set both environment variables, using the absolute path
   **inside** the service environment. The path points to raw binary data.
   Base64 and PEM files are unsupported.

   ```sh
   export Security__PostQuantum__Enabled=true
   export Security__PostQuantum__PrivateSeedPath=/run/secrets/journal-mlkem.key
   ```

6. Check `/health`, read an existing record, save a test entry with an attachment,
   restart the service and read both again. Confirm the new subject, file name
   and file content begin with `v2.` in storage. Verify a download and an export
   from an authorized account.

## Recovery and limitations

Startup validates the settings and seed and decrypts one stored subject per
format before serving requests. This catches missing or incorrect keys on a
typical restart. It is a sample check. The app authenticates each encrypted
field when reading it. If startup fails, check the provider, mount, file size,
permissions and original secrets. **Do not regenerate the seed.**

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
32-byte shared secret per field. The app uses .NET's native ML-KEM-768,
HKDF-SHA256 and AES-256-GCM APIs. The following envelope is specific to Secure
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

For cryptographic regression tests, run the following on an ML-KEM host.

```sh
SECUREJOURNAL_REQUIRE_MLKEM_TESTS=true dotnet test SecureJournal.Tests/SecureJournal.Tests.csproj --filter 'FullyQualifiedName~PostQuantum'
```
