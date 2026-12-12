using System.Security.Cryptography;
using SecureJournal.Core.Security;

namespace SecureJournal.Web.Infrastructure;

internal static class JournalEncryption
{
    internal const string SeedFileName = "journal-mlkem.key";

    public static IJournalFieldEncryptor Create(IConfiguration configuration, Func<bool> hasPostQuantumEntries,
        ILogger? logger = null)
    {
        var enabled = configuration.GetValue("Security:PostQuantum:Enabled", true);
        var path = configuration["Security:PostQuantum:PrivateSeedPath"] ?? string.Empty;
        if (path.Length > 0 && (!enabled || !Path.IsPathFullyQualified(path)))
            throw new InvalidOperationException(
                "Security:PostQuantum:PrivateSeedPath requires ML-KEM and an absolute path to the existing seed.");

        var key = EncryptionKeyParser.GetKeyBytes(configuration["Security:JournalEncryptionKey"], "journal");
        Span<byte> seed = stackalloc byte[64];
        try
        {
            if (!enabled)
                return new JournalFieldEncryptor(key);

            if (path.Length == 0)
            {
                path = Path.Combine(KeyDirectory(configuration), SeedFileName);
                if (!File.Exists(path))
                {
                    // New entries and their attachments are written together in the same format.
                    // Never replace a lost key with a fresh one on an existing v2 database.
                    if (hasPostQuantumEntries() && !File.Exists(path))
                        throw new InvalidOperationException(
                            "This database contains ML-KEM records. Restore the original journal-mlkem.key or configure Security:PostQuantum:PrivateSeedPath.");
                    if (!File.Exists(path))
                        CreateSeed(path, seed, logger);
                }
            }

            // Explicit paths are read-only, including when a secret mount is missing.
            using var file = File.OpenRead(path);
            if (file.Length != seed.Length)
                throw new InvalidOperationException("The ML-KEM-768 private seed file must contain exactly 64 raw bytes.");
            file.ReadExactly(seed);
            return new PostQuantumJournalFieldEncryptor(key, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private static string KeyDirectory(IConfiguration configuration)
    {
        var directory = configuration["Security:PostQuantum:KeyDirectory"];
        if (string.IsNullOrEmpty(directory))
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.DoNotVerify);
            directory = Path.Combine(local, "SecureJournal", "keys");
        }
        if (!Path.IsPathFullyQualified(directory))
            throw new InvalidOperationException("Set Security:PostQuantum:KeyDirectory to a persistent absolute directory.");
        return directory;
    }

    private static void CreateSeed(string path, Span<byte> seed, ILogger? logger)
    {
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);

        // Publish only a complete file. Concurrent starters must all read the winning seed.
        var temp = Path.Combine(directory, $"{Guid.NewGuid():N}.key");
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                RandomNumberGenerator.Fill(seed);
                file.Write(seed);
                file.Flush(flushToDisk: true);
            }
            try
            {
                File.Move(temp, path, overwrite: false);
                logger?.LogWarning("Created the ML-KEM seed at {SeedPath}. Back it up separately from the journal key.", path);
            }
            catch (IOException) when (File.Exists(path))
            {
                // A concurrent process created the seed first.
            }
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
