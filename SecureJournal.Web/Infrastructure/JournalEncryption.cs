using System.Security.Cryptography;
using SecureJournal.Core.Security;

namespace SecureJournal.Web.Infrastructure;

internal static class JournalEncryption
{
    public static IJournalFieldEncryptor Create(IConfiguration configuration)
    {
        var enabled = configuration.GetValue<bool>("Security:PostQuantum:Enabled");
        var path = configuration["Security:PostQuantum:PrivateSeedPath"] ?? string.Empty;
        var hasSeedPath = !string.IsNullOrWhiteSpace(path);
        if (enabled != hasSeedPath)
            throw new InvalidOperationException(
                "Set Security:PostQuantum:Enabled and Security:PostQuantum:PrivateSeedPath together.");

        var key = EncryptionKeyParser.GetKeyBytes(configuration["Security:JournalEncryptionKey"], "journal");
        Span<byte> seed = stackalloc byte[64];
        try
        {
            if (!enabled)
                return new JournalFieldEncryptor(key);

            if (!Path.IsPathFullyQualified(path))
                throw new InvalidOperationException("Security:PostQuantum:PrivateSeedPath must be an absolute path.");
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
}
