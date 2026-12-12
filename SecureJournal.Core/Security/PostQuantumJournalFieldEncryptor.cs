using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;

namespace SecureJournal.Core.Security;

/// <summary>Reads v1 and writes v2 with a fresh ML-KEM encapsulation per field.</summary>
public sealed class PostQuantumJournalFieldEncryptor : IJournalFieldEncryptor, IDisposable
{
    // v2.Base64Url(ML-KEM-768 ciphertext || nonce || tag || encrypted UTF-8)
    public const string Prefix = "v2.";
    public static int EncodedEncapsulationSize => Algorithm.CiphertextSizeInBytes * 4 / 3;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private static MLKemAlgorithm Algorithm => MLKemAlgorithm.MLKem768;
    private static int HeaderSize => Algorithm.CiphertextSizeInBytes + NonceSize + TagSize;
    private readonly Lock _kemLock = new();
    private readonly MLKem? _native;
    private MLKemEncapsulator? _encapsulator;
    private MLKemDecapsulator? _decapsulator;
    private bool _disposed;
    private readonly byte[] _journalKey;

    public PostQuantumJournalFieldEncryptor(ReadOnlySpan<byte> journalKey, ReadOnlySpan<byte> privateSeed)
        : this(journalKey, privateSeed, MLKem.IsSupported)
    {
    }

    internal PostQuantumJournalFieldEncryptor(ReadOnlySpan<byte> journalKey, ReadOnlySpan<byte> privateSeed, bool useNative)
    {
        if (journalKey.Length != KeySize)
            throw new ArgumentException("Expected a 32-byte journal key.", nameof(journalKey));
        if (privateSeed.Length != Algorithm.PrivateSeedSizeInBytes ||
            privateSeed[..32].IndexOfAnyExcept((byte)0) < 0 || privateSeed[32..].IndexOfAnyExcept((byte)0) < 0 ||
            CryptographicOperations.FixedTimeEquals(privateSeed[..32], privateSeed[32..]))
            throw new ArgumentException("Expected a random 64-byte ML-KEM-768 private seed.", nameof(privateSeed));
        if (useNative)
        {
            _native = MLKem.ImportPrivateSeed(Algorithm, privateSeed);
        }
        else
        {
            // Same ML-KEM-768 seed and wire format on hosts without a native provider.
            var seed = privateSeed.ToArray();
            try
            {
                var parameters = MLKemParameters.ml_kem_768;
                var key = MLKemPrivateKeyParameters.FromSeed(parameters, seed, MLKemPrivateKeyParameters.Format.EncodingOnly);
                _encapsulator = new MLKemEncapsulator(parameters);
                _encapsulator.Init(key.GetPublicKey());
                _decapsulator = new MLKemDecapsulator(parameters);
                _decapsulator.Init(key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        _journalKey = journalKey.ToArray();
    }

    public string Encrypt(string plaintext, JournalFieldContext context)
    {
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            var envelope = new byte[HeaderSize + bytes.Length];
            Transform(envelope, bytes, context, encrypt: true);
            return string.Create(Prefix.Length + Base64Url.GetEncodedLength(envelope.Length), envelope, static (target, data) =>
            {
                Prefix.CopyTo(target);
                Base64Url.EncodeToChars(data, target[Prefix.Length..]);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public string Decrypt(string ciphertext, JournalFieldContext context)
    {
        if (ciphertext.StartsWith("v1.", StringComparison.Ordinal))
            return AesGcmStringEncryptor.Decrypt(ciphertext, _journalKey);

        if (!ciphertext.StartsWith(Prefix, StringComparison.Ordinal))
            throw new CryptographicException("Unknown journal encryption format.");

        var encoded = ciphertext.AsSpan(Prefix.Length);
        if (!Base64Url.IsValid(encoded, out var length) || length < HeaderSize ||
            Base64Url.GetEncodedLength(length) != encoded.Length)
            throw new CryptographicException("Invalid post-quantum journal envelope.");

        var envelope = Base64Url.DecodeFromChars(encoded);
        var bytes = new byte[length - HeaderSize];
        try
        {
            Transform(envelope, bytes, context, encrypt: false);
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void Transform(Span<byte> envelope, Span<byte> plaintext, JournalFieldContext context, bool encrypt)
    {
        var encapsulation = envelope[..Algorithm.CiphertextSizeInBytes];
        var nonce = envelope.Slice(encapsulation.Length, NonceSize);
        var tag = envelope.Slice(encapsulation.Length + NonceSize, TagSize);
        var ciphertext = envelope[HeaderSize..];
        Span<byte> secrets = stackalloc byte[Algorithm.SharedSecretSizeInBytes + KeySize];
        Span<byte> dataKey = stackalloc byte[KeySize];
        try
        {
            var sharedSecret = secrets[..Algorithm.SharedSecretSizeInBytes];
            // Serialize access to the shared KEM, leaving bulk AES operations concurrent.
            lock (_kemLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_native is not null)
                {
                    if (encrypt)
                        _native.Encapsulate(encapsulation, sharedSecret);
                    else
                        _native.Decapsulate(encapsulation, sharedSecret);
                }
                else if (encrypt)
                    _encapsulator!.Encapsulate(encapsulation, sharedSecret);
                else
                    _decapsulator!.Decapsulate(encapsulation, sharedSecret);
                _journalKey.CopyTo(secrets[sharedSecret.Length..]);
            }

            // Extract from both fixed-size secrets. Bind the KEM ciphertext and domain to the derived key.
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secrets, dataKey,
                salt: "SecureJournal/v2/ML-KEM-768/HKDF-SHA256/AES-256-GCM"u8, info: encapsulation);

            Span<byte> aad = stackalloc byte[33];
            context.ParentId.TryWriteBytes(aad[..16], bigEndian: true, out _);
            context.RecordId.TryWriteBytes(aad[16..32], bigEndian: true, out _);
            aad[32] = (byte)context.Field;
            using var aes = new AesGcm(dataKey, TagSize);
            if (encrypt)
            {
                RandomNumberGenerator.Fill(nonce);
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            }
            else
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secrets);
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    public void Dispose()
    {
        lock (_kemLock)
        {
            _disposed = true;
            _native?.Dispose();
            _encapsulator = null;
            _decapsulator = null;
            CryptographicOperations.ZeroMemory(_journalKey);
        }
    }
}
