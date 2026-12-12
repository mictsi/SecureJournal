using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using SecureJournal.Core.Security;
using SecureJournal.Web.Infrastructure;
using Xunit;

namespace SecureJournal.Tests;

internal sealed class MLKemFactAttribute : FactAttribute
{
    public MLKemFactAttribute()
    {
        if (!MLKem.IsSupported && Environment.GetEnvironmentVariable("SECUREJOURNAL_REQUIRE_MLKEM_TESTS") != "true")
            Skip = "The native cryptography provider does not support ML-KEM.";
    }
}

public sealed class PostQuantumJournalTests
{
    private static readonly JournalFieldContext Context = new(Guid.NewGuid(), Guid.NewGuid(), JournalField.Subject);
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _seed = RandomNumberGenerator.GetBytes(64);

    private IConfiguration Settings(string? enabled, string? path) => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Security:JournalEncryptionKey"] = Convert.ToBase64String(_key),
            ["Security:PostQuantum:Enabled"] = enabled,
            ["Security:PostQuantum:PrivateSeedPath"] = path
        }).Build();

    [Fact]
    public void DefaultWritesV1AndCannotReadV2()
    {
        var legacy = JournalEncryption.Create(Settings(null, null));
        var payload = legacy.Encrypt("legacy", Context);
        Assert.StartsWith("v1.", payload);
        Assert.Equal("legacy", legacy.Decrypt(payload, Context));
        Assert.Throws<InvalidOperationException>(() => legacy.Decrypt("v2.invalid", Context));
    }

    [Theory]
    [InlineData("true", null)]
    [InlineData("true", " ")]
    [InlineData("true", "seed.key")]
    [InlineData("false", "seed.key")]
    [InlineData("yes", null)]
    public void ConfigurationRejectsPartialOrInvalidOptIn(string enabled, string? path)
    {
        Assert.Throws<InvalidOperationException>(() => JournalEncryption.Create(Settings(enabled, path)));
    }

    [Fact]
    public void InvalidSeedNeverFallsBackToV1()
    {
        var path = Path.GetTempFileName();
        try
        {
            var settings = Settings("true", path);
            foreach (var size in new[] { 0, 63, 65 })
            {
                File.WriteAllBytes(path, new byte[size]);
                Assert.Throws<InvalidOperationException>(() => JournalEncryption.Create(settings));
            }
            File.WriteAllBytes(path, new byte[64]);
            Assert.Throws<ArgumentException>(() => JournalEncryption.Create(settings));
        }
        finally
        {
            File.Delete(path);
        }
        Assert.Throws<FileNotFoundException>(() => JournalEncryption.Create(Settings("true", path)));
    }

    [Fact]
    public void ValidOptInRequiresNativeProvider()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, _seed);
            var settings = Settings("true", path);
            if (!MLKem.IsSupported)
            {
                Assert.Throws<PlatformNotSupportedException>(() => JournalEncryption.Create(settings));
                return;
            }

            using var configured = Assert.IsType<PostQuantumJournalFieldEncryptor>(JournalEncryption.Create(settings));
            var payload = configured.Encrypt("new", Context);
            Assert.StartsWith("v2.", payload);
            using var restarted = new PostQuantumJournalFieldEncryptor(_key, _seed);
            Assert.Equal("new", restarted.Decrypt(payload, Context));
            var old = new JournalFieldEncryptor(_key).Encrypt("old", Context);
            Assert.Equal("old", restarted.Decrypt(old, Context));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [MLKemFact]
    public void RoundTripsConcurrentEmptyAndUnicodeValuesWithIndependentEncapsulations()
    {
        using var cipher = new PostQuantumJournalFieldEncryptor(_key, _seed);
        var payloads = new string[32];
        Parallel.For(0, payloads.Length, i =>
        {
            var value = i % 2 == 0 ? "" : "Journal Åäö 漢字 📎";
            payloads[i] = cipher.Encrypt(value, Context);
            Assert.Equal(value, cipher.Decrypt(payloads[i], Context));
        });
        Assert.Equal(payloads.Length, payloads.Select(p => p[..64]).Distinct().Count());
    }

    [MLKemFact]
    public void RequiresBothSecretsAndOriginalRecordAndField()
    {
        using var cipher = new PostQuantumJournalFieldEncryptor(_key, _seed);
        using var wrongKey = new PostQuantumJournalFieldEncryptor(RandomNumberGenerator.GetBytes(32), _seed);
        using var wrongSeed = new PostQuantumJournalFieldEncryptor(_key, RandomNumberGenerator.GetBytes(64));
        var payload = cipher.Encrypt("confidential", Context);
        Assert.Throws<AuthenticationTagMismatchException>(() => wrongKey.Decrypt(payload, Context));
        Assert.Throws<AuthenticationTagMismatchException>(() => wrongSeed.Decrypt(payload, Context));
        foreach (var wrong in new[]
        {
            Context with { ParentId = Guid.NewGuid() },
            Context with { RecordId = Guid.NewGuid() },
            Context with { Field = JournalField.Description }
        })
            Assert.Throws<AuthenticationTagMismatchException>(() => cipher.Decrypt(payload, wrong));
    }

    [MLKemFact]
    public void RejectsAlteredEncapsulationNonceTagBodyAndMalformedFormats()
    {
        using var cipher = new PostQuantumJournalFieldEncryptor(_key, _seed);
        var payload = cipher.Encrypt("protected", Context);
        foreach (var offset in new[] { 0, 1088, 1100, 1116 })
        {
            var bytes = Base64Url.DecodeFromChars(payload.AsSpan(3));
            bytes[offset] ^= 1;
            var tampered = "v2." + Base64Url.EncodeToString(bytes);
            Assert.Throws<AuthenticationTagMismatchException>(() => cipher.Decrypt(tampered, Context));
        }
        foreach (var value in new[] { "", "v3." + payload[3..], "v2.", "v2.***", payload[..100], payload + " " })
            Assert.Throws<CryptographicException>(() => cipher.Decrypt(value, Context));
        Assert.Throws<InvalidOperationException>(() => cipher.Decrypt("v1." + payload[3..], Context));
    }

    [MLKemFact]
    public void ReadsIndependentOpenSslEnvelope()
    {
        // Fixed test vector generated with OpenSSL pkeyutl -encap and Python cryptography
        // HKDF and AESGCM. Public test inputs are consecutive bytes, nonce 00..0b.
        var sequence = Enumerable.Range(0, 96).Select(i => (byte)i).ToArray();
        using var cipher = new PostQuantumJournalFieldEncryptor(sequence.AsSpan(64), sequence.AsSpan(0, 64));
        var context = new JournalFieldContext(new Guid(sequence.AsSpan(0, 16), bigEndian: true),
            new Guid(sequence.AsSpan(16, 16), bigEndian: true), JournalField.Subject);
        const string payload =
            "v2.qjYrBLOHmmzjONG4V7_oLONP1eLRfJkqKMgpnH9oNUZfUn_Cc6dVMfJMHB6aeM4lFPa0n_YyfGHbQybTpF_bvOH7Xf8w-6b" +
            "rXDVhcT3zmfrVMjvfcG8ZqK2LE5cVDrWLo3K0ZmAemg2BvoFMoAYpG0ey_QqPlVWFVXqd1g3oiS62QFUnFlhnAU59AJ2L6o1Ss" +
            "9a7s9G_itGYfXi56TlpDQ9Ymi7kNwkACJsQLr247bhIRbxCdQlFbkZ8QZvB3wvHPSwlrO5mYYYc2g_Ejl4uDjjb_tKm8cZyBOP" +
            "OIHD6X7ysfzMZU1HqJwBQoJq5S8iopCoBDRcN1QGcSqnqXwEvEDecsQZZEDNjMpSBjU7bzBgaeXeGtjAWiTJU7lJ-_STw4UTHN" +
            "G-V6dBedd2hId-dS3D04aimdK7DEVu76bk38jPmn63AtmGvCMh7tP-4kKOtfnUnEHsZkIxBmZZDPs8SkbYzQYg5ZrD1hmVfcda" +
            "srtt-4pN5UY3uXWOk7rdd0kJ7ZBUkk3rb-Me_99GHwzBv1_WJpcJ7Uy71sEsfwhOKqOV0XAx0sZDn7CFA7pxjCxdBGt9b-CXx6" +
            "FQejVTjIgji_IRanzqRrRVYdW4EHXPsC6Sw6kIHDU2jtjSa2u4LvTzUV9K0bPDL3PGeRrD4FLUh3STTYi16nZqIVqnWFV-7U_N" +
            "z2HFu_eBxPqOKyqIzDqpTmqYn232xQRsL0i8W6ikeZSQQhyxXEGPc7URJ0hMm7hKhM5-JoneRqE64UP3vm7YV7HF32x2Y4IdRe" +
            "Y0cd-mZZEGnCRYwMBNKbyOOp934j-_3ee-J3Oyg0CyG3ZE3B-XGFbQUJdHKpgo0VQ60UE1FvQeB6UAxJbddl2LvGWqKsF5_Meu" +
            "nObAwQf7OCCa5x8FwArMLpSP4HRWMu96Il1R5ZU1nRCZkh3XSWOO-JEHXb69uNiEXK4wbc9cBSm1-HF-3BaEZg_jSOiJyMXyvo" +
            "woAYQJSLjqkcuu3gCxB11G3wfBf0anKuEGn429G288LxvLnv-R-paxgWJmAot_V9qk7UOn1-2_ihH6EFQ4nxQXvZXYk711cizn" +
            "MvoaYjjRv8efkvMoiDcpjlxOStcZtc3zvbU5BGKnLDyfRt9S466o8w5SF9WRigsP6kMleCIdDhULPRdWJFvLdShQ355VKv5SsX" +
            "ERO8QkyQgANczDTmk09M5ojMUrSspy8LmGkHDnIUNVp3XhWMa9zvmyYZ_f3_zRRf0U3DH9bg4s4PTcenYkUNYRvquCa0Jwp5Px" +
            "AX9Ws1ok-bvJlSMHcCIaQcblgUFoeHg6EGu5lCvgmM7Z4btFJzZwwZ0qsxrlzl3ZYPvltXET6j5_kZwQ8m_9JGYAVF38I8bInu" +
            "2Bg-wozbUZQ66U-E1N3GCUOzGXTm-cO118krVnhOuZKFE4lv_5-2ouwWu21hXySKHX7mvUYWgBcqXVw4gsAAQIDBAUGBwgJCgu" +
            "b5c6pHIXcrltwIERiA5v1JGWsAM3vREQ9Nqir-zRjdzQz7IE";
        Assert.Equal("interoperability ✓", cipher.Decrypt(payload, context));
    }
}
