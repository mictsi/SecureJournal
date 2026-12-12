namespace SecureJournal.Core.Security;

// These numbers are authenticated in v2. Never renumber or reuse them.
public enum JournalField : byte
{
    Subject = 1,
    Description = 2,
    Notes = 3,
    Result = 4,
    FileName = 5,
    FileContent = 6
}

// Project and entry IDs for journal text, entry and attachment IDs for files.
public readonly record struct JournalFieldContext(Guid ParentId, Guid RecordId, JournalField Field);

public interface IJournalFieldEncryptor
{
    string Encrypt(string plaintext, JournalFieldContext context);
    string Decrypt(string ciphertext, JournalFieldContext context);
}

public interface IAuditFieldEncryptor
{
    string Encrypt(string plaintext);
    string Decrypt(string ciphertext);
}
