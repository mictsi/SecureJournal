using SecureJournal.Core.Domain;
using SecureJournal.Core.Security;

namespace SecureJournal.Web.Services;

public sealed class JournalEntryRecordFactory : IJournalEntryRecordFactory
{
    private readonly IChecksumService _checksum;
    private readonly IJournalFieldEncryptor _encryptor;

    public JournalEntryRecordFactory(IChecksumService checksum, IJournalFieldEncryptor encryptor)
    {
        _checksum = checksum;
        _encryptor = encryptor;
    }

    public JournalEntryRecord Create(
        Guid projectId,
        Guid createdByUserId,
        string createdByUsername,
        DateTime createdAtUtc,
        string subject,
        string description,
        string notes,
        string result)
    {
        var recordId = Guid.NewGuid();
        return new JournalEntryRecord
        {
            RecordId = recordId,
            ProjectId = projectId,
            CreatedAtUtc = createdAtUtc,
            CreatedByUserId = createdByUserId,
            CreatedByUsername = createdByUsername,
            SubjectCiphertext = _encryptor.Encrypt(subject, new(projectId, recordId, JournalField.Subject)),
            DescriptionCiphertext = _encryptor.Encrypt(description, new(projectId, recordId, JournalField.Description)),
            NotesCiphertext = _encryptor.Encrypt(notes, new(projectId, recordId, JournalField.Notes)),
            ResultCiphertext = _encryptor.Encrypt(result, new(projectId, recordId, JournalField.Result)),
            SubjectChecksum = _checksum.ComputeHex(subject),
            DescriptionChecksum = _checksum.ComputeHex(description),
            NotesChecksum = _checksum.ComputeHex(notes),
            ResultChecksum = _checksum.ComputeHex(result),
            FullRecordChecksum = _checksum.ComputeHex(BuildFullRecordChecksumMaterial(
                projectId,
                createdByUserId,
                createdAtUtc,
                subject,
                description,
                notes,
                result))
        };
    }

    private static string BuildFullRecordChecksumMaterial(
        Guid projectId,
        Guid createdByUserId,
        DateTime createdAtUtc,
        string subject,
        string description,
        string notes,
        string result)
        => string.Join('\u001F', new[]
        {
            projectId.ToString("D"),
            createdByUserId.ToString("D"),
            createdAtUtc.ToUniversalTime().ToString("O"),
            subject,
            description,
            notes,
            result
        });
}
