namespace SqlTunnel.Core.Configuration.ImportExport;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public enum ProfileChangeKind
{
    Added,
    Updated,
    Unchanged
}

public sealed record ProfileDiffEntry(
    string ProfileId,
    ProfileChangeKind ChangeKind,
    ProfileConfig? Current,
    ProfileConfig Incoming,
    IReadOnlyList<string> ChangedFields);

public sealed record MappingDiffEntry(
    string MappingId,
    ProfileChangeKind ChangeKind,
    MappingConfig? Current,
    MappingConfig Incoming,
    IReadOnlyList<string> ChangedFields);

public sealed record ImportConflict(
    string Field,
    string Code,
    string Message);

public sealed record ImportPreview(
    bool Valid,
    IReadOnlyList<FieldValidationError> FieldErrors,
    ClientConfig? Candidate,
    IReadOnlyList<ProfileDiffEntry> Profiles,
    IReadOnlyList<MappingDiffEntry> Mappings,
    IReadOnlyList<string> AddedProfileIds,
    IReadOnlyList<string> UpdatedProfileIds,
    IReadOnlyList<string> UnchangedProfileIds,
    IReadOnlyList<string> AddedMappingIds,
    IReadOnlyList<string> UpdatedMappingIds,
    IReadOnlyList<string> UnchangedMappingIds,
    IReadOnlyList<ImportConflict> Conflicts,
    IReadOnlyList<string> Warnings)
{
    public ImportPreviewResult ToContractResult() =>
        new(Valid, FieldErrors, Valid ? Candidate : null);
}
