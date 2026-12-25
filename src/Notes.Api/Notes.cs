using System.Collections.Concurrent;
using System.ComponentModel.DataAnnotations;

namespace Notes.Api;

public sealed record Note(Guid Id, string OwnerId, string Title, string Body, DateTimeOffset UpdatedAt);

public sealed record NoteInput(
    [property: Required, StringLength(200, MinimumLength = 1)] string Title,
    [property: Required, StringLength(10_000)] string Body);

/// <summary>In-memory storage: persistence is not what this project demonstrates (see README, known limitations).</summary>
public sealed class NoteStore
{
    private readonly ConcurrentDictionary<Guid, Note> notes = new();

    public IReadOnlyList<Note> All() => notes.Values.OrderBy(n => n.UpdatedAt).ToList();

    public Note? Find(Guid id) => notes.GetValueOrDefault(id);

    public Note Save(Note note) => notes[note.Id] = note;

    public bool Delete(Guid id) => notes.TryRemove(id, out _);
}
