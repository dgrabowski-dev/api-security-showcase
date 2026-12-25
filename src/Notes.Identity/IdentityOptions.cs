using System.ComponentModel.DataAnnotations;

namespace Notes.Identity;

/// <summary>The machine clients allowed to ask for tokens. Secrets come from user-secrets or the environment, never appsettings.json.</summary>
public sealed class IdentityOptions
{
    public const string Section = "Identity";

    [Required]
    public string Issuer { get; set; } = "";

    [Required, MinLength(1)]
    public List<ClientOptions> Clients { get; set; } = [];

    [Range(1, 60)]
    public int AccessTokenMinutes { get; set; } = 15;
}

public sealed class ClientOptions
{
    [Required, RegularExpression("^[a-z0-9-]{3,50}$")]
    public string ClientId { get; set; } = "";

    [Required, MinLength(32)]
    public string Secret { get; set; } = "";

    [Required, MinLength(1)]
    public List<string> Scopes { get; set; } = [];
}

public static class NoteScopes
{
    public const string Read = "notes.read";
    public const string Write = "notes.write";
    public const string Admin = "notes.admin";
    public const string Audience = "notes-api";

    public static readonly string[] All = [Read, Write, Admin];
}
