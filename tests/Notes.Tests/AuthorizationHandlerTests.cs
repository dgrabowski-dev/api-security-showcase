using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Notes.Api;

namespace Notes.Tests;

public sealed class AuthorizationHandlerTests
{
    private static readonly Note EditorsNote = new(Guid.NewGuid(), "editor-service", "t", "b", DateTimeOffset.UnixEpoch);

    [Theory]
    [InlineData("notes.read notes.write", true)] // RFC 9068: one space-separated claim
    [InlineData("notes.read", false)]
    [InlineData("notes.writer", false)] // no prefix matching
    [InlineData("NOTES.WRITE", false)] // scopes are case-sensitive
    public async Task Scope_requirement_matches_whole_scopes_exactly(string scope, bool allowed)
    {
        Assert.Equal(allowed, await Succeeds(new ScopeHandler(), new ScopeRequirement("notes.write"), User(("scope", scope)), resource: null));
    }

    [Fact]
    public async Task Scope_requirement_accepts_one_claim_per_scope()
    {
        Assert.True(await Succeeds(new ScopeHandler(), new ScopeRequirement("notes.write"), User(("scope", "notes.read"), ("scope", "notes.write")), resource: null));
    }

    [Theory]
    [InlineData("editor-service", "notes.write", true)]
    [InlineData("partner-service", "notes.write", false)]
    [InlineData("admin-console", "notes.read notes.admin", true)]
    public async Task Owner_requirement_allows_the_owner_or_an_admin(string subject, string scope, bool allowed)
    {
        Assert.Equal(allowed, await Succeeds(new OwnerHandler(), new OwnerRequirement(), User(("sub", subject), ("scope", scope)), EditorsNote));
    }

    private static ClaimsPrincipal User(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(c => new Claim(c.Type, c.Value)), "Bearer"));

    private static async Task<bool> Succeeds(IAuthorizationHandler handler, IAuthorizationRequirement requirement, ClaimsPrincipal user, object? resource)
    {
        var context = new AuthorizationHandlerContext([requirement], user, resource);
        await handler.HandleAsync(context);
        return context.HasSucceeded;
    }
}
