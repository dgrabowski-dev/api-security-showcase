using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

namespace Notes.Api;

public static class Policies
{
    public const string Read = "notes:read";
    public const string Write = "notes:write";
    public const string Owner = "notes:owner";

    public const string ReadScope = "notes.read";
    public const string WriteScope = "notes.write";
    public const string AdminScope = "notes.admin";

    public static void Add(AuthorizationOptions options)
    {
        // Deny by default: an endpoint someone forgets to annotate still needs an authenticated caller.
        options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        options.AddPolicy(Read, p => p.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement(ReadScope)));
        options.AddPolicy(Write, p => p.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement(WriteScope)));
        options.AddPolicy(Owner, p => p.RequireAuthenticatedUser().AddRequirements(new OwnerRequirement()));
    }

    /// <summary>The token's scopes. RFC 9068 puts them in one space-separated "scope" claim; some issuers send one claim per scope.</summary>
    public static IEnumerable<string> ScopesOf(ClaimsPrincipal user) =>
        user.FindAll("scope").SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));

    public static string? SubjectOf(ClaimsPrincipal user) => user.FindFirstValue("sub");
}

public sealed record ScopeRequirement(string Scope) : IAuthorizationRequirement;

public sealed class ScopeHandler : AuthorizationHandler<ScopeRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, ScopeRequirement requirement)
    {
        if (Policies.ScopesOf(context.User).Contains(requirement.Scope, StringComparer.Ordinal))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>Resource-based: only the note's owner may change it, unless the caller holds notes.admin.</summary>
public sealed record OwnerRequirement : IAuthorizationRequirement;

public sealed class OwnerHandler : AuthorizationHandler<OwnerRequirement, Note>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, OwnerRequirement requirement, Note resource)
    {
        if (Policies.SubjectOf(context.User) == resource.OwnerId || Policies.ScopesOf(context.User).Contains(Policies.AdminScope, StringComparer.Ordinal))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
