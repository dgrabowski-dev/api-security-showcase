using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Notes.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOptions<IdentityOptions>()
    .Bind(builder.Configuration.GetSection(IdentityOptions.Section))
    .ValidateDataAnnotations()
    .Validate(o => o.Clients.All(c => c.Scopes.All(s => NoteScopes.All.Contains(s))), "A client asks for an unknown scope.")
    .ValidateOnStart();

builder.Services.AddDbContext<DbContext>(options =>
{
    options.UseSqlite(builder.Configuration.GetConnectionString("Identity") ?? "Data Source=identity.db");
    options.UseOpenIddict();
});

builder.Services.AddOpenIddict()
    .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<DbContext>())
    .AddServer(options =>
    {
        options.SetTokenEndpointUris("connect/token");
        options.AllowClientCredentialsFlow();
        options.RegisterScopes(NoteScopes.All);
        options.SetAccessTokenLifetime(TimeSpan.FromMinutes(builder.Configuration.GetValue("Identity:AccessTokenMinutes", 15)));
        options.SetIssuer(new Uri(builder.Configuration["Identity:Issuer"] ?? "https://localhost/"));

        // Signed JWT access tokens that any standard JwtBearer resource server can validate from the JWKS document.
        // Ephemeral keys are regenerated on restart, which suits a demo; production loads a certificate from a key vault.
        options.AddEphemeralEncryptionKey().AddEphemeralSigningKey();
        options.DisableAccessTokenEncryption();

        var aspNetCore = options.UseAspNetCore().EnableTokenEndpointPassthrough();
        if (builder.Environment.IsDevelopment() || builder.Environment.IsEnvironment("Testing"))
        {
            aspNetCore.DisableTransportSecurityRequirement(); // HTTPS is terminated at the gateway in this demo
        }
    });

builder.Services.AddHostedService<ClientSeeder>();

var app = builder.Build();

app.MapPost("/connect/token", async (HttpContext context, IOpenIddictApplicationManager applications, IOpenIddictScopeManager scopes) =>
{
    var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Not an OpenID Connect request.");
    if (!request.IsClientCredentialsGrantType())
    {
        return Results.Forbid(authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }

    // OpenIddict has already authenticated the client and checked it may use every requested scope.
    var client = await applications.FindByClientIdAsync(request.ClientId!) ?? throw new InvalidOperationException("Unknown client.");
    var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
    identity.SetClaim(Claims.Subject, await applications.GetClientIdAsync(client));
    identity.SetClaim(Claims.Name, await applications.GetDisplayNameAsync(client));
    identity.SetScopes(request.GetScopes());
    var resources = new List<string>();
    await foreach (var resource in scopes.ListResourcesAsync(identity.GetScopes()))
    {
        resources.Add(resource); // the audiences tied to the granted scopes ("notes-api")
    }

    identity.SetResources(resources);
    identity.SetDestinations(_ => [Destinations.AccessToken]);

    return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
});

app.MapGet("/health", () => Results.Ok("Healthy"));

await app.RunAsync();

