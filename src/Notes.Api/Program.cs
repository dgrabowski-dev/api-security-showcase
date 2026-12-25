using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using Notes.Api;

var builder = WebApplication.CreateBuilder(args);

var issuer = builder.Configuration["Auth:Issuer"] ?? throw new InvalidOperationException("Auth:Issuer is not configured.");

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = issuer;
        if (builder.Configuration["Auth:MetadataAddress"] is { Length: > 0 } metadata)
        {
            options.MetadataAddress = metadata; // inside a container network the public issuer URL is not reachable
        }

        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment() && !builder.Environment.IsEnvironment("Testing");
        options.MapInboundClaims = false; // keep "sub" and "scope" as issued
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidAudience = "notes-api",
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256], // never "none", never HMAC with a public key
            ValidTypes = ["at+jwt"], // an access token, not an ID token replayed as one (RFC 9068)
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    });

builder.Services.AddAuthorization(Policies.Add);
builder.Services.AddSingleton<IAuthorizationHandler, ScopeHandler>();
builder.Services.AddSingleton<IAuthorizationHandler, OwnerHandler>();
builder.Services.AddSingleton<NoteStore>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi();

var app = builder.Build();

app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseAuthentication();
app.UseAuthorization();

app.MapOpenApi().AllowAnonymous();
app.MapGet("/health", () => Results.Ok("Healthy")).AllowAnonymous();

var notes = app.MapGroup("/notes");

notes.MapGet("/", (HttpContext http, NoteStore store) =>
{
    // Admins see every note; everyone else only their own.
    var isAdmin = Policies.ScopesOf(http.User).Contains(Policies.AdminScope);
    var subject = Policies.SubjectOf(http.User);
    return Results.Ok(store.All().Where(n => isAdmin || n.OwnerId == subject));
}).RequireAuthorization(Policies.Read);

notes.MapGet("/{id:guid}", async (Guid id, HttpContext http, NoteStore store, IAuthorizationService authorization) =>
    store.Find(id) is { } note && (await authorization.AuthorizeAsync(http.User, note, Policies.Owner)).Succeeded
        ? Results.Ok(note)
        : Results.NotFound()).RequireAuthorization(Policies.Read);

notes.MapPost("/", (NoteInput input, HttpContext http, NoteStore store, TimeProvider clock) =>
{
    if (Invalid(input) is { } problem)
    {
        return problem;
    }

    var note = store.Save(new Note(Guid.CreateVersion7(), Policies.SubjectOf(http.User)!, input.Title, input.Body, clock.GetUtcNow()));
    return Results.Created($"/notes/{note.Id}", note);
}).RequireAuthorization(Policies.Write);

notes.MapPut("/{id:guid}", async (Guid id, NoteInput input, HttpContext http, NoteStore store, IAuthorizationService authorization, TimeProvider clock) =>
{
    if (Invalid(input) is { } problem)
    {
        return problem;
    }

    if (store.Find(id) is not { } note)
    {
        return Results.NotFound();
    }

    // Write scope says "may write notes"; ownership says "may write this note". Both are needed.
    if (!(await authorization.AuthorizeAsync(http.User, note, Policies.Owner)).Succeeded)
    {
        return Results.Forbid();
    }

    return Results.Ok(store.Save(note with { Title = input.Title, Body = input.Body, UpdatedAt = clock.GetUtcNow() }));
}).RequireAuthorization(Policies.Write);

notes.MapDelete("/{id:guid}", async (Guid id, HttpContext http, NoteStore store, IAuthorizationService authorization) =>
{
    if (store.Find(id) is not { } note)
    {
        return Results.NotFound();
    }

    if (!(await authorization.AuthorizeAsync(http.User, note, Policies.Owner)).Succeeded)
    {
        return Results.Forbid();
    }

    store.Delete(id);
    return Results.NoContent();
}).RequireAuthorization(Policies.Write);

await app.RunAsync();

static IResult? Invalid(object input)
{
    var results = new List<ValidationResult>();
    return Validator.TryValidateObject(input, new ValidationContext(input), results, validateAllProperties: true)
        ? null
        : Results.ValidationProblem(results.GroupBy(r => r.MemberNames.FirstOrDefault() ?? "").ToDictionary(g => g.Key, g => g.Select(r => r.ErrorMessage ?? "Invalid.").ToArray()));
}

