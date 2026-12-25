using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Notes.Tests;

public sealed class ApiAuthorizationTests : IAsyncLifetime
{
    private readonly Deployment stack = new();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public ValueTask DisposeAsync() => stack.DisposeAsync();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task No_token_is_401()
    {
        using var client = stack.Gateway();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/notes", Ct)).StatusCode);
    }

    [Fact]
    public async Task Read_scope_cannot_write()
    {
        using var reporting = await stack.GatewayAsAsync("reporting-service");

        var response = await reporting.PostAsJsonAsync("/api/notes", new { title = "x", body = "y" }, Ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Write_scope_is_not_enough_to_change_someone_elses_note()
    {
        using var editor = await stack.GatewayAsAsync("editor-service");
        using var partner = await stack.GatewayAsAsync("partner-service");
        var note = await CreateAsync(editor, "Editor's note");

        Assert.Equal(HttpStatusCode.Forbidden, (await partner.PutAsJsonAsync($"/api/notes/{note}", new { title = "Mine now", body = "Overwritten" }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await partner.DeleteAsync($"/api/notes/{note}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await partner.GetAsync($"/api/notes/{note}", Ct)).StatusCode);
        Assert.Empty((await partner.GetFromJsonAsync<JsonElement[]>("/api/notes", Ct))!);
    }

    [Fact]
    public async Task The_owner_can_change_their_note_and_an_admin_can_change_anyones()
    {
        using var editor = await stack.GatewayAsAsync("editor-service");
        using var admin = await stack.GatewayAsAsync("admin-console");
        var note = await CreateAsync(editor, "Draft");

        Assert.Equal(HttpStatusCode.OK, (await editor.PutAsJsonAsync($"/api/notes/{note}", new { title = "Final", body = "Done" }, Ct)).StatusCode);
        Assert.Single((await admin.GetFromJsonAsync<JsonElement[]>("/api/notes", Ct))!);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/notes/{note}", Ct)).StatusCode);
    }

    [Fact]
    public async Task A_token_with_a_changed_payload_is_rejected()
    {
        // Upgrade our own token to the admin scope by editing the payload, keeping the original signature.
        var token = await stack.TokenAsync("reporting-service");
        var parts = token.Split('.');
        var (_, payload) = TokenTests.Decode(token);
        var claims = JsonSerializer.Deserialize<Dictionary<string, object>>(payload.GetRawText())!;
        claims["scope"] = "notes.read notes.write notes.admin";
        var forged = $"{parts[0]}.{TokenTests.Encode(claims)}.{parts[2]}";

        Assert.Equal(HttpStatusCode.Unauthorized, await GetNotesWith(forged));
    }

    [Fact]
    public async Task An_unsigned_token_is_rejected()
    {
        var (_, payload) = TokenTests.Decode(await stack.TokenAsync("admin-console"));
        var unsigned = $"{TokenTests.Encode(new { alg = "none", typ = "at+jwt" })}.{TokenTests.Encode(JsonSerializer.Deserialize<Dictionary<string, object>>(payload.GetRawText())!)}.";

        Assert.Equal(HttpStatusCode.Unauthorized, await GetNotesWith(unsigned));
    }

    [Fact]
    public async Task Invalid_input_is_a_validation_problem()
    {
        using var editor = await stack.GatewayAsAsync("editor-service");

        var response = await editor.PostAsJsonAsync("/api/notes", new { title = "", body = "x" }, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Endpoints_without_an_explicit_policy_still_need_authentication()
    {
        using var client = stack.ApiDirect();

        // Unknown routes and the notes group both fall back to "authenticated user required".
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/notes", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health", Ct)).StatusCode);
    }

    private async Task<HttpStatusCode> GetNotesWith(string token)
    {
        using var client = stack.Gateway();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return (await client.GetAsync("/api/notes", Ct)).StatusCode;
    }

    private static async Task<Guid> CreateAsync(HttpClient client, string title)
    {
        var response = await client.PostAsJsonAsync("/api/notes", new { title, body = "…" }, Ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetGuid();
    }
}
