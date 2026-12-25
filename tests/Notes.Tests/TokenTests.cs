using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace Notes.Tests;

public sealed class TokenTests : IAsyncLifetime
{
    private readonly Deployment stack = new();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public ValueTask DisposeAsync() => stack.DisposeAsync();

    [Fact]
    public async Task A_client_gets_a_short_lived_access_token_for_its_scopes()
    {
        using var response = await stack.RequestTokenAsync("reporting-service");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.InRange(body.GetProperty("expires_in").GetInt32(), 60, 15 * 60);

        var (header, payload) = Decode(body.GetProperty("access_token").GetString()!);
        Assert.Equal("at+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal(Deployment.Issuer, payload.GetProperty("iss").GetString());
        Assert.Equal("notes-api", payload.GetProperty("aud").GetString());
        Assert.Equal("reporting-service", payload.GetProperty("sub").GetString());
        Assert.Equal("notes.read", payload.GetProperty("scope").GetString());
    }

    [Fact]
    public async Task A_client_cannot_ask_for_a_scope_it_was_not_granted()
    {
        using var response = await stack.RequestTokenAsync("reporting-service", scope: "notes.read notes.write");

        var error = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", error.GetProperty("error").GetString()); // OpenIddict's code for a scope the client lacks permission for
        Assert.Contains("scope", error.GetProperty("error_description").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_wrong_secret_gets_no_token()
    {
        using var response = await stack.RequestTokenAsync("editor-service", secret: "not-the-secret");

        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("invalid_client", (await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Token_responses_are_never_cached()
    {
        using var response = await stack.RequestTokenAsync("reporting-service");

        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.Ordinal);
    }

    internal static (JsonElement Header, JsonElement Payload) Decode(string jwt)
    {
        var parts = jwt.Split('.');
        return (Part(parts[0]), Part(parts[1]));

        static JsonElement Part(string segment) =>
            JsonDocument.Parse(Convert.FromBase64String(segment.Replace('-', '+').Replace('_', '/').PadRight(segment.Length + ((4 - (segment.Length % 4)) % 4), '='))).RootElement;
    }

    internal static string Encode(object value) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
