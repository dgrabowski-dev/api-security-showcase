using System.Net;
using System.Net.Http.Json;

namespace Notes.Tests;

public sealed class GatewayTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_token_endpoint_is_rate_limited_per_client_ip()
    {
        await using var stack = new Deployment(tokenRequestsPerMinute: 3);

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++)
        {
            using var response = await stack.RequestTokenAsync("editor-service", secret: "guessing-" + i);
            statuses.Add(response.StatusCode);
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                Assert.True(response.Headers.RetryAfter?.Delta > TimeSpan.Zero, "429 should say when to retry");
            }
        }

        Assert.Equal(3, statuses.Count(s => s != HttpStatusCode.TooManyRequests));
        Assert.Equal(2, statuses.Count(s => s == HttpStatusCode.TooManyRequests));
    }

    [Fact]
    public async Task Each_caller_has_its_own_api_allowance()
    {
        await using var stack = new Deployment(apiBurst: 2);
        using var noisy = await stack.GatewayAsAsync("reporting-service");
        using var quiet = await stack.GatewayAsAsync("editor-service");

        var noisyStatuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            noisyStatuses.Add((await noisy.GetAsync("/api/notes", Ct)).StatusCode);
        }

        Assert.Contains(HttpStatusCode.TooManyRequests, noisyStatuses);
        Assert.Equal(HttpStatusCode.OK, (await quiet.GetAsync("/api/notes", Ct)).StatusCode);
    }

    [Fact]
    public async Task Responses_carry_security_headers_and_no_server_banner()
    {
        await using var stack = new Deployment();
        using var client = stack.Gateway();

        using var response = await client.GetAsync("/api/notes", Ct);

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("Server"));
    }

    [Fact]
    public async Task Oversized_bodies_are_refused_at_the_edge()
    {
        await using var stack = new Deployment(maxBodyBytes: 2_048);
        using var editor = await stack.GatewayAsAsync("editor-service");

        using var content = new StringContent($$"""{"title":"big","body":"{{new string('x', 5_000)}}"}""", System.Text.Encoding.UTF8, "application/json");
        var response = await editor.PostAsync("/api/notes", content, Ct);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    [Fact]
    public async Task Only_the_routes_in_the_gateway_config_are_reachable()
    {
        await using var stack = new Deployment();
        using var client = stack.Gateway();

        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await client.GetAsync("/connect/token", Ct)).StatusCode); // token route is POST only
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/connect/authorize", Ct)).StatusCode); // no interactive flows exposed
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/notes", Ct)).StatusCode); // the API is only under /api
    }
}
