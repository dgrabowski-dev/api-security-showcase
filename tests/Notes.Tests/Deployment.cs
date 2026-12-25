using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Yarp.ReverseProxy.Forwarder;

namespace Notes.Tests;

/// <summary>
/// Identity, API and gateway running together in memory, wired the way docker-compose wires them:
/// clients talk only to the gateway; the API fetches signing keys from the identity server.
/// </summary>
public sealed class Deployment : IAsyncDisposable
{
    public const string Issuer = "http://gateway.test/";

    public static readonly Dictionary<string, (string Secret, string Scopes)> Clients = new()
    {
        ["reporting-service"] = ("reporting-secret-0123456789abcdefghijklmnop", "notes.read"),
        ["editor-service"] = ("editor-secret-0123456789abcdefghijklmnopqrst", "notes.read notes.write"),
        ["partner-service"] = ("partner-secret-0123456789abcdefghijklmnopqr", "notes.read notes.write"),
        ["admin-console"] = ("admin-secret-0123456789abcdefghijklmnopqrstu", "notes.read notes.write notes.admin"),
    };

    private readonly string database = Path.Combine(Path.GetTempPath(), $"notes-identity-{Guid.NewGuid():N}.db");
    private readonly WebApplicationFactory<Identity.IdentityOptions> identity;
    private readonly WebApplicationFactory<Api.NoteStore> api;
    private readonly WebApplicationFactory<Gateway.GatewayOptions> gateway;

    public Deployment(int tokenRequestsPerMinute = 1_000, int apiBurst = 1_000, long maxBodyBytes = 64 * 1024)
    {
        identity = new WebApplicationFactory<Identity.IdentityOptions>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Testing");
            b.UseSetting("ConnectionStrings:Identity", $"Data Source={database}");
            b.UseSetting("Identity:Issuer", Issuer);
            var i = 0;
            foreach (var (id, (secret, scopes)) in Clients)
            {
                b.UseSetting($"Identity:Clients:{i}:ClientId", id);
                b.UseSetting($"Identity:Clients:{i}:Secret", secret);
                var j = 0;
                foreach (var scope in scopes.Split(' '))
                {
                    b.UseSetting($"Identity:Clients:{i}:Scopes:{j++}", scope);
                }

                i++;
            }
        });

        api = new WebApplicationFactory<Api.NoteStore>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Testing");
            b.UseSetting("Auth:Issuer", Issuer);
            b.ConfigureTestServices(services => services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
                o.BackchannelHttpHandler = identity.Server.CreateHandler())); // discovery + JWKS from the identity server; Configure, not PostConfigure, so it is set before JwtBearer builds its ConfigurationManager
        });

        gateway = new WebApplicationFactory<Gateway.GatewayOptions>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Testing");
            b.UseSetting("Gateway:TokenRequestsPerMinute", tokenRequestsPerMinute.ToString(System.Globalization.CultureInfo.InvariantCulture));
            b.UseSetting("Gateway:ApiBurst", apiBurst.ToString(System.Globalization.CultureInfo.InvariantCulture));
            b.UseSetting("Gateway:ApiRequestsPerSecond", "1");
            b.UseSetting("Gateway:MaxRequestBodyBytes", maxBodyBytes.ToString(System.Globalization.CultureInfo.InvariantCulture));
            b.UseSetting("ReverseProxy:Clusters:identity:Destinations:primary:Address", "http://identity.test/");
            b.UseSetting("ReverseProxy:Clusters:api:Destinations:primary:Address", "http://api.test/");
            b.ConfigureTestServices(services => services.AddSingleton<IForwarderHttpClientFactory>(
                new InMemoryForwarder(new Dictionary<string, HttpMessageHandler>
                {
                    ["identity.test"] = identity.Server.CreateHandler(),
                    ["api.test"] = api.Server.CreateHandler(),
                })));
        });
    }

    public HttpClient Gateway() => gateway.CreateClient();

    public HttpClient ApiDirect() => api.CreateClient();

    public async Task<HttpResponseMessage> RequestTokenAsync(string clientId, string? secret = null, string? scope = null)
    {
        using var client = Gateway();
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret ?? Clients[clientId].Secret,
            ["scope"] = scope ?? Clients[clientId].Scopes,
        };
        return await client.PostAsync("/connect/token", new FormUrlEncodedContent(form));
    }

    public async Task<string> TokenAsync(string clientId, string? scope = null)
    {
        using var response = await RequestTokenAsync(clientId, scope: scope);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    public async Task<HttpClient> GatewayAsAsync(string clientId, string? scope = null)
    {
        var client = Gateway();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(clientId, scope));
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await gateway.DisposeAsync();
        await api.DisposeAsync();
        await identity.DisposeAsync();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        File.Delete(database);
    }

    /// <summary>Sends YARP's outgoing requests to the in-memory test server for the destination's host.</summary>
    private sealed class InMemoryForwarder(Dictionary<string, HttpMessageHandler> handlers) : IForwarderHttpClientFactory
    {
        public HttpMessageInvoker CreateClient(ForwarderHttpClientContext context) => new(new Router(handlers), disposeHandler: false);

        private sealed class Router(Dictionary<string, HttpMessageHandler> handlers) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                new HttpMessageInvoker(handlers[request.RequestUri!.Host], disposeHandler: false).SendAsync(request, cancellationToken);
        }
    }
}
