using Microsoft.AspNetCore.Http.Features;
using Notes.Gateway;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOptions<GatewayOptions>()
    .Bind(builder.Configuration.GetSection(GatewayOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

var gateway = builder.Configuration.GetSection(GatewayOptions.Section).Get<GatewayOptions>() ?? new GatewayOptions();

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = gateway.MaxRequestBodyBytes;
    kestrel.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
});

builder.Services.AddRateLimiter(options => RateLimiting.Configure(options, gateway));
builder.Services.AddReverseProxy().LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

var app = builder.Build();

if (!app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing"))
{
    app.UseHsts();
}

app.UseSecurityHeaders();

// Refuse oversized bodies before they reach a service. Declared lengths are checked here; chunked bodies are capped
// by Kestrel's MaxRequestBodySize above (which is also what this feature sets per request).
app.Use(async (context, next) =>
{
    if (context.Request.ContentLength > gateway.MaxRequestBodyBytes)
    {
        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
        return;
    }

    if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
    {
        limit.MaxRequestBodySize = gateway.MaxRequestBodyBytes;
    }

    await next();
});
app.UseRateLimiter();
app.MapGet("/health", () => Results.Ok("Healthy"));
app.MapReverseProxy();

await app.RunAsync();
