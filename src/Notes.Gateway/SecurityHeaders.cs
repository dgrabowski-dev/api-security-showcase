namespace Notes.Gateway;

/// <summary>Headers every response gets at the edge, so no individual service can forget them.</summary>
public static class SecurityHeaders
{
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app) => app.Use(async (context, next) =>
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";
            headers.CacheControl = context.Request.Path.StartsWithSegments("/connect") ? "no-store" : headers.CacheControl;
            headers.Remove("X-Powered-By");
            headers.Remove("Server");
            return Task.CompletedTask;
        });

        await next();
    });
}
