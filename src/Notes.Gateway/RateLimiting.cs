using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace Notes.Gateway;

public static class RateLimiting
{
    public const string TokenPolicy = "token-endpoint";
    public const string ApiPolicy = "api";

    public static void Configure(RateLimiterOptions options, GatewayOptions gateway)
    {
        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        options.OnRejected = (context, _) =>
        {
            if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
            {
                context.HttpContext.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            return ValueTask.CompletedTask;
        };

        // Per client IP: the caller is not authenticated yet when it asks for a token.
        options.AddPolicy(TokenPolicy, http => RateLimitPartition.GetFixedWindowLimiter(
            ClientIp(http),
            _ => new FixedWindowRateLimiterOptions { PermitLimit = gateway.TokenRequestsPerMinute, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));

        // Per caller: the bearer token identifies it, so one noisy client cannot use up a shared IP's allowance.
        // The gateway does not validate the token (the API does); a forged token only gets its own bucket.
        options.AddPolicy(ApiPolicy, http => RateLimitPartition.GetTokenBucketLimiter(
            CallerKey(http),
            _ => new TokenBucketRateLimiterOptions
            {
                TokenLimit = gateway.ApiBurst,
                TokensPerPeriod = gateway.ApiRequestsPerSecond,
                ReplenishmentPeriod = TimeSpan.FromSeconds(1),
                QueueLimit = 0,
                AutoReplenishment = true,
            }));
    }

    private static string ClientIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static string CallerKey(HttpContext http) =>
        http.Request.Headers.Authorization.ToString() is { Length: > 0 } authorization
            ? "token:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(authorization)))[..16]
            : "ip:" + ClientIp(http);
}
