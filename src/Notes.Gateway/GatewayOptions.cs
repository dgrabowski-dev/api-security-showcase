using System.ComponentModel.DataAnnotations;

namespace Notes.Gateway;

public sealed class GatewayOptions
{
    public const string Section = "Gateway";

    /// <summary>Token requests per client IP per minute. Low, because the token endpoint is where secrets are guessed.</summary>
    [Range(1, 10_000)]
    public int TokenRequestsPerMinute { get; set; } = 10;

    /// <summary>API burst size per caller (token bucket).</summary>
    [Range(1, 100_000)]
    public int ApiBurst { get; set; } = 60;

    /// <summary>API requests per second per caller, sustained.</summary>
    [Range(1, 100_000)]
    public int ApiRequestsPerSecond { get; set; } = 10;

    [Range(1_024, 10_485_760)]
    public long MaxRequestBodyBytes { get; set; } = 64 * 1024;
}
