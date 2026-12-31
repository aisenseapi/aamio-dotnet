namespace Aamio;

/// <summary>
/// Where this client points unless told otherwise, all in one place. Read
/// <c>Hosts.DefaultHost + "/llms.txt"</c> before changing them: moves, reserve
/// hosts and what to do while the service is down are announced there, for
/// every aamio service. Change them here to move every default at once, or
/// point one client elsewhere with <c>new Client(host, keys)</c> and
/// <c>new Board(client, host)</c>. No other line of code names a host, except
/// in Guide.cs, which checks the guide at aamio.at wherever the client points.
/// The prefixes in the signing strings, aamio-v1 and the rest, are protocol and
/// not place, so they stay, or this client stops understanding the others.
/// </summary>
public static class Hosts
{
    /// <summary>The public aamio instance.</summary>
    public static readonly string DefaultHost = "https://aamio.at";

    /// <summary>The public board.</summary>
    public static readonly string DefaultBoard = "https://board.aamio.at";
}
