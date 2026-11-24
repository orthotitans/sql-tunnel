namespace SqlTunnel.Transport.Relay;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public interface IDnsResolver
{
    Task<IPAddress[]> ResolveAsync(string canonicalHost, CancellationToken cancellationToken);
}

public sealed class SystemDnsResolver : IDnsResolver
{
    public static SystemDnsResolver Instance { get; } = new();

    public Task<IPAddress[]> ResolveAsync(string canonicalHost, CancellationToken cancellationToken) =>
        Dns.GetHostAddressesAsync(canonicalHost, cancellationToken);
}

public readonly record struct CidrNetwork(IPAddress NetworkAddress, int PrefixLength)
{
    public static bool TryParse(string cidr, out CidrNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        int slashIndex = cidr.IndexOf('/', StringComparison.Ordinal);
        if (slashIndex <= 0 || slashIndex != cidr.LastIndexOf('/'))
        {
            return false;
        }

        ReadOnlySpan<char> ipSpan = cidr.AsSpan(0, slashIndex).Trim();
        ReadOnlySpan<char> prefixSpan = cidr.AsSpan(slashIndex + 1).Trim();

        if (!IPAddress.TryParse(ipSpan, out IPAddress? parsedIp))
        {
            return false;
        }

        if (parsedIp.IsIPv4MappedToIPv6)
        {
            return false;
        }

        if (!int.TryParse(prefixSpan, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int prefixLength))
        {
            return false;
        }

        int maxPrefix = parsedIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength <= 0 || prefixLength > maxPrefix)
        {
            // Reject 0/0, ::/0, and out-of-range prefixes.
            return false;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!parsedIp.TryWriteBytes(bytes, out int byteCount))
        {
            return false;
        }

        if (!HasZeroHostBits(bytes[..byteCount], prefixLength))
        {
            return false;
        }

        network = new CidrNetwork(parsedIp, prefixLength);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        IPAddress normalized = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (normalized.AddressFamily != NetworkAddress.AddressFamily)
        {
            return false;
        }

        Span<byte> netBytes = stackalloc byte[16];
        Span<byte> addrBytes = stackalloc byte[16];
        if (!NetworkAddress.TryWriteBytes(netBytes, out int netCount) ||
            !normalized.TryWriteBytes(addrBytes, out int addrCount) ||
            netCount != addrCount)
        {
            return false;
        }

        int fullBytes = PrefixLength / 8;
        int remainingBits = PrefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (netBytes[i] != addrBytes[i])
            {
                return false;
            }
        }

        if (remainingBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((netBytes[fullBytes] & mask) != (addrBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasZeroHostBits(ReadOnlySpan<byte> bytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        if (remainingBits > 0)
        {
            byte hostMask = (byte)(0xFF >> remainingBits);
            if ((bytes[fullBytes] & hostMask) != 0)
            {
                return false;
            }

            fullBytes++;
        }

        for (int i = fullBytes; i < bytes.Length; i++)
        {
            if (bytes[i] != 0)
            {
                return false;
            }
        }

        return true;
    }
}

public sealed record TargetDialOptions
{
    public bool AllowLoopbackTargets { get; init; }

    public TimeSpan DefaultConnectTimeout { get; init; } = TimeSpan.FromSeconds(Stg1Constants.DefaultTargetConnectSeconds);
}

public sealed record TargetPolicyCheckResult(
    bool Succeeded,
    IReadOnlyList<IPAddress> ValidatedAddresses,
    Stg1Status Status,
    Stg1Reason Reason,
    ErrorCode? ErrorCode,
    string Detail)
{
    public static TargetPolicyCheckResult Ok(IReadOnlyList<IPAddress> addresses) =>
        new(true, addresses, Stg1Status.Ok, Stg1Reason.Ok, null, "Target address policy validated.");

    public static TargetPolicyCheckResult Fail(Stg1Status status, Stg1Reason reason, ErrorCode errorCode, string detail) =>
        new(false, [], status, reason, errorCode, detail);
}

public sealed record TargetDialResult(
    bool Succeeded,
    Socket? Socket,
    IPEndPoint? RemoteEndPoint,
    Stg1Status Status,
    Stg1Reason Reason,
    ErrorCode? ErrorCode,
    string Detail)
{
    public static TargetDialResult Ok(Socket socket, IPEndPoint remoteEndPoint) =>
        new(true, socket, remoteEndPoint, Stg1Status.Ok, Stg1Reason.Ok, null, "Target TCP connection established.");

    public static TargetDialResult Fail(Stg1Status status, Stg1Reason reason, ErrorCode errorCode, string detail) =>
        new(false, null, null, status, reason, errorCode, detail);
}

public sealed class PolicyCheckedTargetDialer
{
    private const int MaxCachedCidrStrings = 4096;

    private readonly IDnsResolver _dnsResolver;
    private readonly TargetDialOptions _options;
    private readonly ConditionalWeakTable<IReadOnlyList<string>, CachedCidrList> _allowedCidrListCache = new();
    private readonly ConcurrentDictionary<string, CidrNetwork?> _parsedCidrCache = new(StringComparer.Ordinal);

    public PolicyCheckedTargetDialer(IDnsResolver? dnsResolver = null, TargetDialOptions? options = null)
    {
        _dnsResolver = dnsResolver ?? SystemDnsResolver.Instance;
        _options = options ?? new TargetDialOptions();
    }

    private sealed class CachedCidrList(string[] sourceStrings, CidrNetwork[]? networks)
    {
        public string[] SourceStrings { get; } = sourceStrings;

        public CidrNetwork[]? Networks { get; } = networks;

        public bool Matches(IReadOnlyList<string> candidate)
        {
            if (candidate.Count != SourceStrings.Length)
            {
                return false;
            }

            for (int i = 0; i < SourceStrings.Length; i++)
            {
                if (!string.Equals(candidate[i], SourceStrings[i], StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }
    }

    private CidrNetwork[]? GetOrParseAllowedCidrs(IReadOnlyList<string> allowedCidrs)
    {
        if (_allowedCidrListCache.TryGetValue(allowedCidrs, out CachedCidrList? cached) && cached.Matches(allowedCidrs))
        {
            return cached.Networks;
        }

        string[] snapshot = new string[allowedCidrs.Count];
        CidrNetwork[]? parsed = new CidrNetwork[allowedCidrs.Count];
        bool allValid = true;

        for (int i = 0; i < allowedCidrs.Count; i++)
        {
            string cidr = allowedCidrs[i];
            snapshot[i] = cidr;

            if (cidr is null)
            {
                allValid = false;
                continue;
            }

            if (!_parsedCidrCache.TryGetValue(cidr, out CidrNetwork? maybeNetwork))
            {
                maybeNetwork = CidrNetwork.TryParse(cidr, out CidrNetwork network) ? network : null;
                if (_parsedCidrCache.Count < MaxCachedCidrStrings)
                {
                    _parsedCidrCache.TryAdd(cidr, maybeNetwork);
                }
            }

            if (maybeNetwork is null)
            {
                allValid = false;
            }
            else
            {
                parsed[i] = maybeNetwork.Value;
            }
        }

        CidrNetwork[]? result = allValid ? parsed : null;
        _allowedCidrListCache.AddOrUpdate(allowedCidrs, new CachedCidrList(snapshot, result));
        return result;
    }

    public async Task<TargetPolicyCheckResult> ResolveAndValidateAsync(
        string host,
        IReadOnlyList<string> allowedCidrs,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return TargetPolicyCheckResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.DnsFailed,
                ErrorCode.DnsFailed,
                "Target host is empty.");
        }

        if (allowedCidrs is null || allowedCidrs.Count == 0)
        {
            return TargetPolicyCheckResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.TargetPolicyFailed,
                ErrorCode.TargetPolicyFailed,
                "Route has no allowed target CIDRs.");
        }

        CidrNetwork[]? parsedCidrs = GetOrParseAllowedCidrs(allowedCidrs);
        if (parsedCidrs is null)
        {
            return TargetPolicyCheckResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.TargetPolicyFailed,
                ErrorCode.TargetPolicyFailed,
                "Route contains an invalid or overly broad CIDR.");
        }

        string canonicalHost = host.Trim().ToLowerInvariant();
        if (canonicalHost.Contains("://", StringComparison.Ordinal) ||
            canonicalHost.Contains('*', StringComparison.Ordinal) ||
            canonicalHost.Contains('/', StringComparison.Ordinal) ||
            canonicalHost.Contains('@', StringComparison.Ordinal) ||
            canonicalHost.Any(char.IsWhiteSpace))
        {
            return TargetPolicyCheckResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.TargetPolicyFailed,
                ErrorCode.TargetPolicyFailed,
                "Target host format is not permitted.");
        }

        IPAddress[] candidates;
        if (IPAddress.TryParse(canonicalHost, out IPAddress? literalIp))
        {
            candidates = [literalIp];
        }
        else
        {
            try
            {
                candidates = await _dnsResolver.ResolveAsync(canonicalHost, cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException)
            {
                return TargetPolicyCheckResult.Fail(
                    Stg1Status.TargetError,
                    Stg1Reason.DnsFailed,
                    ErrorCode.DnsFailed,
                    "DNS resolution failed for target host.");
            }
        }

        if (candidates.Length == 0)
        {
            return TargetPolicyCheckResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.DnsFailed,
                ErrorCode.DnsFailed,
                "DNS resolution returned no addresses.");
        }

        var validated = new List<IPAddress>(candidates.Length);
        foreach (IPAddress candidate in candidates)
        {
            IPAddress normalized = candidate.IsIPv4MappedToIPv6 ? candidate.MapToIPv4() : candidate;
            if (!IsSafeAddress(normalized, _options.AllowLoopbackTargets))
            {
                return TargetPolicyCheckResult.Fail(
                    Stg1Status.TargetError,
                    Stg1Reason.TargetPolicyFailed,
                    ErrorCode.TargetPolicyFailed,
                    "Resolved target address violates address-class policy.");
            }

            bool matched = false;
            for (int i = 0; i < parsedCidrs.Length; i++)
            {
                if (parsedCidrs[i].Contains(normalized))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                return TargetPolicyCheckResult.Fail(
                    Stg1Status.TargetError,
                    Stg1Reason.TargetPolicyFailed,
                    ErrorCode.TargetPolicyFailed,
                    "Resolved target address is outside approved route CIDRs.");
            }

            if (!validated.Contains(normalized))
            {
                validated.Add(normalized);
            }
        }

        return TargetPolicyCheckResult.Ok(validated);
    }

    public Task<TargetDialResult> DialAsync(
        RouteTargetSnapshot target,
        LimitsConfig? limits = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        return DialAsync(target.Host, target.Port, target.AllowedCidrs, limits, cancellationToken);
    }

    public async Task<TargetDialResult> DialAsync(
        string host,
        int port,
        IReadOnlyList<string> allowedCidrs,
        LimitsConfig? limits = null,
        CancellationToken cancellationToken = default)
    {
        TimeSpan connectTimeout = limits is not null
            ? TimeSpan.FromSeconds(limits.TargetConnectSeconds)
            : _options.DefaultConnectTimeout;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (connectTimeout > TimeSpan.Zero && connectTimeout != Timeout.InfiniteTimeSpan)
        {
            timeoutCts.CancelAfter(connectTimeout);
        }

        TargetPolicyCheckResult check;
        try
        {
            check = await ResolveAndValidateAsync(host, allowedCidrs, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            return TargetDialResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.TargetTimeout,
                ErrorCode.TargetTimeout,
                "Target DNS resolution timed out.");
        }

        if (!check.Succeeded)
        {
            return TargetDialResult.Fail(
                check.Status,
                check.Reason,
                check.ErrorCode ?? ErrorCode.TargetPolicyFailed,
                check.Detail);
        }

        return await ConnectValidatedAsync(check.ValidatedAddresses, port, limits, timeoutCts.Token, cancellationToken)
            .ConfigureAwait(false);
    }

    public static async Task<TargetDialResult> ConnectValidatedAsync(
        IReadOnlyList<IPAddress> validatedAddresses,
        int port,
        LimitsConfig? limits,
        CancellationToken connectToken,
        CancellationToken outerToken)
    {
        ArgumentNullException.ThrowIfNull(validatedAddresses);

        if (validatedAddresses.Count == 0)
        {
            return TargetDialResult.Fail(
                Stg1Status.TargetError,
                Stg1Reason.TargetUnavailable,
                ErrorCode.TargetUnavailable,
                "No validated target addresses available.");
        }

        SocketError lastSocketError = SocketError.HostUnreachable;

        for (int i = 0; i < validatedAddresses.Count; i++)
        {
            IPAddress ip = validatedAddresses[i];
            var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                ConfigureTcpSocket(socket, limits);
                var endpoint = new IPEndPoint(ip, port);
                await socket.ConnectAsync(endpoint, connectToken).ConfigureAwait(false);
                return TargetDialResult.Ok(socket, endpoint);
            }
            catch (OperationCanceledException) when (!outerToken.IsCancellationRequested && connectToken.IsCancellationRequested)
            {
                socket.Dispose();
                return TargetDialResult.Fail(
                    Stg1Status.TargetError,
                    Stg1Reason.TargetTimeout,
                    ErrorCode.TargetTimeout,
                    "Target TCP connection timed out.");
            }
            catch (OperationCanceledException)
            {
                socket.Dispose();
                throw;
            }
            catch (SocketException ex)
            {
                lastSocketError = ex.SocketErrorCode;
                socket.Dispose();
            }
        }

        (Stg1Status status, Stg1Reason reason, ErrorCode errorCode, string detail) = MapSocketError(lastSocketError);
        return TargetDialResult.Fail(status, reason, errorCode, detail);
    }

    public static void ConfigureTcpSocket(Socket socket, LimitsConfig? limits)
    {
        ArgumentNullException.ThrowIfNull(socket);

        try
        {
            socket.NoDelay = true;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);

            int idleSeconds = limits?.KeepAliveIdleSeconds ?? 60;
            int intervalSeconds = limits?.KeepAliveIntervalSeconds ?? 15;
            int retryCount = limits?.KeepAliveProbes ?? 4;

            if (idleSeconds > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, idleSeconds);
            }

            if (intervalSeconds > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, intervalSeconds);
            }

            if (retryCount > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, retryCount);
            }
        }
        catch (SocketException)
        {
        }
        catch (PlatformNotSupportedException)
        {
        }
    }

    public static (Stg1Status Status, Stg1Reason Reason, ErrorCode ErrorCode, string Detail) MapSocketError(SocketError error) =>
        error switch
        {
            SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData =>
                (Stg1Status.TargetError, Stg1Reason.DnsFailed, ErrorCode.DnsFailed, "DNS resolution failed."),
            SocketError.ConnectionRefused =>
                (Stg1Status.TargetError, Stg1Reason.TargetRefused, ErrorCode.TargetRefused, "Target connection was refused."),
            SocketError.TimedOut =>
                (Stg1Status.TargetError, Stg1Reason.TargetTimeout, ErrorCode.TargetTimeout, "Target connection timed out."),
            _ =>
                (Stg1Status.TargetError, Stg1Reason.TargetUnavailable, ErrorCode.TargetUnavailable, "Target endpoint is unavailable.")
        };

    private static bool IsSafeAddress(IPAddress address, bool allowLoopback)
    {
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (IPAddress.IsLoopback(address))
        {
            return allowLoopback;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!address.TryWriteBytes(bytes, out _))
            {
                return false;
            }

            // Reject 0.0.0.0/8, 169.254.0.0/16 (link-local), 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved/broadcast)
            if (bytes[0] == 0)
            {
                return false;
            }

            if (bytes[0] == 169 && bytes[1] == 254)
            {
                return false;
            }

            if (bytes[0] >= 224)
            {
                return false;
            }

            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6Multicast || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal)
            {
                return false;
            }

            return true;
        }

        return false;
    }
}
