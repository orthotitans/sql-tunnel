namespace SqlTunnel.Tray;

using System.Globalization;
using System.Net;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;

public interface ITrayClientApi
{
    Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default);
}

public sealed class TrayApiException : Exception
{
    public TrayApiException(string message, int? statusCode = null, ErrorCode? errorCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
    }

    public int? StatusCode { get; }

    public ErrorCode? ErrorCode { get; }

    public bool IsAuthorizationFailure =>
        ErrorCode is Core.Errors.ErrorCode.AuthRequired or Core.Errors.ErrorCode.AccessDenied ||
        StatusCode is 401 or 403;
}

public sealed class HttpTrayClientApi : ITrayClientApi, IDisposable
{
    private const int PageSize = 200;
    private const int MaxPages = 25;

    private readonly HttpClient _httpClient;
    private readonly bool _disposeClient;
    private bool _disposed;

    public HttpTrayClientApi(
        Uri baseUri,
        HttpMessageHandler? messageHandler = null,
        bool disposeHandler = false,
        TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(baseUri);
        Uri validatedRoot = SsmsLaunchHelper.ValidateManagementUiUri(baseUri);
        Uri apiBaseUri = new(validatedRoot, "api/v1/");

        if (messageHandler is null)
        {
            var defaultHandler = new HttpClientHandler
            {
                UseDefaultCredentials = true,
                AllowAutoRedirect = false
            };
            _httpClient = new HttpClient(defaultHandler, disposeHandler: true);
        }
        else
        {
            _httpClient = new HttpClient(messageHandler, disposeHandler);
        }

        _httpClient.BaseAddress = apiBaseUri;
        _httpClient.Timeout = timeout ?? TimeSpan.FromSeconds(NamedPipeConstants.ReadCommandDeadlineSeconds);
        _httpClient.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        _disposeClient = true;
    }

    public async Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return await GetJsonAsync<StatusDto>("status", cancellationToken);
    }

    public async Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        List<RouteSummaryDto> routes = [];
        string? cursor = null;

        for (int page = 0; page < MaxPages; page++)
        {
            string relativeUri = cursor is null
                ? string.Create(CultureInfo.InvariantCulture, $"routes?limit={PageSize}")
                : string.Create(CultureInfo.InvariantCulture, $"routes?limit={PageSize}&cursor={Uri.EscapeDataString(cursor)}");

            RoutePageDto pageDto = await GetJsonAsync<RoutePageDto>(relativeUri, cancellationToken);
            if (pageDto.Items is not null)
            {
                routes.AddRange(pageDto.Items);
            }

            if (string.IsNullOrWhiteSpace(pageDto.NextCursor))
            {
                break;
            }

            cursor = pageDto.NextCursor;
        }

        return routes;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_disposeClient)
        {
            _httpClient.Dispose();
        }
    }

    private async Task<T> GetJsonAsync<T>(string relativeUri, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, relativeUri);
        using HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

        byte[] payloadBytes = await ReadBoundedBytesAsync(response.Content, cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            TunnelProblem? problem = TryDeserializeProblem(payloadBytes);
            string detail = problem?.Detail ??
                            $"Management API returned HTTP {(int)response.StatusCode} ({response.ReasonPhrase ?? "Error"}).";
            throw new TrayApiException(detail, (int)response.StatusCode, problem?.Code);
        }

        T? parsed = JsonSerializer.Deserialize<T>(payloadBytes, TunnelJsonOptions.Default);
        return parsed ?? throw new TrayApiException($"Management API returned empty JSON for '{relativeUri}'.", (int)response.StatusCode);
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int totalRead = 0;

        while (true)
        {
            int read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > NamedPipeConstants.MaxResponseBytes)
            {
                throw new TrayApiException(
                    $"Management API response exceeded maximum bounded size of {NamedPipeConstants.MaxResponseBytes} bytes.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static TunnelProblem? TryDeserializeProblem(byte[] payloadBytes)
    {
        if (payloadBytes.Length == 0)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<TunnelProblem>(payloadBytes, TunnelJsonOptions.Default);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed class NamedPipeTrayClientApi : ITrayClientApi
{
    private const int PageSize = 200;
    private const int MaxPages = 25;

    private readonly NamedPipeManagementClient _pipeClient;

    public NamedPipeTrayClientApi(string instanceId, TimeSpan? readDeadline = null)
    {
        _pipeClient = new NamedPipeManagementClient(
            TunnelRole.Client,
            instanceId,
            requireCurrentUserServer: false,
            readDeadline: readDeadline);
    }

    public string PipeName => _pipeClient.PipeName;

    public async Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        NamedPipeRequestDto request = new(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus);
        NamedPipeResponseDto response = await _pipeClient.SendAsync(request, cancellationToken: cancellationToken);
        return ParseResponse<StatusDto>(response, OperationIds.GetStatus);
    }

    public async Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default)
    {
        List<RouteSummaryDto> routes = [];
        string? cursor = null;

        for (int page = 0; page < MaxPages; page++)
        {
            Dictionary<string, string> parameters = new(StringComparer.Ordinal)
            {
                ["limit"] = PageSize.ToString(CultureInfo.InvariantCulture)
            };

            if (cursor is not null)
            {
                parameters["cursor"] = cursor;
            }

            NamedPipeRequestDto request = new(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.ListRoutes,
                parameters);

            NamedPipeResponseDto response = await _pipeClient.SendAsync(request, cancellationToken: cancellationToken);
            RoutePageDto pageDto = ParseResponse<RoutePageDto>(response, OperationIds.ListRoutes);
            if (pageDto.Items is not null)
            {
                routes.AddRange(pageDto.Items);
            }

            if (string.IsNullOrWhiteSpace(pageDto.NextCursor))
            {
                break;
            }

            cursor = pageDto.NextCursor;
        }

        return routes;
    }

    private static T ParseResponse<T>(NamedPipeResponseDto response, string operation)
    {
        if (response.Status is < 200 or >= 300)
        {
            TunnelProblem? problem = TryDeserializeProblem(response.Body);
            string detail = problem?.Detail ??
                            $"Named pipe operation '{operation}' failed with status {response.Status}.";
            throw new TrayApiException(detail, response.Status, problem?.Code);
        }

        if (response.Body is null)
        {
            throw new TrayApiException($"Named pipe operation '{operation}' returned an empty body.", response.Status);
        }

        T? result = response.Body.Value.Deserialize<T>(TunnelJsonOptions.Default);
        return result ?? throw new TrayApiException($"Named pipe operation '{operation}' returned null payload.", response.Status);
    }

    private static TunnelProblem? TryDeserializeProblem(JsonElement? body)
    {
        if (body is null)
        {
            return null;
        }

        try
        {
            return body.Value.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed class CompositeTrayClientApi : ITrayClientApi
{
    private readonly ITrayClientApi _pipeApi;
    private readonly ITrayClientApi _httpApi;
    private readonly bool _preferPipe;

    public CompositeTrayClientApi(ITrayClientApi pipeApi, ITrayClientApi httpApi, bool preferPipe)
    {
        _pipeApi = pipeApi ?? throw new ArgumentNullException(nameof(pipeApi));
        _httpApi = httpApi ?? throw new ArgumentNullException(nameof(httpApi));
        _preferPipe = preferPipe;
    }

    public Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(static (api, ct) => api.GetStatusAsync(ct), cancellationToken);

    public Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(static (api, ct) => api.ListRoutesAsync(ct), cancellationToken);

    private Task<T> ExecuteAsync<T>(
        Func<ITrayClientApi, CancellationToken, Task<T>> operation,
        CancellationToken cancellationToken) =>
        _preferPipe
            ? ExecuteWithFallbackAsync(_pipeApi, _httpApi, operation, cancellationToken)
            : ExecuteWithFallbackAsync(_httpApi, _pipeApi, operation, cancellationToken);

    private static async Task<T> ExecuteWithFallbackAsync<T>(
        ITrayClientApi primary,
        ITrayClientApi secondary,
        Func<ITrayClientApi, CancellationToken, Task<T>> operation,
        CancellationToken cancellationToken)
    {
        try
        {
            return await operation(primary, cancellationToken);
        }
        catch (TrayApiException ex) when (ex.IsAuthorizationFailure)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TimeoutException or TrayApiException or OperationCanceledException)
        {
            return await operation(secondary, cancellationToken);
        }
    }
}
