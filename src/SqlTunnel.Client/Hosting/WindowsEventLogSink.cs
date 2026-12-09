namespace SqlTunnel.Client.Hosting;

using System.Diagnostics;
using SqlTunnel.Core.Observability;
using SqlTunnel.Windows.Shared;

/// <summary>
/// Writes lifecycle and startup-failure diagnostics to the Windows Event Log with graceful
/// fallback in portable or non-administrative execution contexts (<c>OBS-04</c>).
/// </summary>
public sealed class WindowsEventLogSink
{
    public const string DefaultEventSource = "SqlTunnelClient";
    public const string DefaultLogName = WindowsEventLogHelper.DefaultLogName;

    private readonly string _sourceName;
    private readonly bool _isPortable;

    public WindowsEventLogSink(
        string sourceName = DefaultEventSource,
        bool isPortable = false)
    {
        _sourceName = string.IsNullOrWhiteSpace(sourceName) ? DefaultEventSource : sourceName;
        _isPortable = isPortable;
    }

    /// <summary>
    /// Attempts to register the Event Log source when running elevated during installation.
    /// </summary>
    public bool TryEnsureEventSourceRegistered() =>
        WindowsEventLogHelper.TryEnsureSourceRegistered(_sourceName, DefaultLogName);

    public void TryWriteStartupFailure(StartupFailureReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        string message = $"[{report.Category}] CorrelationId={report.CorrelationId:D} Role={report.Role}: {report.Message}";
        WindowsEventLogHelper.TryWriteEntry(
            _sourceName,
            DefaultLogName,
            EventLogEntryType.Error,
            eventId: 1001,
            message,
            suppressed: _isPortable);
    }

    public void TryWriteWarning(string eventCode, string message) =>
        WindowsEventLogHelper.TryWriteEntry(
            _sourceName,
            DefaultLogName,
            EventLogEntryType.Warning,
            eventId: 1002,
            $"[{eventCode}] {message}",
            suppressed: _isPortable);

    public void TryWriteInfo(string eventCode, string message) =>
        WindowsEventLogHelper.TryWriteEntry(
            _sourceName,
            DefaultLogName,
            EventLogEntryType.Information,
            eventId: 1000,
            $"[{eventCode}] {message}",
            suppressed: _isPortable);
}
