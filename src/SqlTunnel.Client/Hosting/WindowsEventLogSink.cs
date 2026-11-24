namespace SqlTunnel.Client.Hosting;

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;

/// <summary>
/// Writes lifecycle and startup-failure diagnostics to the Windows Event Log with graceful
/// fallback in portable or non-administrative execution contexts (<c>OBS-04</c>).
/// </summary>
public sealed class WindowsEventLogSink
{
    public const string DefaultEventSource = "SqlTunnelClient";
    public const string DefaultLogName = "Application";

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
    public bool TryEnsureEventSourceRegistered()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return TryEnsureWindowsEventSource(_sourceName);
    }

    public void TryWriteStartupFailure(StartupFailureReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        string safeMessage = SecretRedactor.Redact(
            $"[{report.Category}] CorrelationId={report.CorrelationId:D} Role={report.Role}: {report.Message}");

        TryWriteEntry(safeMessage, EventLogEntryType.Error, eventId: 1001);
    }

    public void TryWriteWarning(string eventCode, string message)
    {
        string safeMessage = SecretRedactor.Redact($"[{eventCode}] {message}");
        TryWriteEntry(safeMessage, EventLogEntryType.Warning, eventId: 1002);
    }

    public void TryWriteInfo(string eventCode, string message)
    {
        string safeMessage = SecretRedactor.Redact($"[{eventCode}] {message}");
        TryWriteEntry(safeMessage, EventLogEntryType.Information, eventId: 1000);
    }

    private void TryWriteEntry(string safeMessage, EventLogEntryType entryType, int eventId)
    {
        if (!OperatingSystem.IsWindows() || _isPortable)
        {
            return;
        }

        try
        {
            WriteWindowsEventEntry(_sourceName, safeMessage, entryType, eventId);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException)
        {
            // Non-admin, portable, or unregistered event source: fall back gracefully without interrupting startup/shutdown.
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryEnsureWindowsEventSource(string sourceName)
    {
        try
        {
            if (!EventLog.SourceExists(sourceName))
            {
                EventLog.CreateEventSource(sourceName, DefaultLogName);
            }

            return true;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WriteWindowsEventEntry(
        string sourceName,
        string safeMessage,
        EventLogEntryType entryType,
        int eventId)
    {
        try
        {
            EventLog.WriteEntry(sourceName, safeMessage, entryType, eventId);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
        {
            try
            {
                EventLog.WriteEntry(DefaultLogName, $"[{sourceName}] {safeMessage}", entryType, eventId);
            }
            catch (Exception fallbackEx) when (fallbackEx is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
            {
            }
        }
    }
}
