namespace SqlTunnel.Gateway.Hosting;

using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using SqlTunnel.Core.Observability;

public interface IGatewayEventLogSink
{
    void WriteInformation(int eventId, string message);

    void WriteWarning(int eventId, string message);

    void WriteError(int eventId, string message);

    void WriteFatal(StartupFailureReport report);
}

public sealed class WindowsEventLogSink : IGatewayEventLogSink
{
    public const string DefaultSourceName = "SqlTunnelGateway";
    public const string DefaultLogName = "Application";

    private readonly string _sourceName;
    private readonly string _logName;

    public WindowsEventLogSink(string sourceName = DefaultSourceName, string logName = DefaultLogName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(logName);
        _sourceName = sourceName;
        _logName = logName;
    }

    public void WriteInformation(int eventId, string message) =>
        TryWriteEntry(EventLogEntryType.Information, eventId, message);

    public void WriteWarning(int eventId, string message) =>
        TryWriteEntry(EventLogEntryType.Warning, eventId, message);

    public void WriteError(int eventId, string message) =>
        TryWriteEntry(EventLogEntryType.Error, eventId, message);

    public void WriteFatal(StartupFailureReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        string message = $"[{report.Category}] ({report.CorrelationId:D}) {report.Message}";
        if (!string.IsNullOrWhiteSpace(report.ExceptionType))
        {
            message = $"{message} [exception={report.ExceptionType}]";
        }

        TryWriteEntry(EventLogEntryType.Error, 1001, message);
    }

    public bool TryEnsureSourceRegistered()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            if (!EventLog.SourceExists(_sourceName))
            {
                EventLog.CreateEventSource(_sourceName, _logName);
            }

            return true;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    private void TryWriteEntry(EventLogEntryType entryType, int eventId, string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string safeMessage = LogRedactor.Redact(message);
        if (safeMessage.Length > 31_000)
        {
            safeMessage = safeMessage[..31_000];
        }

        try
        {
            EventLog.WriteEntry(_sourceName, safeMessage, entryType, eventId);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
        {
            // Non-elevated or unregistered event source: fall back to Application log source if permitted, otherwise ignore gracefully.
            try
            {
                EventLog.WriteEntry(_logName, $"[{_sourceName}] {safeMessage}", entryType, eventId);
            }
            catch (Exception fallbackEx) when (fallbackEx is SecurityException or UnauthorizedAccessException or InvalidOperationException or Win32Exception or PlatformNotSupportedException or ArgumentException)
            {
            }
        }
    }
}
