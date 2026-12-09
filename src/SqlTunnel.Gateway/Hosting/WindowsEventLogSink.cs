namespace SqlTunnel.Gateway.Hosting;

using System.Diagnostics;
using SqlTunnel.Core.Observability;
using SqlTunnel.Windows.Shared;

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
    public const string DefaultLogName = WindowsEventLogHelper.DefaultLogName;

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
        WindowsEventLogHelper.TryWriteEntry(_sourceName, _logName, EventLogEntryType.Information, eventId, message);

    public void WriteWarning(int eventId, string message) =>
        WindowsEventLogHelper.TryWriteEntry(_sourceName, _logName, EventLogEntryType.Warning, eventId, message);

    public void WriteError(int eventId, string message) =>
        WindowsEventLogHelper.TryWriteEntry(_sourceName, _logName, EventLogEntryType.Error, eventId, message);

    public void WriteFatal(StartupFailureReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        string message = $"[{report.Category}] ({report.CorrelationId:D}) {report.Message}";
        if (!string.IsNullOrWhiteSpace(report.ExceptionType))
        {
            message = $"{message} [exception={report.ExceptionType}]";
        }

        WindowsEventLogHelper.TryWriteEntry(_sourceName, _logName, EventLogEntryType.Error, 1001, message);
    }

    public bool TryEnsureSourceRegistered() =>
        WindowsEventLogHelper.TryEnsureSourceRegistered(_sourceName, _logName);
}
