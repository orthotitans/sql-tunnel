namespace SqlTunnel.Windows.Shared;

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;

internal static class WindowsEventLogHelper
{
    public const string DefaultLogName = "Application";
    public const int MaxMessageLength = 31_000;

    public static bool TryEnsureSourceRegistered(string sourceName, string logName = DefaultLogName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(logName);

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return TryEnsureSourceRegisteredWindows(sourceName, logName);
    }

    public static void TryWriteEntry(
        string sourceName,
        string logName,
        EventLogEntryType entryType,
        int eventId,
        string message,
        bool suppressed = false)
    {
        if (!OperatingSystem.IsWindows() || suppressed)
        {
            return;
        }

        string safeMessage = LogRedactor.Redact(SecretRedactor.Redact(message), MaxMessageLength);
        WriteWindowsEntryWithFallback(sourceName, logName, safeMessage, entryType, eventId);
    }

    [SupportedOSPlatform("windows")]
    private static bool TryEnsureSourceRegisteredWindows(string sourceName, string logName)
    {
        try
        {
            if (!EventLog.SourceExists(sourceName))
            {
                EventLog.CreateEventSource(sourceName, logName);
            }

            return true;
        }
        catch (Exception ex) when (IsEventLogAccessOrPlatformFailure(ex))
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WriteWindowsEntryWithFallback(
        string sourceName,
        string logName,
        string safeMessage,
        EventLogEntryType entryType,
        int eventId)
    {
        try
        {
            EventLog.WriteEntry(sourceName, safeMessage, entryType, eventId);
        }
        catch (Exception ex) when (IsEventLogAccessOrPlatformFailure(ex))
        {
            // Non-elevated, portable, or unregistered event source: fall back to the default log source if permitted.
            try
            {
                EventLog.WriteEntry(logName, $"[{sourceName}] {safeMessage}", entryType, eventId);
            }
            catch (Exception fallbackEx) when (IsEventLogAccessOrPlatformFailure(fallbackEx))
            {
            }
        }
    }

    private static bool IsEventLogAccessOrPlatformFailure(Exception ex) =>
        ex is SecurityException
            or UnauthorizedAccessException
            or InvalidOperationException
            or Win32Exception
            or PlatformNotSupportedException
            or ArgumentException;
}
