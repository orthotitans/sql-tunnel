namespace SqlTunnel.Management.Pipe;

using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;

internal static class WindowsNamedPipeFactory
{
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;

    private const uint PipeTypeByte = 0x00000000;
    private const uint PipeReadModeByte = 0x00000000;
    private const uint PipeWait = 0x00000000;
    private const uint PipeRejectRemoteClients = 0x00000008;

    private const int ErrorPipeLocal = 229;

    public static NamedPipeServerStream CreateServerPipe(
        string pipeName,
        bool isFirstInstance,
        int maxInstances,
        string? adminGroup,
        string? operatorGroup,
        bool portableMode,
        string? portableOwnerSid,
        IWindowsPrincipalEvaluator evaluator)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                maxInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
                NamedPipeConstants.MaxRequestBytes,
                NamedPipeConstants.MaxRequestBytes);
        }

        return CreateWindowsServerPipe(
            pipeName,
            isFirstInstance,
            maxInstances,
            adminGroup,
            operatorGroup,
            portableMode,
            portableOwnerSid,
            evaluator);
    }

    public static bool IsLocalClient(NamedPipeServerStream pipeServer)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        return CheckWindowsLocalClient(pipeServer.SafePipeHandle);
    }

    [SupportedOSPlatform("windows")]
    private static NamedPipeServerStream CreateWindowsServerPipe(
        string pipeName,
        bool isFirstInstance,
        int maxInstances,
        string? adminGroup,
        string? operatorGroup,
        bool portableMode,
        string? portableOwnerSid,
        IWindowsPrincipalEvaluator evaluator)
    {
        if (portableMode && string.IsNullOrWhiteSpace(portableOwnerSid))
        {
            return new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                maxInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
                NamedPipeConstants.MaxRequestBytes,
                NamedPipeConstants.MaxRequestBytes);
        }

        PipeSecurity pipeSecurity = BuildPipeSecurity(
            adminGroup,
            operatorGroup,
            portableMode,
            portableOwnerSid,
            evaluator);

        byte[] securityDescriptorBytes = pipeSecurity.GetSecurityDescriptorBinaryForm();
        nint securityDescriptorPtr = Marshal.AllocHGlobal(securityDescriptorBytes.Length);
        try
        {
            Marshal.Copy(securityDescriptorBytes, 0, securityDescriptorPtr, securityDescriptorBytes.Length);

            SECURITY_ATTRIBUTES securityAttributes = new()
            {
                nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = securityDescriptorPtr,
                bInheritHandle = 0
            };

            uint openMode = PipeAccessDuplex | FileFlagOverlapped;
            if (isFirstInstance)
            {
                openMode |= FileFlagFirstPipeInstance;
            }

            uint pipeMode = PipeTypeByte | PipeReadModeByte | PipeWait | PipeRejectRemoteClients;
            string fullPipePath = $@"\\.\pipe\{pipeName}";

            SafePipeHandle handle = CreateNamedPipeW(
                fullPipePath,
                openMode,
                pipeMode,
                (uint)maxInstances,
                NamedPipeConstants.MaxRequestBytes,
                NamedPipeConstants.MaxRequestBytes,
                0,
                ref securityAttributes);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error, $"Failed to create named pipe '{pipeName}'.");
            }

            try
            {
                return new NamedPipeServerStream(
                    PipeDirection.InOut,
                    isAsync: true,
                    isConnected: false,
                    handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(securityDescriptorPtr);
        }
    }

    [SupportedOSPlatform("windows")]
    private static PipeSecurity BuildPipeSecurity(
        string? adminGroup,
        string? operatorGroup,
        bool portableMode,
        string? portableOwnerSid,
        IWindowsPrincipalEvaluator evaluator)
    {
        PipeSecurity security = new();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        SecurityIdentifier networkSid = new(WellKnownSidType.NetworkSid, null);
        security.AddAccessRule(new PipeAccessRule(
            networkSid,
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        if (portableMode)
        {
            SecurityIdentifier ownerSid = !string.IsNullOrWhiteSpace(portableOwnerSid)
                ? new SecurityIdentifier(portableOwnerSid)
                : WindowsIdentity.GetCurrent().User
                    ?? throw new InvalidOperationException("Current Windows user SID is unavailable.");

            security.SetOwner(ownerSid);
            security.AddAccessRule(new PipeAccessRule(
                ownerSid,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            return security;
        }

        SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new PipeAccessRule(
            systemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        if (current.User is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                current.User,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        AddGroupAccessRuleIfResolved(security, adminGroup, evaluator);
        AddGroupAccessRuleIfResolved(security, operatorGroup, evaluator);

        return security;
    }

    [SupportedOSPlatform("windows")]
    private static void AddGroupAccessRuleIfResolved(
        PipeSecurity security,
        string? groupNameOrSid,
        IWindowsPrincipalEvaluator evaluator)
    {
        string? resolvedSid = evaluator.ResolveGroupToSid(groupNameOrSid);
        if (string.IsNullOrWhiteSpace(resolvedSid))
        {
            return;
        }

        try
        {
            SecurityIdentifier sid = new(resolvedSid);
            security.AddAccessRule(new PipeAccessRule(
                sid,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }
        catch (ArgumentException)
        {
            // Ignore malformed SID after fail-closed resolution.
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool CheckWindowsLocalClient(SafePipeHandle pipeHandle)
    {
        char[] computerName = new char[256];
        bool hasRemoteName = GetNamedPipeClientComputerNameW(pipeHandle, computerName, (uint)computerName.Length);
        if (hasRemoteName)
        {
            return false;
        }

        int error = Marshal.GetLastWin32Error();
        return error == ErrorPipeLocal;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public nint lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes);

    [DllImport("kernel32.dll", EntryPoint = "GetNamedPipeClientComputerNameW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientComputerNameW(
        SafePipeHandle pipe,
        [Out] char[] clientComputerName,
        uint clientComputerNameLength);
}
