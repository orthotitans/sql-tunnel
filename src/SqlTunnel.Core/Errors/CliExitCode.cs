namespace SqlTunnel.Core.Errors;

public enum CliExitCode
{
    Success = 0,
    GeneralError = 1,
    UsageOrValidation = 2,
    AccessDenied = 3,
    ServiceStoppedOrDegraded = 4,
    ConnectivityFailure = 5,
    Conflict = 6,
    InstallOrUpgradeFailure = 7,
    InternalFailure = 8
}
