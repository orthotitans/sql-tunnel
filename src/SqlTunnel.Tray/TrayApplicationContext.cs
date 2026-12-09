namespace SqlTunnel.Tray;

using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using SqlTunnel.Management.Contracts;

internal sealed class WinFormsClipboardService : IClipboardService
{
    public static WinFormsClipboardService Instance { get; } = new();

    public void SetText(string text)
    {
        ArgumentException.ThrowIfNullOrEmpty(text);
        Clipboard.SetText(text);
    }
}

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly TrayController _controller;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly NotifyIcon _notifyIcon;
    private readonly ContextMenuStrip _menuStrip;
    private readonly System.Windows.Forms.Timer _pollTimer;

    private readonly Icon _connectedIcon;
    private readonly Icon _degradedIcon;
    private readonly Icon _offlineIcon;

    private bool _menuOpen;
    private bool _pendingMenuRebuild;
    private bool _disposed;

    public TrayApplicationContext(TrayController controller)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));

        _connectedIcon = CreateStatusIcon(Color.FromArgb(22, 163, 74));
        _degradedIcon = CreateStatusIcon(Color.FromArgb(217, 119, 6));
        _offlineIcon = CreateStatusIcon(Color.FromArgb(107, 114, 128));

        _menuStrip = new ContextMenuStrip();
        _menuStrip.Opening += (_, _) => _menuOpen = true;
        _menuStrip.Closed += (_, _) =>
        {
            _menuOpen = false;
            if (_pendingMenuRebuild && !_disposed)
            {
                _pendingMenuRebuild = false;
                RebuildMenu(_controller.CurrentState);
            }
        };

        _notifyIcon = new NotifyIcon
        {
            Icon = _offlineIcon,
            Text = _controller.CurrentState.NotifyIconText,
            ContextMenuStrip = _menuStrip,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => HandleOpenManagementUi();

        _pollTimer = new System.Windows.Forms.Timer
        {
            Interval = (int)_controller.GetRecommendedPollInterval().TotalMilliseconds
        };
        _pollTimer.Tick += async (_, _) => await RefreshSafeAsync();

        _controller.StateChanged += OnControllerStateChanged;
        RebuildMenu(_controller.CurrentState);

        _pollTimer.Start();
        _ = RefreshSafeAsync();
    }

    protected override void Dispose(bool disposing)
    {
        if (_disposed)
        {
            base.Dispose(disposing);
            return;
        }

        _disposed = true;

        if (disposing)
        {
            _controller.StateChanged -= OnControllerStateChanged;
            _lifetimeCts.Cancel();
            _lifetimeCts.Dispose();

            _pollTimer.Stop();
            _pollTimer.Dispose();

            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();

            ClearAndDisposeMenuItems();
            _menuStrip.Dispose();

            _connectedIcon.Dispose();
            _degradedIcon.Dispose();
            _offlineIcon.Dispose();
        }

        base.Dispose(disposing);
    }

    private void OnControllerStateChanged(object? sender, TrayStateChangedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        ApplySnapshotToUi(e.Snapshot);
    }

    private void ApplySnapshotToUi(TrayStateSnapshot snapshot)
    {
        _notifyIcon.Icon = snapshot.HealthState switch
        {
            TrayHealthState.Connected => _connectedIcon,
            TrayHealthState.Draining or TrayHealthState.Degraded => _degradedIcon,
            _ => _offlineIcon
        };
        _notifyIcon.Text = snapshot.NotifyIconText;

        int nextIntervalMs = (int)Math.Clamp(
            _controller.GetRecommendedPollInterval().TotalMilliseconds,
            1000,
            60000);
        if (_pollTimer.Interval != nextIntervalMs)
        {
            _pollTimer.Interval = nextIntervalMs;
        }

        if (_menuOpen)
        {
            _pendingMenuRebuild = true;
            return;
        }

        RebuildMenu(snapshot);
    }

    private void RebuildMenu(TrayStateSnapshot snapshot)
    {
        ClearAndDisposeMenuItems();

        ToolStripMenuItem headerItem = new(snapshot.StatusHeaderText)
        {
            Enabled = false
        };
        _menuStrip.Items.Add(headerItem);

        if (!string.IsNullOrWhiteSpace(snapshot.LastError) && snapshot.HealthState == TrayHealthState.Offline)
        {
            ToolStripMenuItem errorItem = new($"Detail: {TruncateMenuText(snapshot.LastError, 72)}")
            {
                Enabled = false
            };
            _menuStrip.Items.Add(errorItem);
        }

        ToolStripMenuItem openUiItem = new("Open Management UI");
        openUiItem.Click += (_, _) => HandleOpenManagementUi();
        _menuStrip.Items.Add(openUiItem);

        _menuStrip.Items.Add(new ToolStripSeparator());

        if (snapshot.Routes.Count == 0)
        {
            ToolStripMenuItem emptyItem = new("No mappings configured")
            {
                Enabled = false
            };
            _menuStrip.Items.Add(emptyItem);
        }
        else
        {
            bool connectionStringsEnabled = snapshot.Status?.Features.ConnectionStrings == true;
            DateTimeOffset observedAt = snapshot.LastUpdatedUtc ?? DateTimeOffset.UtcNow;
            foreach (RouteSummaryDto route in snapshot.Routes)
            {
                _menuStrip.Items.Add(BuildRouteSubmenu(route, connectionStringsEnabled, observedAt));
            }
        }

        _menuStrip.Items.Add(new ToolStripSeparator());

        ToolStripMenuItem refreshItem = new("Refresh Status");
        refreshItem.Click += async (_, _) => await RefreshSafeAsync();
        _menuStrip.Items.Add(refreshItem);

        ToolStripMenuItem exitItem = new("Exit Tray");
        exitItem.Click += (_, _) => ExitTrayOnly();
        _menuStrip.Items.Add(exitItem);
    }

    internal static bool IsCopyConnectionStringEnabled(TrayStateSnapshot snapshot, RouteSummaryDto route)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(route);

        return snapshot.Status?.Features.ConnectionStrings == true &&
               ConnectionEndpoint.TryParse(route.LocalEndpoint, out _);
    }

    private ToolStripMenuItem BuildRouteSubmenu(
        RouteSummaryDto route,
        bool connectionStringsEnabled,
        DateTimeOffset observedAtUtc)
    {
        bool hasEndpoint = ConnectionEndpoint.TryParse(route.LocalEndpoint, out ConnectionEndpoint? endpoint) && endpoint is not null;
        bool isDraining = TrayController.IsRouteActivelyDraining(route, observedAtUtc);
        string stateTag = !route.Enabled
            ? "disabled"
            : hasEndpoint
                ? (isDraining ? $"{endpoint!.SsmsAddress} - draining" : endpoint!.SsmsAddress)
                : (isDraining ? "draining" : "no endpoint");

        ToolStripMenuItem routeMenu = new($"{route.Label} ({stateTag})");

        ToolStripMenuItem copyAdoNetItem = new("Copy Connection String (ADO.NET)")
        {
            Enabled = hasEndpoint && connectionStringsEnabled,
            Visible = connectionStringsEnabled
        };
        copyAdoNetItem.Click += (_, _) => HandleCopyConnectionString(route, ConnectionStringFormat.AdoNet, "ADO.NET");

        ToolStripMenuItem copyOdbcItem = new("Copy Connection String (ODBC)")
        {
            Enabled = hasEndpoint && connectionStringsEnabled,
            Visible = connectionStringsEnabled
        };
        copyOdbcItem.Click += (_, _) => HandleCopyConnectionString(route, ConnectionStringFormat.Odbc, "ODBC");

        ToolStripMenuItem copyJdbcItem = new("Copy Connection String (JDBC)")
        {
            Enabled = hasEndpoint && connectionStringsEnabled,
            Visible = connectionStringsEnabled
        };
        copyJdbcItem.Click += (_, _) => HandleCopyConnectionString(route, ConnectionStringFormat.Jdbc, "JDBC");

        ToolStripMenuItem copyAddressItem = new("Copy SSMS Address")
        {
            Enabled = hasEndpoint
        };
        copyAddressItem.Click += (_, _) => HandleCopySsmsAddress(route);

        ToolStripMenuItem launchSsmsItem = new("Launch SSMS")
        {
            Enabled = route.Enabled && hasEndpoint
        };
        launchSsmsItem.Click += (_, _) => HandleLaunchSsms(route);

        routeMenu.DropDownItems.Add(copyAdoNetItem);
        routeMenu.DropDownItems.Add(copyOdbcItem);
        routeMenu.DropDownItems.Add(copyJdbcItem);
        routeMenu.DropDownItems.Add(copyAddressItem);
        routeMenu.DropDownItems.Add(new ToolStripSeparator());
        routeMenu.DropDownItems.Add(launchSsmsItem);

        return routeMenu;
    }

    private async Task RefreshSafeAsync()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            await _controller.RefreshAsync(_lifetimeCts.Token);
        }
        catch (OperationCanceledException) when (_lifetimeCts.IsCancellationRequested)
        {
            // Tray is shutting down.
        }
        catch (Exception ex)
        {
            ShowBalloon("SQL Tunnel Tray", $"Refresh failed: {ex.Message}", ToolTipIcon.Warning);
        }
    }

    private void HandleOpenManagementUi()
    {
        try
        {
            _controller.OpenManagementUi();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            ShowBalloon("Open Management UI", $"Could not open browser: {ex.Message}", ToolTipIcon.Error);
        }
    }

    private void HandleCopyConnectionString(RouteSummaryDto route, ConnectionStringFormat format, string formatLabel)
    {
        try
        {
            _controller.CopyConnectionString(route, format);
            ShowBalloon(
                "Connection String Copied",
                $"Copied {formatLabel} SQL-auth connection string for '{route.Label}' (Encrypt=True, certificate verification enabled).",
                ToolTipIcon.Info);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or ExternalException)
        {
            ShowBalloon("Copy Failed", ex.Message, ToolTipIcon.Error);
        }
    }

    private void HandleCopySsmsAddress(RouteSummaryDto route)
    {
        try
        {
            string address = _controller.CopySsmsAddress(route);
            ShowBalloon("SSMS Address Copied", $"Copied '{address}' to clipboard.", ToolTipIcon.Info);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or ExternalException)
        {
            ShowBalloon("Copy Failed", ex.Message, ToolTipIcon.Error);
        }
    }

    private void HandleLaunchSsms(RouteSummaryDto route)
    {
        SsmsLaunchResult result = _controller.LaunchSsms(route);
        if (!result.Succeeded)
        {
            ShowBalloon("Launch SSMS", result.ErrorMessage ?? "Unable to launch SSMS.", ToolTipIcon.Warning);
        }
    }

    private void ExitTrayOnly()
    {
        // Exit only the interactive tray process; the Client background service continues running unaffected.
        _notifyIcon.Visible = false;
        ExitThread();
    }

    private void ShowBalloon(string title, string message, ToolTipIcon icon)
    {
        if (_disposed || !_notifyIcon.Visible)
        {
            return;
        }

        _notifyIcon.ShowBalloonTip(3000, title, message, icon);
    }

    private void ClearAndDisposeMenuItems()
    {
        ToolStripItem[] existing = new ToolStripItem[_menuStrip.Items.Count];
        _menuStrip.Items.CopyTo(existing, 0);
        _menuStrip.Items.Clear();

        foreach (ToolStripItem item in existing)
        {
            item.Dispose();
        }
    }

    private static string TruncateMenuText(string value, int maxLength) =>
        value.Length <= maxLength ? value : string.Concat(value.AsSpan(0, maxLength - 3), "...");

    private static Icon CreateStatusIcon(Color fillColor)
    {
        using Bitmap bitmap = new(16, 16);
        using (Graphics graphics = Graphics.FromImage(bitmap))
        {
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            graphics.Clear(Color.Transparent);

            using SolidBrush outerBrush = new(Color.FromArgb(30, 41, 59));
            graphics.FillEllipse(outerBrush, 1, 1, 14, 14);

            using SolidBrush innerBrush = new(fillColor);
            graphics.FillEllipse(innerBrush, 3, 3, 10, 10);

            using Pen borderPen = new(Color.White, 1.2f);
            graphics.DrawEllipse(borderPen, 3, 3, 10, 10);
        }

        nint hIcon = bitmap.GetHicon();
        try
        {
            using Icon handleIcon = Icon.FromHandle(hIcon);
            return (Icon)handleIcon.Clone();
        }
        finally
        {
            _ = DestroyIcon(hIcon);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);
}
