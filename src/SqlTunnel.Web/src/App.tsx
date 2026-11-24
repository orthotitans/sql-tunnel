import './styles/global.css';
import { AppShell, type AppShellContext, type AppShellProps, type NavTabId } from './app/index';
import { DiagnosticsView } from './features/diagnostics';
import { LogsView } from './features/logs';
import { OverviewView } from './features/overview';
import { RoutesMappingsView } from './features/routes';
import { SessionsView } from './features/sessions';
import { SettingsView } from './features/settings';
import { SetupWizardView } from './features/setup';

export type AppProps = Omit<AppShellProps, 'renderView'>;

function renderView(activeTab: NavTabId, ctx: AppShellContext) {
  switch (activeTab) {
    case 'setup':
      return (
        <SetupWizardView
          role={ctx.role}
          status={ctx.status}
          client={ctx.client}
          onNavigate={ctx.navigate}
          onCompleted={() => {
            void ctx.refreshStatus();
          }}
        />
      );
    case 'routes':
      return (
        <RoutesMappingsView
          role={ctx.role}
          status={ctx.status}
          onNavigate={ctx.navigate}
          client={ctx.client}
        />
      );
    case 'sessions':
      return (
        <SessionsView
          role={ctx.role}
          status={ctx.status}
          onNavigate={ctx.navigate}
          client={ctx.client}
        />
      );
    case 'diagnostics':
      return (
        <DiagnosticsView
          role={ctx.role}
          status={ctx.status}
          initialParams={ctx.initialParams}
          onNavigate={ctx.navigate}
          apiClient={ctx.client}
        />
      );
    case 'logs':
      return (
        <LogsView
          role={ctx.role}
          status={ctx.status}
          initialParams={ctx.initialParams}
          onNavigate={ctx.navigate}
          apiClient={ctx.client}
        />
      );
    case 'settings':
      return (
        <SettingsView
          role={ctx.role}
          status={ctx.status}
          initialParams={ctx.initialParams}
          onNavigate={ctx.navigate}
          apiClient={ctx.client}
        />
      );
    case 'overview':
    default:
      return (
        <OverviewView
          role={ctx.role}
          status={ctx.status}
          isStale={ctx.isStale}
          lastUpdatedAt={ctx.lastUpdatedAt}
          client={ctx.client}
          onNavigate={ctx.navigate}
          onRefreshStatus={() => {
            void ctx.refreshStatus();
          }}
        />
      );
  }
}

export function App(props: AppProps) {
  return <AppShell {...props} renderView={renderView} />;
}
