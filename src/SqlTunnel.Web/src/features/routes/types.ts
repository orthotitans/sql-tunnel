import type { ClientConfig, Config, GatewayConfig, RouteSummary } from '../../api/generated';

export type GatewayRouteConfig = GatewayConfig['routes'][number];
export type ClientMappingConfig = ClientConfig['mappings'][number];
export type ClientProfileConfig = ClientConfig['profiles'][number];
export type RouteEnvironment = RouteSummary['environment'];

export type StatusFilterValue = 'all' | 'reachable' | 'unreachable' | 'stale' | 'unknown';
export type GroupByValue = 'none' | 'environment' | 'profile' | 'status';

export function isGatewayConfig(config: Config | null): config is GatewayConfig {
  return config !== null && config.role === 'gateway';
}

export function isClientConfig(config: Config | null): config is ClientConfig {
  return config !== null && config.role === 'client';
}

export function matchesStatusFilter(route: RouteSummary, filter: StatusFilterValue): boolean {
  if (filter === 'all') {
    return true;
  }
  if (filter === 'reachable') {
    return route.reachability === 'reachable';
  }
  if (filter === 'unreachable') {
    return (
      route.reachability === 'unavailable' ||
      route.reachability === 'denied' ||
      route.reachability === 'circuit-open' ||
      route.listenerState === 'bind-failed'
    );
  }
  if (filter === 'stale') {
    return route.reachability === 'stale';
  }
  return route.reachability === 'unknown';
}

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) {
    return 'Never checked';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}
