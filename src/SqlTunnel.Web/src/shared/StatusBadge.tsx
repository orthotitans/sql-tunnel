import type { RouteSummary, Status } from '../api/generated';

export type StatusVariant = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export interface StatusBadgeProps {
  variant?: StatusVariant;
  label: string;
  size?: 'sm' | 'md';
  title?: string;
  testId?: string;
}

function StatusGlyph({ variant }: { variant: StatusVariant }) {
  switch (variant) {
    case 'ok':
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="7" stroke="currentColor" strokeWidth="1.5" />
          <path d="M5 8.2L7 10.2L11.2 6" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case 'warn':
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path d="M8 1.75L14.75 13.5H1.25L8 1.75Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
          <path d="M8 6V9.25" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          <circle cx="8" cy="11.4" r="0.85" fill="currentColor" />
        </svg>
      );
    case 'danger':
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="7" stroke="currentColor" strokeWidth="1.5" />
          <path d="M5.5 5.5L10.5 10.5M10.5 5.5L5.5 10.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      );
    case 'info':
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="7" stroke="currentColor" strokeWidth="1.5" />
          <path d="M8 7.2V11.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          <circle cx="8" cy="4.9" r="0.9" fill="currentColor" />
        </svg>
      );
    case 'neutral':
    default:
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="7" stroke="currentColor" strokeWidth="1.5" />
          <path d="M5 8H11" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      );
  }
}

/**
 * Accessible status indicator that always pairs a semantic icon with visible text.
 */
export function StatusBadge({
  variant = 'neutral',
  label,
  size = 'sm',
  title,
  testId,
}: StatusBadgeProps) {
  const sizeClass = size === 'md' ? 'status-badge--md' : '';
  return (
    <span
      className={`status-badge status-badge--${variant} ${sizeClass}`.trim()}
      title={title}
      data-testid={testId}
      data-variant={variant}
    >
      <span className="status-badge__icon">
        <StatusGlyph variant={variant} />
      </span>
      <span>{label}</span>
    </span>
  );
}

export function mapReadinessVariant(readiness: Status['readiness']): { variant: StatusVariant; label: string } {
  switch (readiness) {
    case 'ready':
      return { variant: 'ok', label: 'Ready' };
    case 'degraded':
      return { variant: 'warn', label: 'Degraded' };
    case 'not-ready':
      return { variant: 'danger', label: 'Not Ready' };
  }
}

export function mapServiceStateVariant(state: Status['serviceState']): { variant: StatusVariant; label: string } {
  switch (state) {
    case 'running':
      return { variant: 'ok', label: 'Running' };
    case 'starting':
      return { variant: 'info', label: 'Starting' };
    case 'degraded':
      return { variant: 'warn', label: 'Degraded' };
    case 'stopping':
      return { variant: 'warn', label: 'Stopping' };
    case 'stopped':
      return { variant: 'danger', label: 'Stopped' };
  }
}

export function mapReachabilityVariant(
  reachability: RouteSummary['reachability'],
): { variant: StatusVariant; label: string } {
  switch (reachability) {
    case 'reachable':
      return { variant: 'ok', label: 'Reachable' };
    case 'stale':
      return { variant: 'warn', label: 'Stale' };
    case 'circuit-open':
      return { variant: 'warn', label: 'Circuit Open' };
    case 'unavailable':
      return { variant: 'danger', label: 'Unavailable' };
    case 'denied':
      return { variant: 'danger', label: 'Denied' };
    case 'unknown':
    default:
      return { variant: 'neutral', label: 'Unknown' };
  }
}

export function mapListenerVariant(
  listenerState: RouteSummary['listenerState'],
): { variant: StatusVariant; label: string } {
  switch (listenerState) {
    case 'bound':
      return { variant: 'ok', label: 'Bound' };
    case 'starting':
      return { variant: 'info', label: 'Starting' };
    case 'bind-failed':
      return { variant: 'danger', label: 'Bind Failed' };
    case 'disabled':
    default:
      return { variant: 'neutral', label: 'Disabled' };
  }
}
