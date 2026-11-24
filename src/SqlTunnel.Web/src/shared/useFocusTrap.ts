import { useEffect, useRef, type RefObject } from 'react';

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

/**
 * Returns all currently focusable elements inside a container in DOM order.
 */
export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
    if (el.hasAttribute('disabled') || el.getAttribute('aria-hidden') === 'true') {
      return false;
    }
    if (typeof window !== 'undefined') {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') {
        return false;
      }
    }
    return true;
  });
}

export interface UseFocusTrapOptions {
  open: boolean;
  containerRef: RefObject<HTMLElement | null>;
  initialFocusRef?: RefObject<HTMLElement | null>;
  onEscape?: () => void;
  canEscape?: boolean;
}

/**
 * Traps Tab/Shift+Tab focus inside a modal dialog container, handles Escape dismissal
 * via stable refs (so inline callbacks during background polling never steal focus),
 * and restores focus to the triggering element on close/unmount.
 */
export function useFocusTrap({
  open,
  containerRef,
  initialFocusRef,
  onEscape,
  canEscape = true,
}: UseFocusTrapOptions): void {
  const onEscapeRef = useRef(onEscape);
  onEscapeRef.current = onEscape;

  const canEscapeRef = useRef(canEscape);
  canEscapeRef.current = canEscape;

  const initialFocusRefRef = useRef(initialFocusRef);
  initialFocusRefRef.current = initialFocusRef;

  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) {
      return undefined;
    }

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const container = containerRef.current;
    if (container) {
      const focusable = getFocusableElements(container);
      const preferred = initialFocusRefRef.current?.current;
      const target =
        preferred && container.contains(preferred) && focusable.includes(preferred)
          ? preferred
          : (focusable[0] ?? container);
      target.focus();
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (canEscapeRef.current && onEscapeRef.current) {
          event.preventDefault();
          onEscapeRef.current();
        }
        return;
      }

      if (event.key === 'Tab') {
        const currentContainer = containerRef.current;
        if (!currentContainer) {
          return;
        }
        const focusable = getFocusableElements(currentContainer);
        if (focusable.length === 0) {
          event.preventDefault();
          currentContainer.focus();
          return;
        }

        const first = focusable[0]!;
        const last = focusable[focusable.length - 1]!;
        const active = document.activeElement;

        if (
          event.shiftKey &&
          (active === first || active === currentContainer || !currentContainer.contains(active))
        ) {
          event.preventDefault();
          last.focus();
        } else if (
          !event.shiftKey &&
          (active === last || !currentContainer.contains(active))
        ) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      if (previousFocusRef.current && previousFocusRef.current.isConnected) {
        previousFocusRef.current.focus();
      }
      previousFocusRef.current = null;
    };
  }, [open, containerRef]);
}
