import { useCallback, useRef } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';

export type DockOrientation = 'vertical' | 'horizontal' | 'grid';

interface DockOptions {
  orientation?: DockOrientation;
  /** Distance in px from an item's center where magnification starts. */
  range?: number;
  /** Scale at the pointer center. */
  maxScale?: number;
}

function smoothstep(value: number): number {
  const t = Math.min(1, Math.max(0, value));
  return t * t * (3 - 2 * t);
}

/**
 * macOS-dock style proximity magnification. Items marked with `data-dock-item`
 * grow and lift as the pointer nears them; everything resets on pointer leave.
 * Motion is skipped for touch input and prefers-reduced-motion users.
 */
export function useDockMagnify<T extends HTMLElement>({
  orientation = 'horizontal',
  range = 130,
  maxScale = 1.3,
}: DockOptions = {}) {
  const containerRef = useRef<T | null>(null);

  const reset = useCallback(() => {
    const container = containerRef.current;
    if (!container) return;
    container.querySelectorAll<HTMLElement>('[data-dock-item]').forEach((item) => {
      item.style.removeProperty('--dock-scale');
      item.style.removeProperty('--dock-x');
      item.style.removeProperty('--dock-y');
    });
  }, []);

  const onPointerMove = useCallback(
    (event: ReactPointerEvent<HTMLElement>) => {
      if (event.pointerType === 'touch') return;
      const container = containerRef.current;
      if (!container) return;
      if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;

      container.querySelectorAll<HTMLElement>('[data-dock-item]').forEach((item) => {
        const rect = item.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) return;
        const centerX = rect.left + rect.width / 2;
        const centerY = rect.top + rect.height / 2;
        const distance =
          orientation === 'vertical'
            ? Math.abs(event.clientY - centerY)
            : orientation === 'horizontal'
              ? Math.abs(event.clientX - centerX)
              : Math.hypot(event.clientX - centerX, event.clientY - centerY);
        const eased = smoothstep(1 - distance / range);
        const scale = 1 + (maxScale - 1) * eased;
        const shift = eased * (orientation === 'vertical' ? 4 : 7);

        item.style.setProperty('--dock-scale', scale.toFixed(3));
        item.style.setProperty('--dock-x', orientation === 'vertical' ? `${shift.toFixed(1)}px` : '0px');
        item.style.setProperty('--dock-y', orientation === 'vertical' ? '0px' : `-${shift.toFixed(1)}px`);
      });
    },
    [maxScale, orientation, range]
  );

  const onPointerLeave = useCallback(() => reset(), [reset]);

  return {
    containerRef,
    dockHandlers: {
      onPointerMove,
      onPointerLeave,
      onPointerCancel: onPointerLeave,
    },
  };
}
