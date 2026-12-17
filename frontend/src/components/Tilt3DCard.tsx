import type { ReactNode } from 'react';

interface Tilt3DCardProps {
  children: ReactNode;
  className?: string;
  /** Kept for API compatibility; cards no longer tilt with the pointer. */
  intensity?: number;
}

/**
 * Card surface. It used to tilt in 3D with the pointer; that was decorative
 * motion on product chrome, so the card is now a static L1 surface. The name
 * and props are unchanged so callers keep working.
 */
export default function Tilt3DCard({ children, className = '' }: Tilt3DCardProps) {
  return <div className={`relative overflow-hidden ${className}`}>{children}</div>;
}
