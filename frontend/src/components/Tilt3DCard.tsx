import { useState, type ReactNode } from 'react';

interface Tilt3DCardProps {
  children: ReactNode;
  className?: string;
  intensity?: number;
}

export default function Tilt3DCard({
  children,
  className = '',
  intensity = 6,
}: Tilt3DCardProps) {
  const [tilt, setTilt] = useState({ rx: 0, ry: 0, gx: 50, gy: 50, hovered: false });

  function handleMouseMove(e: React.MouseEvent<HTMLDivElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    setTilt({
      rx: Number(((0.5 - py) * intensity).toFixed(2)),
      ry: Number(((px - 0.5) * intensity).toFixed(2)),
      gx: Math.round(px * 100),
      gy: Math.round(py * 100),
      hovered: true,
    });
  }

  function handleMouseLeave() {
    setTilt({ rx: 0, ry: 0, gx: 50, gy: 50, hovered: false });
  }

  return (
    <div
      className="perspective-1200"
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
    >
      <div
        style={{
          transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg) translateZ(${
            tilt.hovered ? '6px' : '0px'
          })`,
        }}
        className={`relative preserve-3d overflow-hidden transition-transform duration-200 ease-out ${className}`}
      >
        <div
          aria-hidden="true"
          style={{
            background: tilt.hovered
              ? `radial-gradient(circle at ${tilt.gx}% ${tilt.gy}%, rgba(15, 93, 73, 0.10), transparent 62%)`
              : 'none',
          }}
          className="pointer-events-none absolute inset-0 transition-opacity duration-200"
        />
        <div className="relative z-10">{children}</div>
      </div>
    </div>
  );
}
