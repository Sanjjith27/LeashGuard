import { Moon, Sun } from 'lucide-react';
import { useTheme } from '../lib/theme';

interface ThemeToggleProps {
  className?: string;
}

/**
 * Sun/moon switch with a macOS-style crossfade: the outgoing icon lifts, spins
 * and shrinks while the incoming one settles in from the opposite direction.
 */
export default function ThemeToggle({ className = '' }: ThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === 'dark';
  const label = isDark ? 'Switch to light mode' : 'Switch to dark mode';

  return (
    <button
      type="button"
      role="switch"
      aria-checked={isDark}
      aria-label={label}
      title={label}
      onClick={toggleTheme}
      className={`theme-toggle ${className}`}
    >
      <Sun className="theme-toggle-icon theme-toggle-sun" aria-hidden="true" />
      <Moon className="theme-toggle-icon theme-toggle-moon" aria-hidden="true" />
    </button>
  );
}
