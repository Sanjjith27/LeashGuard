import type { Config } from 'tailwindcss';

const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        arctic: {
          shell: '#0F172A',
          accent: '#0E7490',
          highlight: '#0891B2',
          tint: '#F0F9FF',
        },
        semantic: {
          allow: '#047857',
          escalate: '#B45309',
          deny: '#B91C1C',
        },
        obsidian: {
          950: '#070B14',
          900: '#0B1120',
          850: '#0F172A',
          800: '#131C31',
          700: '#1B2740',
          600: '#27355A',
        },
      },
      // Dark-mode elevation: a subtle top-edge highlight plus a soft diffuse
      // shadow. No coloured glows.
      boxShadow: {
        glow: 'inset 0 1px 0 rgba(255, 255, 255, 0.05)',
        card: 'inset 0 1px 0 rgba(255, 255, 255, 0.04), 0 8px 24px -16px rgba(0, 0, 0, 0.6)',
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};

export default config;
