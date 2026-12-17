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
      boxShadow: {
        glow: '0 0 0 1px rgba(34, 211, 238, 0.12), 0 20px 60px -20px rgba(34, 211, 238, 0.25)',
        card: '0 20px 50px -30px rgba(0, 0, 0, 0.9)',
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};

export default config;
