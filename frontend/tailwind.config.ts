import type { Config } from 'tailwindcss';

const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // "Verdant Paper" — warm alabaster canvas, deep pine primary, terracotta accent.
        canvas: {
          DEFAULT: '#F7F5EF',
          alt: '#F1EDE3',
          deep: '#E9E3D5',
        },
        surface: '#FFFFFF',
        ink: {
          DEFAULT: '#16211C',
          soft: '#3D4B44',
          muted: '#66746C',
          faint: '#8E9992',
        },
        line: {
          DEFAULT: '#E5DFD2',
          strong: '#D4CCBB',
        },
        pine: {
          50: '#EDF5F1',
          100: '#D8EAE2',
          200: '#B3D5C6',
          300: '#82B8A3',
          400: '#4E967C',
          500: '#23775F',
          600: '#0F5D49',
          700: '#0C4A3B',
          800: '#0A3B30',
          900: '#082E26',
        },
        clay: {
          50: '#FCF3ED',
          100: '#F8E1D2',
          200: '#F1C2A5',
          300: '#E59B74',
          400: '#D97848',
          500: '#C45A2D',
          600: '#A34622',
          700: '#82371C',
        },
        allow: {
          DEFAULT: '#0E7A55',
          soft: '#E8F5EE',
        },
        warn: {
          DEFAULT: '#B45309',
          soft: '#FDF3E3',
        },
        deny: {
          DEFAULT: '#B42318',
          soft: '#FCEEEC',
        },
      },
      boxShadow: {
        card: '0 1px 2px rgba(22, 33, 28, 0.04), 0 14px 36px -24px rgba(22, 33, 28, 0.28)',
        lift: '0 2px 4px rgba(22, 33, 28, 0.04), 0 28px 56px -28px rgba(12, 74, 59, 0.35)',
        glow: '0 0 0 1px rgba(15, 93, 73, 0.10), 0 24px 60px -28px rgba(15, 93, 73, 0.38)',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['"Instrument Serif"', 'Georgia', 'Cambria', 'serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};

export default config;
