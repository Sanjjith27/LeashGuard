import type { Config } from 'tailwindcss';

const color = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: {
          DEFAULT: color('canvas'),
          alt: color('canvas-alt'),
          deep: color('canvas-deep'),
        },
        surface: color('surface'),
        ink: {
          DEFAULT: color('ink'),
          soft: color('ink-soft'),
          muted: color('ink-muted'),
          faint: color('ink-faint'),
        },
        line: {
          DEFAULT: color('line'),
          strong: color('line-strong'),
        },
        pine: {
          50: color('pine-50'),
          100: color('pine-100'),
          200: color('pine-200'),
          300: color('pine-300'),
          400: color('pine-400'),
          500: color('pine-500'),
          600: color('pine-600'),
          700: color('pine-700'),
          800: color('pine-800'),
          900: color('pine-900'),
          solid: color('pine-solid'),
          'solid-hover': color('pine-solid-hover'),
        },
        clay: {
          50: color('clay-50'),
          100: color('clay-100'),
          200: color('clay-200'),
          300: color('clay-300'),
          400: color('clay-400'),
          500: color('clay-500'),
          600: color('clay-600'),
          700: color('clay-700'),
          solid: color('clay-solid'),
          'solid-hover': color('clay-solid-hover'),
        },
        allow: {
          DEFAULT: color('allow'),
          soft: color('allow-soft'),
        },
        warn: {
          DEFAULT: color('warn'),
          soft: color('warn-soft'),
          solid: color('warn-solid'),
        },
        deny: {
          DEFAULT: color('deny'),
          soft: color('deny-soft'),
        },
        // Kept dark in both themes so the landing-page terminal stays legible.
        terminal: {
          DEFAULT: color('terminal'),
          ink: color('terminal-ink'),
          body: color('terminal-body'),
          soft: color('terminal-soft'),
          line: color('terminal-line'),
        },
        overlay: color('overlay'),
        'cta-accent': '#F6C8A8',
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
