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
      },
    },
  },
  plugins: [],
};

export default config;
