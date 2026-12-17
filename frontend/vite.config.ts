import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  // Read LEASHGUARD_APPROVER_TOKEN from the shell or the repo-root .env. It is
  // attached to proxied API requests on the dev server only and never shipped
  // in the browser bundle (it is not a VITE_* variable).
  const env = loadEnv(mode, '..', 'LEASHGUARD_APPROVER_');
  const approverToken = env.LEASHGUARD_APPROVER_TOKEN;

  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        '/api': {
          target: 'http://localhost:8000',
          changeOrigin: true,
          headers: approverToken ? { 'X-Approver-Token': approverToken } : undefined,
        },
        '/health': {
          target: 'http://localhost:8000',
          changeOrigin: true,
        },
      },
    },
  };
});
