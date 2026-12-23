import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import CursorGlow from './components/CursorGlow';
import { ThemeProvider } from './lib/theme';
import './index.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider>
      <App />
      <CursorGlow />
    </ThemeProvider>
  </StrictMode>
);
