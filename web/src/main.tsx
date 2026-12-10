import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { ToastProvider } from './components/ui';
import { I18nProvider } from './i18n';
import { AppProvider } from './lib/app';
import { applyTheme, readThemePref } from './lib/theme';
import './styles.css';

applyTheme(readThemePref());

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <I18nProvider>
      <ToastProvider>
        <AppProvider>
          <App />
        </AppProvider>
      </ToastProvider>
    </I18nProvider>
  </StrictMode>,
);
