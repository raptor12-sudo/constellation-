import './styles/fonts.css';
import './styles/tokens.css';
import './styles/base.css';
import './styles/layout.css';
import './styles/components.css';
import { api, setUnauthorizedHandler } from './api';
import { startRouter } from './router';
import { connect, reloadState } from './sse';
import { h } from './util/dom';
import { showLogin, showSetup } from './views/login';
import { mountShell } from './views/shell';
import { initTheme } from './util/theme';

async function boot(root: HTMLElement): Promise<void> {
  let auth = { enabled: false, setup: false };
  try {
    auth = await api.authConfig();
  } catch {
    root.replaceChildren(h('main.login', {}, h('div.login-card.card', {}, h('p', {}, 'Serveur Constellation injoignable. Nouvel essai dans 5 s…'))));
    window.setTimeout(() => void boot(root), 5000);
    return;
  }
  let user: string | null = null;
  if (auth.enabled) {
    if (auth.setup) await showSetup(root);
    try {
      user = (await api.me()).username;
    } catch {
      await showLogin(root);
      user = (await api.me().catch(() => ({ username: null }))).username;
    }
    setUnauthorizedHandler(() => location.reload());
  }
  mountShell(root, { authEnabled: auth.enabled, user });
  startRouter();
  await reloadState();
  void connect();
}

initTheme();
// Versions up to 0.16 kept the session here, readable by any script.
try {
  localStorage.removeItem('constellation.token');
} catch {
  /* storage blocked: nothing was kept */
}
const root = document.querySelector<HTMLDivElement>('#app');
if (root) void boot(root);
