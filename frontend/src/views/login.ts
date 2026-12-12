import { api, ApiError, setToken } from '../api';
import { h } from '../util/dom';
import { brandMark } from './brand';

/** Full-page login form; resolves once a token is stored. */
export function showLogin(root: HTMLElement): Promise<void> {
  return new Promise((resolve) => {
    const user = h('input.input', { name: 'username', autocomplete: 'username', required: true, value: 'admin' });
    const pass = h('input.input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const err = h('div.login-error', { role: 'alert' });
    const btn = h('button.btn.btn-primary', { type: 'submit' }, 'Se connecter');
    const form = h(
      'form.login-card.card',
      {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          btn.disabled = true;
          err.textContent = '';
          try {
            const r = await api.login(user.value.trim(), pass.value);
            setToken(r.token);
            resolve();
          } catch (ex) {
            err.textContent =
              ex instanceof ApiError && ex.status === 429
                ? 'Trop de tentatives. Réessayez dans une minute.'
                : ex instanceof ApiError && ex.status === 401
                  ? 'Identifiant ou mot de passe incorrect.'
                  : ex instanceof ApiError
                    ? ex.message
                    : 'Connexion impossible.';
            btn.disabled = false;
            pass.select();
          }
        },
      },
      h('div.brand', {}, brandMark(), h('span', {}, 'Constellation')),
      h('p', {}, 'Connectez-vous pour accéder à la carte du réseau.'),
      h('label', {}, 'Identifiant', user),
      h('label', {}, 'Mot de passe', pass),
      btn,
      err,
    );
    root.replaceChildren(h('main.login', {}, form));
    requestAnimationFrame(() => pass.focus());
  });
}
