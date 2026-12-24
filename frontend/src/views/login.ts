import { api, ApiError } from '../api';
import { h } from '../util/dom';
import { brandMark } from './brand';

export const MIN_PASSWORD = 12;

function message(e: unknown): string {
  if (!(e instanceof ApiError)) return 'Connexion impossible.';
  if (e.status === 429) return 'Trop de tentatives. Réessayez dans une minute.';
  if (e.status === 401) return 'Identifiant ou mot de passe incorrect.';
  return e.message;
}

/** A card with fields and one button; `submit` throws to show its message and stay on the page. */
function page(root: HTMLElement, intro: string, fields: Node[], action: string, focus: HTMLElement, submit: () => Promise<void>): Promise<void> {
  return new Promise((resolve) => {
    const err = h('div.login-error', { role: 'alert' });
    const btn = h('button.btn.btn-primary', { type: 'submit' }, action);
    const form = h(
      'form.login-card.card',
      {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          btn.disabled = true;
          err.textContent = '';
          try {
            await submit();
            resolve();
          } catch (ex) {
            err.textContent = ex instanceof ApiError || !(ex instanceof Error) ? message(ex) : ex.message;
            btn.disabled = false;
          }
        },
      },
      h('div.brand', {}, brandMark(), h('span', {}, 'Constellation')),
      h('p', {}, intro),
      ...fields,
      btn,
      err,
    );
    root.replaceChildren(h('main.login', {}, form));
    requestAnimationFrame(() => focus.focus());
  });
}

const newPassword = (name: string): HTMLInputElement =>
  h('input.input', { name, type: 'password', autocomplete: 'new-password', required: true, minlength: String(MIN_PASSWORD) });

/** Throws the message to show when both entries differ or are too short. */
export function checkNewPassword(password: string, again: string): void {
  if ([...password].length < MIN_PASSWORD) throw new Error(`Le mot de passe doit contenir au moins ${MIN_PASSWORD} caractères.`);
  if (password !== again) throw new Error('Les deux mots de passe sont différents.');
}

/** Full-page login form; resolves once signed in. */
export function showLogin(root: HTMLElement): Promise<void> {
  const user = h('input.input', { name: 'username', autocomplete: 'username', required: true, value: 'admin' });
  const pass = h('input.input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const remember = h('input', { type: 'checkbox', name: 'remember' });
  return page(
    root,
    'Connectez-vous pour accéder à la carte du réseau.',
    [h('label', {}, 'Identifiant', user), h('label', {}, 'Mot de passe', pass), h('label.login-remember', {}, remember, 'Rester connecté 30 jours')],
    'Se connecter',
    pass,
    async () => {
      try {
        await api.login(user.value.trim(), pass.value, remember.checked);
      } catch (e) {
        pass.select();
        throw e;
      }
    },
  );
}

/** First start: chooses the password, then signs in with it. */
export function showSetup(root: HTMLElement): Promise<void> {
  const code = h('input.input', { name: 'code', autocomplete: 'one-time-code', required: true, spellcheck: 'false', autocapitalize: 'characters', placeholder: 'XXXX-XXXX-XXXX' });
  const pass = newPassword('new-password');
  const again = newPassword('confirm-password');
  return page(
    root,
    'Premier démarrage : choisissez le mot de passe de Constellation.',
    [
      h('label', {}, 'Code affiché dans le journal du service', code),
      h('div.hint', {}, 'Raspberry Pi : ', h('code', {}, 'sudo journalctl -u constellation'), h('br'), 'Docker : ', h('code', {}, 'docker logs constellation')),
      h('label', {}, `Mot de passe (${MIN_PASSWORD} caractères au moins)`, pass),
      h('label', {}, 'Encore une fois', again),
    ],
    'Enregistrer et se connecter',
    code,
    async () => {
      checkNewPassword(pass.value, again.value);
      const { username } = await api.setup(code.value, pass.value);
      await api.login(username, pass.value, false);
    },
  );
}
