import { LogOut } from 'lucide';
import { api, ApiError } from '../api';
import type { Session } from '../types';
import { h, icon } from '../util/dom';
import { dateTime, timeAgo } from '../util/format';
import { checkNewPassword } from './login';
import { toast } from './toast';

export interface AccountInfo {
  authEnabled: boolean;
  user: string | null;
}

/** "Firefox sur Windows" from a User-Agent; empty when unknown. */
export function browserName(agent: string): string {
  const find = (list: [RegExp, string][]): string => list.find(([re]) => re.test(agent))?.[1] ?? '';
  const browser = find([[/Edg/, 'Edge'], [/OPR\//, 'Opera'], [/Firefox|FxiOS/, 'Firefox'], [/Chrome|CriOS/, 'Chrome'], [/Safari/, 'Safari'], [/curl/, 'curl']]);
  const system = find([[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'], [/Mac OS X/, 'Mac'], [/Linux/, 'Linux']]);
  return browser && system ? `${browser} sur ${system}` : browser || system;
}

const title = (text: string, color = '--color-text-strong'): HTMLElement => h('div', { style: `font-weight:500;color:var(${color})` }, text);
const hint = (text: string): HTMLElement => h('div.hint', { style: 'margin:0' }, text);

/** Settings section: sign out, change the password, open sessions. Built once: it keeps what is typed. */
export function createAccountSection(account: AccountInfo): HTMLElement {
  if (!account.authEnabled)
    return h(
      'section.field-group',
      {},
      h('h3', {}, 'Compte et accès'),
      h('div.card', {}, h('div.check-row', {}, h('div', {}, title('Démo sans mot de passe', '--color-status-warning-text'), hint('Le réseau est simulé : il n’y a rien à protéger. Une vraie installation demande toujours un mot de passe.')))),
    );

  const list = h('div', {});
  const row = (s: Session): HTMLElement =>
    h(
      'div.check-row',
      {},
      h('div', {}, title((browserName(s.agent) || 'Navigateur inconnu') + (s.current ? ' (cette session)' : '')), hint(`${s.ip} · active ${timeAgo(s.last_seen)} · se termine le ${dateTime(s.expires)}`)),
      s.current
        ? null
        : h('button.btn.btn-sm', {
            'aria-label': `Fermer la session ${browserName(s.agent)} ${s.ip}`,
            onclick: async () => {
              try {
                await api.closeSession(s.id);
                toast('ok', 'Session fermée');
              } catch (e) {
                toast('error', 'Session non fermée', e instanceof ApiError ? e.message : undefined);
              }
              await load();
            },
          }, 'Fermer'),
    );
  const load = async (): Promise<void> => {
    try {
      list.replaceChildren(...(await api.sessions()).map(row));
    } catch (e) {
      list.replaceChildren(h('div.check-row', {}, hint(e instanceof ApiError ? e.message : 'Sessions indisponibles')));
    }
  };
  void load();

  const input = (name: string, autocomplete: string): HTMLInputElement => h('input.input', { name, type: 'password', autocomplete, required: true });
  const current = input('current-password', 'current-password');
  const next = input('new-password', 'new-password');
  const again = input('confirm-password', 'new-password');
  const err = h('div.field-error', { role: 'alert' });
  const btn = h('button.btn', { type: 'submit' }, 'Changer le mot de passe');
  const form = h(
    'form.password-form',
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.textContent = '';
        btn.disabled = true;
        try {
          checkNewPassword(next.value, again.value);
          await api.changePassword(current.value, next.value);
          location.reload();
        } catch (ex) {
          err.textContent = ex instanceof ApiError && ex.status === 429 ? 'Trop de tentatives. Réessayez dans une minute.' : ex instanceof Error ? ex.message : '';
          btn.disabled = false;
        }
      },
    },
    // Tells password managers which account this is.
    h('input', { type: 'text', name: 'username', autocomplete: 'username', value: account.user ?? '', hidden: true, readonly: true }),
    h('label', {}, 'Mot de passe actuel', current),
    h('label', {}, 'Nouveau mot de passe (12 caractères au moins)', next),
    h('label', {}, 'Encore une fois', again),
    err,
    h('div.hint', { style: 'margin:0' }, 'Toutes les sessions seront fermées, celle-ci comprise.'),
    btn,
  );

  return h(
    'section.field-group',
    {},
    h('h3', {}, 'Compte et accès'),
    h('p', {}, 'Constellation a un seul compte, partagé par ceux qui l’administrent.'),
    h(
      'div.card',
      {},
      h('div.check-row', {}, h('div', {}, title(`Connecté : ${account.user ?? 'administrateur'}`), hint('Mot de passe oublié : « constellation reset-password » sur la machine.')), h('button.btn.btn-sm', { onclick: () => void signOut() }, icon(LogOut), 'Se déconnecter')),
      h('details.password-change', {}, h('summary', {}, 'Changer le mot de passe'), form),
    ),
    h('p', { style: 'margin-top:var(--space-4)' }, 'Sessions ouvertes'),
    h('div.card', {}, list),
  );
}

/** Closes the session on the server, then shows the sign-in page. */
export async function signOut(): Promise<void> {
  try {
    await api.logout();
    location.reload();
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) toast('error', 'Déconnexion impossible', e instanceof ApiError ? e.message : undefined);
  }
}
