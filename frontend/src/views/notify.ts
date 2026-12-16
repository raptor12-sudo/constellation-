import { LoaderCircle, Save, Send, X } from 'lucide';
import { api, ApiError } from '../api';
import type { NotifyChannel, NotifyConfig, NotifyKind, Severity } from '../types';
import { h, icon } from '../util/dom';
import { toast } from './toast';

interface ChannelDef {
  kind: NotifyKind;
  title: string;
  desc: string;
  url: { label: string; placeholder: string };
  topic?: boolean;
  token: { label: string; required?: boolean };
}

const CHANNELS: ChannelDef[] = [
  {
    kind: 'ntfy',
    title: 'ntfy',
    desc: 'Notifications sur téléphone avec l’application ntfy, via ntfy.sh ou votre propre serveur.',
    url: { label: 'Serveur', placeholder: 'https://ntfy.sh' },
    topic: true,
    token: { label: 'Jeton d’accès (facultatif)' },
  },
  {
    kind: 'gotify',
    title: 'Gotify',
    desc: 'Votre serveur Gotify : créez une application et copiez son jeton.',
    url: { label: 'Serveur', placeholder: 'http://gotify.lan' },
    token: { label: 'Jeton d’application', required: true },
  },
  {
    kind: 'webhook',
    title: 'Webhook',
    desc: 'Un POST JSON vers l’adresse de votre choix (Home Assistant, n8n, Node-RED, Discord, Slack…). Les champs text et content portent le message.',
    url: { label: 'Adresse', placeholder: 'https://exemple.lan/hooks/constellation' },
    token: { label: 'Jeton Bearer (facultatif)' },
  },
];

const LEVELS: { value: Severity; label: string }[] = [
  { value: 'critical', label: 'Critiques uniquement' },
  { value: 'warning', label: 'Attention et critiques' },
  { value: 'info', label: 'Toutes, informations comprises' },
];

const strong = 'font-weight:500;color:var(--color-text-strong)';

/** Settings → Notifications: ntfy, Gotify and webhook channels for alerts. */
export function createNotifySection(): HTMLElement {
  const root = h('section.field-group.notify-section', { id: 'notifications' });
  let saved: NotifyConfig | null = null;
  let draft: NotifyConfig | null = null;
  let busy: NotifyKind | 'save' | null = null;

  const dirty = (): boolean => JSON.stringify(saved) !== JSON.stringify(draft);
  const errorText = (e: unknown): string => (e instanceof ApiError ? e.message : 'Erreur inattendue');

  const load = async (): Promise<void> => {
    try {
      saved = await api.notifications();
      draft = structuredClone(saved);
      render();
    } catch (e) {
      root.replaceChildren(h('h3', {}, 'Notifications'), h('p.field-error', {}, errorText(e)));
    }
  };

  const save = async (): Promise<void> => {
    if (!draft) return;
    busy = 'save';
    render();
    try {
      saved = await api.saveNotifications(draft);
      draft = structuredClone(saved);
      toast('ok', 'Notifications enregistrées');
    } catch (e) {
      toast('error', 'Enregistrement refusé', errorText(e));
    }
    busy = null;
    render();
  };

  const test = async (kind: NotifyKind): Promise<void> => {
    if (!draft) return;
    busy = kind;
    render();
    try {
      await api.testNotification(kind, draft);
      toast('ok', 'Notification de test envoyée', 'Vérifiez qu’elle est bien arrivée.');
    } catch (e) {
      toast('error', 'Envoi impossible', errorText(e));
    }
    busy = null;
    render();
  };

  function channelCard(def: ChannelDef, ch: NotifyChannel): HTMLElement {
    const on = h('input', { type: 'checkbox', role: 'switch', checked: ch.enabled, 'aria-label': `Activer ${def.title}` }) as HTMLInputElement;
    on.addEventListener('change', () => {
      ch.enabled = on.checked;
      render();
    });
    const url = h('input.input', { type: 'url', value: ch.url, placeholder: def.url.placeholder, 'aria-label': `${def.title} : ${def.url.label}`, spellcheck: false }) as HTMLInputElement;
    url.addEventListener('input', () => {
      ch.url = url.value;
      refreshSave();
    });
    const topic = def.topic
      ? (h('input.input', { value: ch.topic, placeholder: 'constellation-maison-x7k2', 'aria-label': 'ntfy : sujet', spellcheck: false, maxlength: 64 }) as HTMLInputElement)
      : null;
    topic?.addEventListener('input', () => {
      ch.topic = topic.value;
      refreshSave();
    });
    const stored = ch.token_set && ch.token == null;
    const token = h('input.input', {
      type: 'password',
      autocomplete: 'off',
      value: ch.token ?? '',
      placeholder: stored ? 'Jeton enregistré : laisser vide pour le garder' : def.token.required ? 'Obligatoire' : '',
      'aria-label': `${def.title} : ${def.token.label}`,
    }) as HTMLInputElement;
    token.addEventListener('input', () => {
      // null keeps the stored token; "" (Effacer) removes it.
      ch.token = token.value === '' ? null : token.value;
      refreshSave();
    });
    const clear = stored
      ? h(
          'button.btn.btn-ghost.btn-sm',
          {
            type: 'button',
            onclick: () => {
              ch.token = '';
              ch.token_set = false;
              render();
            },
          },
          icon(X),
          'Effacer le jeton',
        )
      : null;
    const testBtn = h(
      'button.btn.btn-sm',
      { type: 'button', disabled: busy !== null || !ch.url.trim(), onclick: () => void test(def.kind) },
      icon(busy === def.kind ? LoaderCircle : Send, busy === def.kind ? 'spin' : ''),
      'Tester',
    );
    const field = (label: string, input: HTMLElement, extra?: HTMLElement | null): HTMLElement => h('label.notify-field', {}, h('span', {}, label), h('div.field-row', {}, input, extra ?? null));
    return h(
      `div.card.notify-channel${ch.enabled ? '.on' : ''}`,
      {},
      h('div.check-row', {}, h('div', {}, h('div', { style: strong }, def.title), h('div.hint', { style: 'margin:0' }, def.desc)), h('label.switch', {}, on, h('span'))),
      h(
        'div.notify-fields',
        {},
        field(def.url.label, url),
        topic ? field('Sujet', topic) : null,
        field(def.token.label, token, clear),
        topic ? h('p.hint', { style: 'margin:0' }, 'Sur ntfy.sh, tout le monde peut lire un sujet dont il connaît le nom : choisissez un nom difficile à deviner, ou un serveur à vous avec un jeton.') : null,
        h('div.notify-actions', {}, testBtn),
      ),
    );
  }

  let saveBtn: HTMLButtonElement | null = null;
  const refreshSave = (): void => {
    if (saveBtn) saveBtn.disabled = busy !== null || !dirty();
  };

  function render(): void {
    const d = draft;
    if (!d) return;
    const level = h('select.input.select', { 'aria-label': 'Alertes envoyées', style: 'width:auto' }, LEVELS.map((l) => h('option', { value: l.value, selected: d.min_severity === l.value }, l.label))) as HTMLSelectElement;
    level.addEventListener('change', () => {
      d.min_severity = level.value as Severity;
      refreshSave();
    });
    const resolve = h('input', { type: 'checkbox', role: 'switch', checked: d.on_resolve, 'aria-label': 'Prévenir quand une alerte se résout' }) as HTMLInputElement;
    resolve.addEventListener('change', () => {
      d.on_resolve = resolve.checked;
      refreshSave();
    });
    const link = h('input.input', { type: 'url', value: d.link, placeholder: location.origin, 'aria-label': 'Adresse de Constellation', spellcheck: false, style: 'max-width:320px' }) as HTMLInputElement;
    link.addEventListener('input', () => {
      d.link = link.value;
      refreshSave();
    });
    const general = h(
      'div.card',
      {},
      h('div.check-row', {}, h('div', {}, h('div', { style: strong }, 'Alertes envoyées'), h('div.hint', { style: 'margin:0' }, 'Les alertes ouvertes à quelques secondes d’intervalle partent dans un seul message.')), level),
      h('div.check-row', {}, h('div', {}, h('div', { style: strong }, 'Prévenir aussi quand une alerte se résout'), h('div.hint', { style: 'margin:0' }, 'Par exemple quand un appareil critique répond de nouveau.')), h('label.switch', {}, resolve, h('span'))),
      h('div.check-row', {}, h('div', {}, h('div', { style: strong }, 'Adresse de Constellation'), h('div.hint', { style: 'margin:0' }, 'Ouverte quand on touche la notification (facultatif).')), link),
    );
    saveBtn = h('button.btn.btn-primary', { type: 'button', onclick: () => void save() }, icon(busy === 'save' ? LoaderCircle : Save, busy === 'save' ? 'spin' : ''), 'Enregistrer les notifications') as HTMLButtonElement;
    refreshSave();
    root.replaceChildren(
      h('h3', {}, 'Notifications'),
      h('p', {}, 'Recevez les alertes hors de l’interface. Constellation ne contacte que les services que vous activez ici, et seulement quand une alerte part.'),
      general,
      ...CHANNELS.map((def) => channelCard(def, d[def.kind])),
      h('div.notify-save', {}, saveBtn),
    );
  }

  root.append(h('h3', {}, 'Notifications'), h('p.hint', {}, 'Chargement…'));
  void load();
  return root;
}
