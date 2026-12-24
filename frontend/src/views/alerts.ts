import { Bell, BellOff, Check, CircleAlert, History, Info, ShieldAlert, TriangleAlert, Wrench } from 'lucide';
import { api, ApiError } from '../api';
import { deviceById, state, subscribe } from '../state';
import type { Alert, Net, NotifyConfig, Severity } from '../types';
import { h, icon, keepFocus, setChildren } from '../util/dom';
import { deviceName, netLabel, plural, timeAgo } from '../util/format';
import { disableNotify, enableNotify, notifyEnabled, notifySupported } from '../util/notify';
import { SEV_ORDER } from '../util/security';
import { isMuted, SECURITY_KINDS } from '../util/todo';
import { openMenu } from './menu';
import { sevMark } from './page-kit';
import { toast } from './toast';

const SEV_LABEL: Record<Severity, string> = { critical: 'Critique', warning: 'Attention', info: 'Info' };
const SEV_ICON = { critical: CircleAlert, warning: TriangleAlert, info: Info };

const KIND_LABEL: Record<string, string> = {
  critical_down: 'Injoignable',
  service_down: 'Service arrêté',
  risky_port: 'Port sensible',
  new_on_critical: 'Appareil inconnu',
  ip_conflict: 'Conflit d’IP',
  gateway_spoof: 'Usurpation ARP',
  gateway_mac_changed: 'Passerelle',
  cert_expiry: 'Certificat',
};

const RULES: [string, string][] = [
  ['Machine critique injoignable', 'Une machine marquée critique ne répond plus depuis plus de 2 minutes.'],
  ['Service arrêté', 'Un port d’une machine critique s’est fermé et n’est pas revenu.'],
  ['Port sensible ouvert', 'Telnet, RDP, SMB, une base de données… apparu après le premier scan approfondi.'],
  ['Appareil inconnu sur réseau critique', 'Un appareil non validé a été vu récemment sur un réseau marqué critique.'],
  ['Conflit d’adresse IP', 'Deux adresses MAC répondent pour la même IP sur la même période.'],
  ['Usurpation ARP de la passerelle', 'Plusieurs MAC répondent pour la passerelle : interception possible.'],
  ['MAC de la passerelle changée', 'La passerelle a changé de MAC sans chevauchement (remplacement ?).'],
];

let cache: { all: boolean; at: number; rows: Alert[] } | null = null;

/** Live alerts for one device (shared cache, refreshed when the state changes). */
export async function alertsFor(deviceId: string): Promise<Alert[]> {
  const rows = await loadAlerts(false);
  return rows.filter((a) => a.device_id === deviceId);
}

async function loadAlerts(all: boolean): Promise<Alert[]> {
  const version = state.snapshot?.version ?? 0;
  if (cache && cache.all === all && cache.at === version) return cache.rows;
  const rows = await api.alerts(all);
  cache = { all, at: version, rows };
  return rows;
}

/** Read-only alert, for the device card and the history. */
export function alertItem(a: Alert): HTMLElement {
  const sec = SECURITY_KINDS.has(a.kind);
  return h(
    `li.alert-item.${a.severity}`,
    { class: a.status },
    h('span.sev', { title: SEV_LABEL[a.severity] }, icon(sec ? ShieldAlert : SEV_ICON[a.severity])),
    h(
      'div.body',
      {},
      h('div.t', {}, a.title),
      h('div.d', {}, a.detail),
      h(
        'div.meta',
        {},
        h('span', {}, SEV_LABEL[a.severity]),
        h('span', {}, sec ? 'Sécurité' : 'Disponibilité'),
        h('span', { title: new Date(a.first_ts * 1000).toLocaleString('fr-FR') }, `depuis ${timeAgo(a.first_ts)}`),
        a.status === 'resolved' && a.resolved_ts ? h('span', {}, `résolue ${timeAgo(a.resolved_ts)}`) : null,
        a.status === 'acked' ? h('span', {}, 'ignorée') : null,
      ),
    ),
  );
}

/** What the alert says, without the device name (already in the title of its block). */
function lineText(a: Alert): string {
  const tail = a.title.split(' : ').at(-1) ?? '';
  if (a.kind === 'cert_expiry' && tail !== a.title) return `Port ${a.key.split(':').at(-1)} : ${tail}. ${a.detail}`;
  if (a.kind === 'risky_port') return `${tail}. ${a.detail}`;
  return a.detail;
}

/** Runs a change on the server; the list is reloaded by the state it publishes. */
async function act(what: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
  } catch (e) {
    toast('error', what, e instanceof ApiError ? e.message : undefined);
  }
  cache = null;
}

/** Ignores an alert as shown here; one that is already closed or ignored needs nothing. */
async function ignore(a: Alert): Promise<void> {
  try {
    await api.ackAlert(a.id, a.severity);
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 404)) throw e;
  }
}

/** « 23:40 », or « demain à 22:40 ». */
function endsAt(ts: number): string {
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return d.toDateString() === new Date().toDateString() ? `à ${time}` : `demain à ${time}`;
}

function remaining(until: number): string {
  const min = Math.max(1, Math.ceil(until - Date.now() / 1000) / 60);
  return min < 90 ? `${Math.ceil(min)} min` : `${Math.round(min / 60)} h`;
}

function policyRow(n: Net): HTMLElement {
  const critical = h('input', { type: 'checkbox', role: 'switch', checked: n.policy.critical, 'aria-label': `Réseau critique ${netLabel(n, n.id)}` });
  const dhcp = h('input.input', { type: 'text', value: n.policy.dhcp_servers.join(', '), placeholder: n.gateway ? `Passerelle (${n.gateway})` : 'Passerelle', spellcheck: 'false', 'aria-label': 'Serveurs DHCP autorisés' });
  const save = async (): Promise<void> => {
    const servers = dhcp.value.split(/[\s,;]+/).filter(Boolean);
    if (servers.some((s) => !/^\d{1,3}(\.\d{1,3}){3}$/.test(s))) {
      toast('error', 'Adresse invalide', 'Serveurs DHCP : adresses IPv4 séparées par des virgules.');
      return;
    }
    try {
      await api.savePolicy(n.id, { critical: critical.checked, dhcp_servers: servers });
      toast('ok', 'Politique enregistrée', netLabel(n, n.id));
    } catch (e) {
      toast('error', 'Enregistrement impossible', e instanceof ApiError ? e.message : undefined);
    }
  };
  critical.addEventListener('change', () => void save());
  dhcp.addEventListener('change', () => void save());
  return h(
    'tr',
    {},
    h('td', {}, h('b', {}, netLabel(n, n.id)), n.name && n.name !== netLabel(n, n.id) ? h('div.muted', {}, `Interface ${n.name}`) : null),
    h('td', {}, h('label.switch', {}, critical, h('span'))),
    h('td', {}, dhcp),
  );
}

export function createAlertsView(openDevice: (id: string) => void): HTMLElement {
  let history = false;
  let showIgnored = false;
  let refreshSkipped = false;
  let rows: Alert[] | null = null;
  let error = '';
  let sending: NotifyConfig | null = null;
  const view = h('section.view.view-alerts', { 'aria-label': 'Alertes' });
  const heading = h('h2', { 'aria-live': 'polite' }, 'Alertes');
  const list = h('div.alert-blocks');
  const notifyBtn = h('button.btn');
  const historyBtn = h('button.btn', { 'aria-pressed': 'false' }, icon(History), 'Historique');
  const toChannels = (label: string): HTMLElement =>
    h('a.btn', { href: '#/settings', onclick: () => window.setTimeout(() => document.getElementById('notifications')?.scrollIntoView({ block: 'start' }), 400) }, icon(Bell), label);
  const outgoing = h('span', {}, '…');
  const policies = h('tbody');

  const renderNotify = (): void => {
    const on = notifyEnabled();
    notifyBtn.hidden = !notifySupported();
    setChildren(notifyBtn, icon(on ? Bell : BellOff), on ? 'Dans ce navigateur : activées' : 'Activer dans ce navigateur');
    notifyBtn.setAttribute('aria-pressed', String(on));
  };
  notifyBtn.addEventListener('click', () => {
    if (notifyEnabled()) {
      disableNotify();
      renderNotify();
      return;
    }
    void enableNotify().then((p) => {
      if (p === 'denied') toast('warn', 'Notifications refusées', 'Autorisez-les dans les réglages du navigateur pour ce site.');
      renderNotify();
    });
  });
  historyBtn.addEventListener('click', () => {
    history = !history;
    historyBtn.setAttribute('aria-pressed', String(history));
    void refresh();
  });

  view.append(
    h(
      'div.alerts-page',
      {},
      h('div.alerts-head', {}, heading, h('div.end', {}, historyBtn, toChannels('Notifications'))),
      list,
      h(
        'section.card.alerts-out',
        {},
        h('h3', {}, 'Où vont les alertes'),
        h('p.muted', {}, 'Elles restent sur cette machine. Elles n’en sortent que si vous activez un envoi vers ntfy, Gotify ou un webhook. Envois actifs : ', outgoing, '.'),
        h('div.end', {}, notifyBtn),
      ),
      h(
        'div.alerts-grid',
        {},
        h(
          'section.card',
          {},
          h('h3', {}, 'Réseaux surveillés'),
          h('p.muted', {}, 'Un réseau critique déclenche une alerte pour tout appareil non validé. Les serveurs DHCP autorisés serviront à repérer un DHCP pirate quand la capture passive sera activée.'),
          h('table.policy-table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Réseau'), h('th', {}, 'Critique'), h('th', {}, 'Serveurs DHCP autorisés'))), policies),
        ),
        h(
          'section.card',
          {},
          h('h3', {}, 'Règles'),
          h('p.muted', {}, 'Une alerte s’ouvre quand sa condition est vraie et se ferme seule quand elle ne l’est plus. Une alerte ignorée revient si elle s’aggrave.'),
          h('dl.rules', {}, RULES.flatMap(([t, d]) => [h('dt', {}, t), h('dd', {}, d)])),
        ),
      ),
    ),
  );

  /** One block per device: its worst severity, its alerts, what can be done. */
  function block(deviceId: string | null, alerts: Alert[]): HTMLElement {
    const d = deviceId ? deviceById(deviceId) : undefined;
    const name = d ? deviceName(d) : (deviceId ?? 'Réseau');
    const key = deviceId ?? 'network';
    const acts = h('div.acts');
    if (d) acts.append(h('button.btn', { 'data-k': `see-${key}`, onclick: () => openDevice(d.id) }, 'Voir l’appareil'));
    acts.append(
      h(
        'button.btn',
        {
          'data-k': `ignore-${key}`,
          'aria-label': `Ignorer ${alerts.length > 1 ? `les ${alerts.length} alertes` : 'l’alerte'} de ${name}`,
          onclick: () => void act('Alerte non ignorée', () => Promise.all(alerts.map(ignore))).then(refresh),
        },
        icon(BellOff),
        'Ignorer',
      ),
    );
    if (d && !state.snapshot?.maintenance[d.id]) {
      const btn = h('button.btn', { 'data-k': `maint-${key}`, 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, icon(Wrench), 'Maintenance');
      btn.addEventListener('click', () =>
        openMenu(
          acts,
          btn,
          ([1, 4, 24] as const).map((hours) => ({
            title: `Pendant ${plural(hours, 'heure', 'heures')}`,
            desc: `Reprise automatique ${endsAt(Date.now() / 1000 + hours * 3600)}`,
            run: () => void act('Maintenance non commencée', () => api.startMaintenance(d.id, hours)).then(refresh),
          })),
          'Les alertes de sécurité restent envoyées.',
          // The menu closes on press: redrawing before the click lands would swallow it.
          () => void setTimeout(() => refreshSkipped && render(), 500),
        ),
      );
      acts.append(btn);
    }
    return h(
      'section.alert-block',
      { 'aria-label': name },
      h('div.head', {}, sevMark(alerts[0].severity), h('h3', {}, name), h('span.muted', {}, plural(alerts.length, 'alerte', 'alertes')), acts),
      h(
        'ul',
        {},
        alerts.map((a) =>
          h('li', {}, h('span.muted', {}, KIND_LABEL[a.kind] ?? 'Alerte'), h('span', {}, lineText(a)), h('span.muted', { title: new Date(a.first_ts * 1000).toLocaleString('fr-FR') }, timeAgo(a.first_ts))),
        ),
      ),
    );
  }

  function maintenanceRow(id: string, until: number, waiting: Alert[]): HTMLElement {
    const d = deviceById(id);
    return h(
      'div.alert-fold',
      {},
      icon(Wrench),
      h('span', {}, h('b', {}, d ? deviceName(d) : id), ` est en maintenance encore ${remaining(until)}.`, waiting.length ? ` ${plural(waiting.length, 'alerte en attente', 'alertes en attente')}.` : ''),
      h('button.btn', { 'data-k': `resume-${id}`, onclick: () => void act('Surveillance non reprise', () => api.stopMaintenance(id)).then(refresh) }, 'Reprendre la surveillance'),
      waiting.length ? h('ul', {}, waiting.map((a) => h('li', {}, sevMark(a.severity), h('span', {}, a.title)))) : null,
    );
  }

  function ignoredRow(ignored: Alert[]): HTMLElement {
    return h(
      'div.alert-fold',
      {},
      icon(BellOff),
      h('span', {}, plural(ignored.length, 'alerte ignorée', 'alertes ignorées'), '.'),
      h(
        'button.btn',
        {
          'data-k': 'ignored',
          'aria-expanded': String(showIgnored),
          onclick: () => {
            showIgnored = !showIgnored;
            render();
          },
        },
        showIgnored ? 'Masquer' : 'Voir et rétablir',
      ),
      showIgnored
        ? h(
            'ul',
            {},
            ignored.map((a) =>
              h(
                'li',
                {},
                sevMark(a.severity),
                h('span', {}, a.title),
                h('button.btn', { 'data-k': `restore-${a.id}`, 'aria-label': `Rétablir : ${a.title}`, onclick: () => void act('Alerte non rétablie', () => api.restoreAlert(a.id)).then(refresh) }, 'Rétablir'),
              ),
            ),
          )
        : null,
    );
  }

  function render(): void {
    // An open menu is not taken away by a background refresh.
    refreshSkipped = !!list.querySelector('.menu');
    if (refreshSkipped) return;
    if (!rows) {
      setChildren(list, h('p.empty', {}, error || 'Chargement…'));
      return;
    }
    const snap = state.snapshot;
    const live = rows.filter((a) => a.status !== 'resolved');
    const done = rows.filter((a) => a.status === 'resolved');
    const ignored = live.filter((a) => a.status === 'acked');
    const open = live.filter((a) => a.status === 'open');
    const waiting = open.filter((a) => isMuted(snap, a));
    const active = open.filter((a) => !isMuted(snap, a)).sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
    const groups = new Map<string | null, Alert[]>();
    for (const a of active) groups.set(a.device_id, [...(groups.get(a.device_id) ?? []), a]);
    const devices = [...groups.keys()].filter(Boolean).length;
    const title = active.length ? `${plural(active.length, 'alerte', 'alertes')}${devices ? ` sur ${plural(devices, 'appareil', 'appareils')}` : ''}` : 'Aucune alerte en cours';
    if (heading.textContent !== title) heading.textContent = title;
    keepFocus(list, () =>
      setChildren(
        list,
        [...groups].map(([id, alerts]) => block(id, alerts)),
        active.length ? null : h('p.empty', {}, icon(Check), 'Rien à traiter.'),
        Object.entries(snap?.maintenance ?? {}).map(([id, until]) => maintenanceRow(id, until, waiting.filter((a) => a.device_id === id))),
        ignored.length ? ignoredRow(ignored) : null,
        history ? h('h3.sep', {}, done.length ? 'Résolues' : 'Aucune alerte résolue ces 90 derniers jours.') : null,
        history && done.length ? h('ul.alert-list', {}, done.map(alertItem)) : null,
      ),
    );
  }

  let loading = false;
  let again = false;
  async function refresh(): Promise<void> {
    if (state.route !== 'alerts') return;
    if (loading) {
      again = true;
      return;
    }
    loading = true;
    try {
      rows = await loadAlerts(history);
    } catch (e) {
      error = e instanceof ApiError ? e.message : 'Chargement impossible.';
    } finally {
      loading = false;
    }
    render();
    if (again) {
      again = false;
      void refresh();
    }
  }

  const renderPolicies = (): void => {
    const subnets = (state.snapshot?.networks ?? []).filter((n) => n.kind === 'subnet');
    // Keep inputs stable while the user is editing a policy.
    if (!policies.contains(document.activeElement)) {
      setChildren(policies, subnets.length ? subnets.map(policyRow) : h('tr', {}, h('td', { colspan: 3 }, 'Aucun sous-réseau découvert pour l’instant.')));
    }
  };

  async function loadChannels(): Promise<void> {
    sending = await api.notifications().catch(() => sending);
    const names = sending ? [sending.ntfy.enabled && 'ntfy', sending.gotify.enabled && 'Gotify', sending.webhook.enabled && 'webhook'].filter(Boolean) : null;
    outgoing.textContent = names ? names.join(', ') || 'aucun' : 'inconnus';
  }

  subscribe((c) => {
    if (state.route !== 'alerts') return;
    if (c.has('route')) void loadChannels();
    if (c.has('snapshot') || c.has('route')) {
      renderPolicies();
      void refresh();
    }
  });
  renderNotify();
  return view;
}
