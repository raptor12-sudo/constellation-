import { Bell, BellOff, Check, CircleAlert, History, Info, Send, ShieldAlert, TriangleAlert } from 'lucide';
import { api, ApiError } from '../api';
import { deviceById, state, subscribe } from '../state';
import type { Alert, Net, Severity } from '../types';
import { h, icon, setChildren } from '../util/dom';
import { deviceName, netLabel, timeAgo } from '../util/format';
import { disableNotify, enableNotify, notifyEnabled, notifySupported } from '../util/notify';
import { toast } from './toast';

const SEV_LABEL: Record<Severity, string> = { critical: 'Critique', warning: 'Avertissement', info: 'Info' };
const SEV_ICON = { critical: CircleAlert, warning: TriangleAlert, info: Info };

/** Alert kinds about security (mirror of backend `SECURITY_KINDS`). */
export const SECURITY_KINDS = new Set(['gateway_spoof', 'gateway_mac_changed', 'ip_conflict', 'risky_port', 'new_on_critical']);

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

export function alertItem(a: Alert, openDevice?: (id: string) => void, onAck?: () => void): HTMLElement {
  const d = a.device_id ? deviceById(a.device_id) : undefined;
  const sec = SECURITY_KINDS.has(a.kind);
  const ack = async (): Promise<void> => {
    try {
      await api.ackAlert(a.id);
      cache = null;
      onAck?.();
    } catch (e) {
      toast('error', 'Acquittement impossible', e instanceof ApiError ? e.message : undefined);
    }
  };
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
        a.status === 'acked' ? h('span', {}, 'vue') : null,
      ),
    ),
    h(
      'div.actions',
      {},
      d && openDevice ? h('button.btn.btn-sm', { onclick: () => openDevice(d.id) }, deviceName(d)) : null,
      a.status === 'open' ? h('button.btn.btn-sm', { onclick: () => void ack(), title: 'Marquer comme vue' }, icon(Check), 'Vu') : null,
    ),
  );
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
  const view = h('section.view.view-alerts', { 'aria-label': 'Alertes' });
  const list = h('ul.alert-list', { 'aria-live': 'polite' });
  const counts = h('div.alert-counts');
  const notifyBtn = h('button.btn');
  const historyBtn = h('button.btn', { 'aria-pressed': 'false' }, icon(History), 'Historique');
  const channelsBtn = h(
    'a.btn',
    {
      href: '#/settings',
      title: 'Envoyer les alertes vers ntfy, Gotify ou un webhook',
      onclick: () => window.setTimeout(() => document.getElementById('notifications')?.scrollIntoView({ block: 'start' }), 400),
    },
    icon(Send),
    'Téléphone et webhooks',
  );
  const policies = h('tbody');

  const renderNotify = (): void => {
    const on = notifyEnabled();
    notifyBtn.hidden = !notifySupported();
    setChildren(notifyBtn, icon(on ? Bell : BellOff), on ? 'Navigateur : notifications activées' : 'Notifications du navigateur');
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
      h('div.alerts-head', {}, h('div', {}, h('h2', {}, 'Alertes'), counts), h('span.spacer'), historyBtn, notifyBtn, channelsBtn),
      list,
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
          h('p.muted', {}, 'Une alerte s’ouvre quand sa condition est vraie et se ferme seule quand elle ne l’est plus. Rien ne quitte Constellation.'),
          h('dl.rules', {}, RULES.flatMap(([t, d]) => [h('dt', {}, t), h('dd', {}, d)])),
        ),
      ),
    ),
  );

  let loading = false;
  async function refresh(): Promise<void> {
    if (loading || state.route !== 'alerts') return;
    loading = true;
    try {
      const rows = await loadAlerts(history);
      const live = rows.filter((a) => a.status !== 'resolved');
      const done = rows.filter((a) => a.status === 'resolved');
      if (!rows.length) {
        setChildren(list, h('li.empty', {}, icon(Check), history ? 'Aucune alerte ces 90 derniers jours.' : 'Aucune alerte en cours.'));
      } else {
        setChildren(
          list,
          live.map((a) => alertItem(a, openDevice, () => void refresh())),
          done.length ? h('li.sep', {}, 'Résolues') : null,
          done.map((a) => alertItem(a, openDevice)),
        );
      }
    } catch (e) {
      setChildren(list, h('li.empty', {}, e instanceof ApiError ? e.message : 'Chargement impossible.'));
    } finally {
      loading = false;
    }
  }

  const renderCounts = (): void => {
    const c = state.snapshot?.alerts;
    if (!c) return;
    setChildren(
      counts,
      h('span.crit', {}, h('b', {}, String(c.critical)), ' critique', c.critical > 1 ? 's' : ''),
      h('span.warn', {}, h('b', {}, String(c.warning)), ' avertissement', c.warning > 1 ? 's' : ''),
      h('span', {}, h('b', {}, String(c.unread)), ' non vue', c.unread > 1 ? 's' : ''),
    );
    const subnets = (state.snapshot?.networks ?? []).filter((n) => n.kind === 'subnet');
    // Keep inputs stable while the user is editing a policy.
    if (!policies.contains(document.activeElement)) {
      setChildren(policies, subnets.length ? subnets.map(policyRow) : h('tr', {}, h('td', { colspan: 3 }, 'Aucun sous-réseau découvert pour l’instant.')));
    }
  };

  subscribe((c) => {
    if (c.has('snapshot') || c.has('route')) {
      renderCounts();
      void refresh();
    }
  });
  renderNotify();
  return view;
}
