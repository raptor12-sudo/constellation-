import { ChevronDown } from 'lucide';
import { api } from '../api';
import { deviceById, state, subscribe } from '../state';
import type { Alert, MonitoringReport } from '../types';
import { h, icon, keepFocus } from '../util/dom';
import { deviceName, netLabel, plural, scanLabel, timeAgo } from '../util/format';
import { findings, securityScore } from '../util/security';
import { todos, type Todo } from '../util/todo';
import { openModal } from './dialog';
import { meter, pageHead, panel, pctFmt, rttFmt, sevMark } from './page-kit';
import { showFinding } from './security';

const SHOWN = 5;

function explainPassword(): void {
  const ok = h('button.btn.btn-primary', {}, 'Compris');
  const m = openModal({
    title: 'Protéger l’accès',
    description: 'Le mot de passe se définit sur la machine qui fait tourner Constellation.',
    body: h(
      'ol.steps',
      {},
      h('li', {}, 'Ouvrez le fichier de configuration : ', h('code', {}, '/etc/constellation.env'), ', ou la section ', h('code', {}, 'environment'), ' de votre fichier Docker Compose.'),
      h('li', {}, 'Ajoutez ', h('code', {}, 'AUTH_PASSWORD='), ' suivi d’un mot de passe long et unique.'),
      h('li', {}, 'Redémarrez Constellation : la page de connexion apparaît.'),
    ),
    footer: [ok],
  });
  ok.addEventListener('click', m.close);
}

/** Overview: what needs attention first, then the state of the network. */
export function createOverview(openDevice: (id: string) => void): HTMLElement {
  const view = h('section.view.view-page.view-overview', { 'aria-label': 'Vue d’ensemble' });
  /** `null`: not loaded, which is not the same as no alert. */
  let alerts: Alert[] | null = null;
  let failed = false;
  let showAll = false;
  let mon: MonitoringReport | null = null;
  let loadedAt = 0;

  const load = async (): Promise<void> => {
    // Alerts follow every change; the 24 h report is heavier and moves slowly.
    const stale = Date.now() - loadedAt > 30_000;
    if (stale) loadedAt = Date.now();
    const [a, m] = await Promise.allSettled([api.alerts(), stale ? api.monitoring(24) : mon]);
    failed = a.status === 'rejected';
    if (a.status === 'fulfilled') alerts = a.value;
    if (m.status === 'fulfilled') mon = m.value;
    render();
  };

  /** The one thing to do about a row. */
  function action(t: Todo): HTMLElement {
    const btn = (label: string, run: () => void): HTMLElement => h('button.btn', { 'data-k': t.id, onclick: run }, label);
    if (t.id === 'auth') return btn('Protéger l’accès', explainPassword);
    const devs = [...new Set(t.devices)].map((id) => deviceById(id)).filter((d) => d !== undefined);
    if (devs.length === 1) return btn(`Voir ${deviceName(devs[0])}`, () => openDevice(devs[0].id));
    if (t.id.startsWith('alert-')) return btn('Voir l’alerte', () => (location.hash = '#/alerts'));
    if (!devs.length) return btn('Voir le constat', () => showFinding(t.id));
    return btn(`Voir les ${devs.length} ${devs.every((d) => d.kind === 'container') ? 'conteneurs' : 'appareils'}`, () => showFinding(t.id));
  }

  function expand(): void {
    showAll = true;
    render();
    view.querySelectorAll<HTMLElement>('.todo-list .btn')[SHOWN]?.focus();
  }

  function render(): void {
    const snap = state.snapshot;
    if (!snap) return;
    const s = snap.stats;
    const score = securityScore(findings(snap, alerts ?? []));
    const all = todos(snap, alerts ?? []);
    const rest = showAll ? 0 : all.length - SHOWN;
    const todo = h(
      'section.todo',
      { 'aria-labelledby': 'todo-title' },
      h('div.todo-head', {}, h('h2', { id: 'todo-title' }, 'À traiter'), all.length ? h('span.muted', {}, `${plural(all.length, 'point', 'points')}, les plus urgents d’abord`) : null),
      h(
        'ul.todo-list',
        {},
        failed ? h('li.none', { role: 'alert' }, alerts ? 'Alertes non mises à jour : le serveur n’a pas répondu.' : 'Les alertes n’ont pas pu être chargées : cette liste est incomplète.') : null,
        all.length
          ? all.slice(0, showAll ? undefined : SHOWN).map((t) => h('li', {}, sevMark(t.severity), h('div.what', {}, h('div.t', {}, t.title), h('p.muted', {}, t.detail)), action(t)))
          : failed
            ? null
            : h('li.none', {}, alerts ? 'Rien à traiter : aucun problème détecté.' : 'Chargement…'),
        rest > 0 ? h('li.more', {}, h('button', { onclick: () => expand() }, rest > 1 ? `Voir les ${rest} autres points` : 'Voir l’autre point', icon(ChevronDown))) : null,
      ),
    );

    const watched = mon?.hosts.filter((x) => x.uptime !== null) ?? [];
    const avgUp = watched.length ? watched.reduce((n, x) => n + (x.uptime ?? 0), 0) / watched.length : null;
    const rtts = (mon?.hosts ?? []).map((x) => x.latency?.avg).filter((x): x is number => typeof x === 'number').sort((a, b) => a - b);
    const median = rtts.length ? rtts[Math.floor(rtts.length / 2)] : null;
    const stats: [string, string, string][] = [
      ['Hôtes en ligne', `${s.hosts_online} sur ${s.hosts}`, 'devices'],
      ['Conteneurs actifs', `${s.containers_running} sur ${s.containers}`, 'containers'],
      ['Ports ouverts', String(s.open_ports), 'ports'],
      ['Alertes', String(snap.alerts.active), 'alerts'],
      ['Sécurité', `${score} sur 100`, 'security'],
      ['Disponibilité 24 h', avgUp === null ? '—' : pctFmt(avgUp), 'monitoring'],
    ];

    const onlineByNet = new Map<string, number>();
    for (const d of snap.devices) {
      if (d.kind !== 'host') continue;
      for (const i of d.interfaces) if (i.status === 'online') onlineByNet.set(i.network_id, (onlineByNet.get(i.network_id) ?? 0) + 1);
    }
    const row = (a: string, b: string, title = ''): HTMLElement => h('div.kv-row', { title }, h('span', {}, a), h('span', {}, b));
    const subnets = snap.networks.filter((n) => n.kind === 'subnet');
    const dockerNets = snap.networks.filter((n) => n.kind === 'docker').length;
    const unstable = (mon?.hosts ?? []).filter((x) => x.uptime !== null && x.uptime < 0.999).slice(0, 6);

    const cards = h(
      'div.overview-grid',
      {},
      panel(
        'Disponibilité sur 24 h',
        unstable.length
          ? unstable.map((x) =>
              h('button.kv-row', { 'data-k': `up-${x.id}`, onclick: () => openDevice(x.id) }, h('span', {}, x.name ?? x.ip ?? x.id), h('span', {}, meter(x.uptime ?? 0, (x.uptime ?? 0) > 0.95 ? 'warn' : 'err'), ` ${pctFmt(x.uptime ?? 0)}`)),
            )
          : h('p.muted', {}, mon ? 'Tous les hôtes ont répondu à chaque scan.' : 'Chargement…'),
        median === null ? null : h('p.muted', {}, `Latence médiane : ${rttFmt(median).replace('.', ',')}.`),
        h('a.link', { href: '#/monitoring' }, 'Supervision détaillée'),
      ),
      panel(
        'Réseaux',
        subnets.length ? subnets.map((n) => row(netLabel(n, n.id), `${onlineByNet.get(n.id) ?? 0} en ligne`, n.name ?? '')) : h('p.muted', {}, 'Aucun sous-réseau analysé pour l’instant.'),
        dockerNets ? row('Réseaux Docker', String(dockerNets)) : null,
      ),
      panel(
        'Derniers scans',
        (['fast', 'docker', 'deep'] as const).map((t) => {
          const r = snap.scans.last[t];
          const running = snap.scans.running.some((x) => x.type === t);
          const when = running ? 'en cours' : !r ? 'jamais' : `${r.status === 'done' ? '' : r.status === 'error' ? 'échec, ' : 'non fait, '}${timeAgo(r.finished ?? r.started)}`;
          return row(scanLabel(t), when, r?.summary ?? r?.error ?? '');
        }),
        h('a.link', { href: '#/scans' }, 'Historique des scans'),
      ),
    );

    keepFocus(view, () =>
      view.replaceChildren(
        pageHead('Vue d’ensemble', snap.demo ? 'État général du réseau (données simulées de démonstration).' : 'État général du réseau, mis à jour en direct.'),
        todo,
        h('div.stat-strip', {}, stats.map(([label, value, route]) => h('a', { href: `#/${route}` }, h('span', {}, label), h('b', {}, value)))),
        cards,
      ),
    );
  }

  subscribe((c) => {
    if (state.route !== 'overview') return;
    if (c.has('route')) showAll = false;
    if (c.has('route') || c.has('snapshot')) void load();
  });
  return view;
}
