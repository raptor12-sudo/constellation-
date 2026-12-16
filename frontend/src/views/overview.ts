import { api } from '../api';
import { state, subscribe } from '../state';
import type { Alert, MonitoringReport } from '../types';
import { h } from '../util/dom';
import { netLabel, scanLabel, timeAgo } from '../util/format';
import { findings, securityScore } from '../util/security';
import { meter, pageHead, panel, pctFmt, rttFmt, statCard } from './page-kit';

const SEV_LABEL = { critical: 'Critique', warning: 'Attention', info: 'Info' };
const SEV_CLASS = { critical: 'err', warning: 'warn', info: 'info' };

/** Overview: the state of the network at a glance. */
export function createOverview(openDevice: (id: string) => void): HTMLElement {
  const view = h('section.view.view-page.view-overview', { 'aria-label': 'Vue d’ensemble' });
  let alerts: Alert[] = [];
  let mon: MonitoringReport | null = null;
  let loadedAt = 0;

  const load = async (): Promise<void> => {
    loadedAt = Date.now();
    const [a, m] = await Promise.allSettled([api.alerts(), api.monitoring(24)]);
    if (a.status === 'fulfilled') alerts = a.value;
    if (m.status === 'fulfilled') mon = m.value;
    render();
  };

  function render(): void {
    const snap = state.snapshot;
    if (!snap) return;
    const s = snap.stats;
    const list = findings(snap, alerts);
    const score = securityScore(list);
    const open = alerts.filter((a) => a.status !== 'resolved');
    const liveNets = snap.networks.filter((n) => n.kind === 'subnet');
    const onlineByNet = new Map<string, number>();
    for (const d of snap.devices) {
      if (d.kind !== 'host') continue;
      for (const i of d.interfaces) if (i.status === 'online') onlineByNet.set(i.network_id, (onlineByNet.get(i.network_id) ?? 0) + 1);
    }
    const watched = mon?.hosts.filter((x) => x.uptime !== null) ?? [];
    const avgUp = watched.length ? watched.reduce((n, x) => n + (x.uptime ?? 0), 0) / watched.length : null;
    const rtts = (mon?.hosts ?? []).map((x) => x.latency?.avg).filter((x): x is number => typeof x === 'number').sort((a, b) => a - b);
    const median = rtts.length ? rtts[Math.floor(rtts.length / 2)] : null;

    const crit = snap.alerts.critical;
    const warn = snap.alerts.warning;
    const cards = h(
      'div.stat-grid',
      {},
      statCard('Hôtes en ligne', `${s.hosts_online}/${s.hosts}`, `${s.interfaces} interfaces`, s.hosts_online ? 'ok' : '', '#/devices'),
      statCard('Conteneurs actifs', `${s.containers_running}/${s.containers}`, '', '', '#/containers'),
      statCard('Ports ouverts', String(s.open_ports), 'sur le réseau et cette machine', '', '#/ports'),
      statCard('Alertes', String(crit + warn + snap.alerts.info), crit ? `${crit} critique${crit > 1 ? 's' : ''}` : warn ? `${warn} à surveiller` : 'rien à signaler', crit ? 'err' : warn ? 'warn' : 'ok', '#/alerts'),
      statCard('Sécurité', `${score}/100`, `${list.length} constat${list.length > 1 ? 's' : ''}`, score >= 85 ? 'ok' : score >= 60 ? 'warn' : 'err', '#/security'),
      statCard('Disponibilité 24 h', avgUp === null ? '—' : pctFmt(avgUp), median === null ? 'latence inconnue' : `latence médiane ${rttFmt(median)}`, avgUp === null ? '' : avgUp > 0.99 ? 'ok' : 'warn', '#/monitoring'),
    );

    const nets = panel(
      'Réseaux actifs',
      liveNets.length
        ? h(
            'ul.plain-list',
            {},
            liveNets.map((n) =>
              h('li', {}, h('span.mono', {}, n.cidr ?? n.id), h('span.muted', {}, netLabel(n, n.id) === n.cidr ? '' : netLabel(n, n.id)), h('span.spacer'), h('span.badge.ok', {}, `${onlineByNet.get(n.id) ?? 0} en ligne`)),
            ),
          )
        : h('p.muted', {}, 'Aucun sous-réseau analysé pour l’instant.'),
      snap.networks.some((n) => n.kind === 'docker') ? h('p.hint', {}, `${snap.networks.filter((n) => n.kind === 'docker').length} réseaux Docker en plus.`) : null,
    );

    const last = snap.scans.last;
    const scans = panel(
      'Scans',
      h(
        'ul.plain-list',
        {},
        (['fast', 'docker', 'deep'] as const).map((t) => {
          const r = last[t];
          const running = snap.scans.running.some((x) => x.type === t);
          return h(
            'li',
            {},
            h('b', {}, scanLabel(t)),
            h('span.spacer'),
            running ? h('span.badge.info', {}, 'en cours') : r ? h(`span.badge.${r.status === 'done' ? 'ok' : r.status === 'failed' ? 'err' : 'off'}`, { title: r.summary ?? r.error ?? '' }, timeAgo(r.finished ?? r.started)) : h('span.badge.off', {}, 'jamais'),
          );
        }),
      ),
      h('a.link', { href: '#/scans' }, 'Historique des scans'),
    );

    const top = list.slice(0, 5);
    const sec = panel(
      'À traiter en priorité',
      top.length
        ? h(
            'ul.plain-list',
            {},
            top.map((f) => h('li', {}, h(`span.badge.${SEV_CLASS[f.severity]}`, {}, SEV_LABEL[f.severity]), h('span', {}, f.title))),
          )
        : h('p.muted', {}, 'Aucun constat : rien de risqué détecté.'),
      h('a.link', { href: '#/security' }, 'Tous les constats et recommandations'),
    );

    const recent = panel(
      'Alertes récentes',
      open.length
        ? h(
            'ul.plain-list',
            {},
            open.slice(0, 6).map((a) =>
              h(
                'li',
                { class: a.device_id ? 'clickable' : '', onclick: () => a.device_id && openDevice(a.device_id) },
                h(`span.badge.${SEV_CLASS[a.severity]}`, {}, SEV_LABEL[a.severity]),
                h('span', {}, a.title),
                h('span.spacer'),
                h('span.muted', {}, timeAgo(a.last_ts)),
              ),
            ),
          )
        : h('p.muted', {}, 'Aucune alerte ouverte.'),
      h('a.link', { href: '#/alerts' }, 'Centre d’alertes'),
    );

    const unstable = (mon?.hosts ?? []).filter((x) => x.uptime !== null && x.uptime < 0.999).slice(0, 6);
    const avail = panel(
      'Disponibilité (24 h)',
      unstable.length
        ? h(
            'ul.plain-list',
            {},
            unstable.map((x) =>
              h('li.clickable', { onclick: () => openDevice(x.id) }, h('span', {}, x.name ?? x.ip ?? x.id), h('span.spacer'), meter(x.uptime ?? 0, (x.uptime ?? 0) > 0.95 ? 'warn' : 'err'), h('span.mono', { style: 'min-width:5em;text-align:right' }, pctFmt(x.uptime ?? 0))),
            ),
          )
        : h('p.muted', {}, mon ? 'Tous les hôtes ont répondu à chaque scan.' : 'Chargement…'),
      h('a.link', { href: '#/monitoring' }, 'Supervision détaillée'),
    );

    view.replaceChildren(
      pageHead('Vue d’ensemble', snap.demo ? 'État général du réseau (données simulées de démonstration).' : 'État général du réseau, mis à jour en direct.'),
      cards,
      h('div.panel-grid', {}, sec, recent, avail, nets, scans),
    );
  }

  subscribe((c) => {
    if (state.route !== 'overview') return;
    if (c.has('route') || Date.now() - loadedAt > 30_000) void load();
    else if (c.has('snapshot')) render();
  });
  return view;
}
