import { api, ApiError } from '../api';
import { state, subscribe } from '../state';
import type { HostHealth, MonitoringReport } from '../types';
import { h } from '../util/dom';
import { timeAgo } from '../util/format';
import { meter, pageHead, pctFmt, rttFmt, sparkline, statCard } from './page-kit';

const WINDOWS = [
  { hours: 1, label: '1 h' },
  { hours: 24, label: '24 h' },
  { hours: 168, label: '7 j' },
];

/** Monitoring: availability and round-trip time of every host, from the discovery scans. */
export function createMonitoring(openDevice: (id: string) => void): HTMLElement {
  const view = h('section.view.view-page.view-monitoring', { 'aria-label': 'Supervision' });
  let hours = 24;
  let report: MonitoringReport | null = null;
  let error = '';
  let loadedAt = 0;

  const load = async (): Promise<void> => {
    loadedAt = Date.now();
    try {
      report = await api.monitoring(hours);
      error = '';
    } catch (e) {
      error = e instanceof ApiError ? e.message : 'Supervision indisponible';
    }
    render();
  };

  const statusBadge = (x: HostHealth): HTMLElement =>
    h(`span.badge.${x.status === 'online' ? 'ok' : 'off'}`, {}, h(`span.dot${x.status === 'online' ? '.online' : ''}`), x.status === 'online' ? 'En ligne' : 'Hors ligne');
  const uptimeCell = (x: HostHealth): HTMLElement => {
    const up = x.uptime;
    const tone = up === null ? '' : up > 0.999 ? 'ok' : up > 0.95 ? 'warn' : 'err';
    return up === null ? h('span.muted', { title: 'Pas encore assez de recul' }, '—') : h('span.uptime', {}, meter(up, tone), h('span.mono', {}, pctFmt(up)));
  };

  function row(x: HostHealth): HTMLElement {
    return h(
      'tr',
      { tabindex: 0, onclick: () => openDevice(x.id), onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && openDevice(x.id)) as EventListener },
      h('td', {}, statusBadge(x)),
      h('td', {}, h('b', {}, x.name ?? x.ip ?? x.id)),
      h('td.mono', {}, x.ip ?? '—'),
      h('td', {}, uptimeCell(x)),
      h('td.num', {}, x.changes ? String(x.changes) : h('span.muted', {}, '0')),
      h('td.mono', {}, x.latency ? rttFmt(x.latency.last) : h('span.muted', {}, '—')),
      h('td.mono', {}, x.latency ? rttFmt(x.latency.avg) : '—'),
      h('td.mono', {}, x.latency ? rttFmt(x.latency.p95) : '—'),
      h('td', {}, x.series.length ? sparkline(x.series.map((p) => p[1]), 120, 24, 'Latence sur la période') : null),
      h('td.muted', {}, x.last_change ? timeAgo(x.last_change) : '—'),
    );
  }

  /** Phone card: keeps every column of the table, in a readable stacked layout. */
  function card(x: HostHealth): HTMLElement {
    const open = (): void => openDevice(x.id);
    return h(
      'div.row-card.card',
      {
        tabindex: 0,
        role: 'button',
        onclick: open,
        onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && open()) as EventListener,
      },
      h('div.cell-name', {}, h('div', { style: 'min-width:0;flex:1' }, h('div.t', {}, x.name ?? x.ip ?? x.id), h('div.s', {}, x.ip ?? '—')), statusBadge(x)),
      h(
        'div.meta',
        {},
        h('span', {}, 'Disponibilité : ', uptimeCell(x)),
        h('span', {}, `Coupures : ${x.changes ? String(x.changes) : '0'}`),
        h('span', {}, x.latency ? `Latence : ${rttFmt(x.latency.last)} · moyenne ${rttFmt(x.latency.avg)} · p95 ${rttFmt(x.latency.p95)}` : 'Latence : —'),
        h('span', {}, `Dernier changement : ${x.last_change ? timeAgo(x.last_change) : '—'}`),
      ),
      x.series.length ? h('div', {}, sparkline(x.series.map((p) => p[1]), 120, 24, 'Latence sur la période')) : null,
    );
  }

  function render(): void {
    const seg = h(
      'div.segmented',
      { role: 'group', 'aria-label': 'Période' },
      WINDOWS.map((w) =>
        h(
          'button',
          {
            'aria-pressed': String(w.hours === hours),
            onclick: () => {
              hours = w.hours;
              void load();
            },
          },
          w.label,
        ),
      ),
    );
    const head = pageHead('Supervision', 'Disponibilité et temps de réponse des hôtes, mesurés à chaque scan de découverte.', seg);
    if (error) return view.replaceChildren(head, h('div.empty', {}, error));
    if (!report) return view.replaceChildren(head, h('div.page-loading', {}, 'Chargement…'));
    const hosts = report.hosts;
    const watched = hosts.filter((x) => x.uptime !== null);
    const avg = watched.length ? watched.reduce((n, x) => n + (x.uptime ?? 0), 0) / watched.length : null;
    const rtts = hosts.map((x) => x.latency?.avg).filter((x): x is number => typeof x === 'number').sort((a, b) => a - b);
    const median = rtts.length ? rtts[Math.floor(rtts.length / 2)] : null;
    const flapping = hosts.filter((x) => x.changes > 0).length;
    const slowest = [...hosts].filter((x) => x.latency).sort((a, b) => (b.latency?.p95 ?? 0) - (a.latency?.p95 ?? 0))[0];
    const interval = state.snapshot?.settings.intervals.fast;
    view.replaceChildren(
      head,
      h(
        'div.stat-grid',
        {},
        statCard('Hôtes suivis', String(hosts.length), `${hosts.filter((x) => x.status === 'online').length} en ligne`),
        statCard('Disponibilité moyenne', avg === null ? '—' : pctFmt(avg), '', avg === null ? '' : avg > 0.99 ? 'ok' : 'warn'),
        statCard('Latence médiane', median === null ? '—' : rttFmt(median), slowest?.latency ? `plus lent : ${slowest.name ?? slowest.ip} (${rttFmt(slowest.latency.p95)} p95)` : ''),
        statCard('Hôtes instables', String(flapping), 'au moins une coupure sur la période', flapping ? 'warn' : 'ok'),
        statCard('Mesures', String(report.scans), interval ? `un scan de découverte toutes les ${Math.round(interval / 60)} min` : 'scans de découverte'),
      ),
      h(
        'p.hint',
        {},
        'La disponibilité vient des passages en ligne / hors ligne observés par les scans ; la latence est le temps de réponse (RTT) mesuré par nmap. Entre deux scans, Constellation ne sait rien : une coupure plus courte que l’intervalle peut passer inaperçue. Historique de latence : 7 jours.',
      ),
      h(
        'div.table-wrap',
        {},
        h(
          'table.data',
          {},
          h('caption.sr-only', {}, 'Disponibilité et latence par hôte'),
          h('thead', {}, h('tr', {}, ['Statut', 'Nom', 'IP', 'Disponibilité', 'Coupures', 'Latence', 'Moyenne', 'p95', 'Évolution', 'Dernier changement'].map((l) => h('th', { scope: 'col' }, l)))),
          h('tbody', {}, hosts.map(row)),
        ),
        hosts.length ? null : h('div.empty', {}, 'Aucun hôte : lancez un scan de découverte.'),
      ),
      h('div.cards', {}, hosts.length ? hosts.map(card) : h('div.empty', {}, 'Aucun hôte : lancez un scan de découverte.')),
    );
  }

  subscribe((c) => {
    if (state.route !== 'monitoring') return;
    if (c.has('route') || (c.has('snapshot') && Date.now() - loadedAt > 20_000)) void load();
  });
  return view;
}
