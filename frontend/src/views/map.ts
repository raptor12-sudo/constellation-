import { Boxes, ChevronsDownUp, ChevronsUpDown } from 'lucide';
import { api } from '../api';
import type { NetMap, NodeState } from '../graph/links';
import { deviceById, setDockerLayer, state, subscribe, update } from '../state';
import type { Alert, Device, MonitoringReport } from '../types';
import { h, icon, isMobile, keepFocus, setChildren } from '../util/dom';
import { deviceName, plural, primaryIp, timeAgo, typeLabel } from '../util/format';
import { todos } from '../util/todo';
import { byState, createNetMap, linkText, stateMark, STATE_LABEL } from './netmap';
import { bars, meter, rttFmt, sevMark } from './page-kit';
import { showFinding } from './security';
import { toast } from './toast';

const TODO_SHOWN = 5;
const ROWS_SHOWN = 25;
let pendingReveal: string | null = null;

/** Selects a device on the map and brings it into view (from the search, or after a route change). */
export function focusOnMap(id: string): void {
  // A container cannot be shown while its layer is hidden.
  if (deviceById(id)?.kind === 'container' && !state.filters.docker) setDockerLayer(true);
  pendingReveal = id;
  update({ selected: id, details: false });
}

const names = (list: Device[]): string => list.slice(0, 3).map(deviceName).join(', ') + (list.length > 3 ? ` et ${list.length - 3} autre${list.length > 4 ? 's' : ''}` : '');
const ms = (us: number): string => rttFmt(us).replace('.', ',');

/** Network map: key figures, the map, what is selected and what to deal with, then the list. */
export function createMapView(): HTMLElement {
  const tiles = h('div.tiles');
  const layer = h('button.btn.docker-layer', { role: 'switch', onclick: () => setDockerLayer(!state.filters.docker) }, icon(Boxes), 'Docker', h('span.switch', { 'aria-hidden': 'true' }, h('span')));
  const view = createNetMap((id) => update({ selected: id, details: false }));
  const fold = (on: boolean): HTMLElement => {
    const label = on ? 'Tout replier' : 'Tout déplier';
    return h('button.btn.btn-icon', { 'aria-label': label, title: label, onclick: () => view.foldAll(on) }, icon(on ? ChevronsDownUp : ChevronsUpDown));
  };
  const key = (s: NodeState, label: string): HTMLElement => h('li', {}, stateMark(s), label);
  const legend = h(
    'ul.map-legend',
    { 'aria-label': 'Légende' },
    key('ok', 'En ligne'),
    key('down', 'En panne'),
    key('cut', 'Coupé'),
    key('absent', 'Absent'),
    key('new', 'Nouveau'),
    h('li', {}, h('span.line'), 'Lien connu'),
    h('li', {}, h('span.line.guess'), 'Lien supposé'),
  );
  const picked = h('section.side-box.picked', { 'aria-label': 'Appareil sélectionné' });
  const todo = h('section.side-box', { 'aria-label': 'À traiter' });
  const table = h('section.map-table', { 'aria-label': 'Liste des appareils' });
  const page = h(
    'section.view.view-map',
    { 'aria-label': 'Carte du réseau' },
    tiles,
    h('div.map-row', {}, h('div.map-card', {}, h('div.map-head', {}, legend, h('span.spacer'), layer, fold(true), fold(false)), view.el), h('div.map-side', {}, picked, todo)),
    table,
  );

  let map: NetMap | null = null;
  let allRows = false;
  let alerts: Alert[] | null = null;
  let alertsFailed = false;
  let mon: MonitoringReport | null = null;
  let monAt = 0;
  const rtt = (id: string): number | undefined => mon?.hosts.find((x) => x.id === id)?.latency?.last;

  async function load(): Promise<void> {
    const stale = Date.now() - monAt > 30_000;
    if (stale) monAt = Date.now();
    const [a, m] = await Promise.allSettled([api.alerts(), stale ? api.monitoring(24) : mon]);
    alertsFailed = a.status === 'rejected';
    if (a.status === 'fulfilled') alerts = a.value;
    if (m.status === 'fulfilled') mon = m.value;
    renderAround();
  }

  function renderTiles(m: NetMap): void {
    const hosts = [...m.nodes.values()].filter((n) => n.device.kind === 'host').sort(byState);
    const on = hosts.filter((n) => n.state === 'ok' || n.state === 'new' || n.device.status === 'online').length;
    const off = hosts.filter((n) => n.device.status !== 'online');
    const fresh = hosts.filter((n) => n.device.kind === 'host' && n.device.role !== 'self' && n.device.notes?.approved === false);
    const gw = hosts.find((n) => n.device.role === 'gateway');
    const lat = mon?.hosts.find((x) => x.id === gw?.device.id);
    const tile = (label: string, value: (Node | string)[], ...rest: (Node | string | null)[]): HTMLElement => h('div.tile', {}, h('h2', {}, label), h('div.big', {}, value), rest);
    keepFocus(tiles, () =>
      setChildren(
        tiles,
        tile('En ligne', [h('b', {}, String(on)), ` / ${hosts.length}`], meter(hosts.length ? on / hosts.length : 0, 'ok')),
        lat?.latency
          ? tile('Latence passerelle', [h('b', {}, ms(lat.latency.last))], lat.series.length > 1 ? bars(lat.series.map((p) => p[1]), 160, 26, `Latence sur 24 h, moyenne ${ms(lat.latency.avg)}`) : h('p', {}, `Moyenne ${ms(lat.latency.avg)}`))
          : null,
        tile('Hors ligne', [stateMark(off.some((n) => n.state === 'down') ? 'down' : off.length ? 'absent' : 'ok'), h('b', {}, String(off.length))], h('p', {}, off.length ? names(off.map((n) => n.device)) : 'Tous les appareils répondent')),
        tile(
          'Nouveaux à approuver',
          [stateMark(fresh.length ? 'new' : 'ok'), h('b', {}, String(fresh.length))],
          h('p', {}, fresh.length ? names(fresh.map((n) => n.device)) : 'Aucun'),
          fresh.length ? h('button.btn', { 'data-k': 'approve', onclick: () => void approve() }, 'Tout approuver') : null,
        ),
      ),
    );
  }

  const approve = async (): Promise<void> => {
    try {
      const r = await api.approveAll();
      toast('ok', plural(r.approved, 'appareil approuvé', 'appareils approuvés'));
    } catch {
      toast('error', 'Approbation impossible');
    }
  };

  /** Where a device is plugged in; `null` when it is not known. */
  function plugged(id: string): string | null {
    const l = map?.nodes.get(id)?.link;
    const p = l?.certain ? map?.nodes.get(l.parent) : undefined;
    return l && p ? [deviceName(p.device), linkText(l)].filter(Boolean).join(', ') + (l.old ? ' (dernier branchement connu)' : '') : null;
  }

  function renderPicked(): void {
    const n = state.selected ? map?.nodes.get(state.selected) : undefined;
    if (!n) return setChildren(picked, h('h2', {}, 'Appareil sélectionné'), h('p.muted', {}, 'Choisissez un appareil sur la carte ou dans la liste.'));
    const d = n.device;
    const lat = rtt(d.id);
    const mac = d.interfaces.find((i) => i.mac)?.mac;
    const row = (k: string, v: string | null | undefined, mono = false): Node[] => (v ? [h('dt', {}, k), h(mono ? 'dd.mono' : 'dd', {}, v)] : []);
    keepFocus(picked, () =>
      setChildren(
        picked,
        h('h2', {}, 'Appareil sélectionné'),
        h('div.who', {}, stateMark(n.state), h('b', {}, deviceName(d)), h('span', {}, n.label || STATE_LABEL[n.state])),
        h(
          'dl',
          {},
          row('Type', typeLabel(d)),
          row('Adresse', primaryIp(d), true),
          row('MAC', mac, true),
          row('Fabricant', d.vendor),
          row('Raccordé à', plugged(d.id)),
          row('Latence', lat === undefined ? null : ms(lat), true),
          row('Ports ouverts', d.ports.length ? d.ports.slice(0, 8).map((p) => p.port).join(', ') + (d.ports.length > 8 ? '…' : '') : null, true),
          row('Vu', timeAgo(d.last_seen)),
        ),
        h('button.btn', { 'data-k': 'full', onclick: () => update({ details: true }) }, 'Fiche complète'),
      ),
    );
  }

  function renderTodo(): void {
    const snap = state.snapshot;
    if (!snap) return;
    const all = todos(snap, alerts ?? []);
    const open = (id: string, devices: string[]): void => {
      const known = [...new Set(devices)].filter((x) => deviceById(x));
      if (known.length === 1) focusOnMap(known[0]);
      else if (id.startsWith('alert-')) location.hash = '#/alerts';
      else showFinding(id);
    };
    keepFocus(todo, () =>
      setChildren(
        todo,
        h('h2', {}, 'À traiter', all.length ? h('span.n', {}, String(all.length)) : null),
        alertsFailed ? h('p.muted', { role: 'alert' }, 'Alertes non chargées : cette liste est incomplète.') : null,
        all.length ? h('ul', {}, all.slice(0, TODO_SHOWN).map((t) => h('li', {}, h('button', { 'data-k': `todo-${t.id}`, onclick: () => open(t.id, t.devices) }, sevMark(t.severity), h('span', {}, t.title))))) : alertsFailed ? null : h('p.muted', {}, alerts ? 'Rien à traiter.' : 'Chargement…'),
        all.length > TODO_SHOWN ? h('a.link', { href: '#/overview' }, `Voir les ${all.length} points`) : null,
      ),
    );
  }

  function renderTable(m: NetMap): void {
    const hosts = [...m.nodes.values()].filter((n) => n.device.kind === 'host').sort(byState);
    const links = hosts.some((n) => n.link?.certain);
    const timed = hosts.some((n) => rtt(n.device.id) !== undefined);
    keepFocus(table, () =>
      setChildren(
        table,
        h(
          'table',
          {},
          h('thead', {}, h('tr', {}, ['Appareil', 'Adresse', links ? 'Raccordé à' : null, timed ? 'Latence' : null, 'État'].map((t) => (t ? h('th', { scope: 'col' }, t) : null)))),
          h(
            'tbody',
            {},
            hosts.slice(0, allRows ? undefined : ROWS_SHOWN).map((n) => {
              const d = n.device;
              const lat = n.device.status === 'online' ? rtt(d.id) : undefined;
              return h(
                'tr',
                { 'aria-selected': String(state.selected === d.id), onclick: () => (isMobile() ? update({ selected: d.id }) : focusOnMap(d.id)) },
                h('td', {}, h('button', { 'data-k': `row-${d.id}` }, deviceName(d))),
                h('td.mono', {}, primaryIp(d) ?? '—'),
                links ? h('td', {}, plugged(d.id) ?? (d.role === 'gateway' ? '—' : h('span.muted', {}, 'Inconnu'))) : null,
                timed ? h('td.mono', {}, lat === undefined ? '—' : ms(lat)) : null,
                h('td', {}, h('span.st', {}, stateMark(n.state), n.label || STATE_LABEL[n.state])),
              );
            }),
          ),
        ),
        hosts.length > ROWS_SHOWN && !allRows
          ? h(
              'button.btn',
              {
                'data-k': 'all-rows',
                onclick: () => {
                  allRows = true;
                  renderTable(m);
                  table.querySelectorAll<HTMLElement>('tbody button')[ROWS_SHOWN]?.focus();
                },
              },
              `Voir les ${hosts.length} appareils`,
            )
          : null,
      ),
    );
  }

  function renderAround(): void {
    if (!map) return;
    renderTiles(map);
    renderPicked();
    renderTodo();
    renderTable(map);
  }

  subscribe((c) => {
    if (state.route !== 'map' || !state.snapshot) return;
    if (!['route', 'snapshot', 'filters', 'selected'].some((k) => c.has(k as 'route'))) return;
    layer.setAttribute('aria-checked', String(state.filters.docker));
    layer.hidden = !state.snapshot.stats.containers;
    map = view.render(state.snapshot);
    if (pendingReveal) {
      view.reveal(pendingReveal);
      pendingReveal = null;
    }
    renderAround();
    if (c.has('route') || c.has('snapshot')) void load();
  });
  return page;
}
