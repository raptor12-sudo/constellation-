import { ArrowDown, ArrowUp, ArrowUpDown, SearchX } from 'lucide';
import { state } from '../state';
import type { Device, Iface, Net } from '../types';
import { h, icon } from '../util/dom';
import { deviceName, ifaceVendor, ipKey, isOnline, netLabel, portsSummary, timeAgo, typeLabel } from '../util/format';
import { deviceIcon, statusBadge } from './details';

interface Row {
  d: Device;
  i: Iface | null;
  net: Net | undefined;
}

type Col = 'status' | 'name' | 'type' | 'ip' | 'mac' | 'vendor' | 'network' | 'ports' | 'os' | 'seen';

const COLS: { key: Col; label: string }[] = [
  { key: 'status', label: 'Statut' },
  { key: 'name', label: 'Nom' },
  { key: 'type', label: 'Type' },
  { key: 'ip', label: 'IP' },
  { key: 'mac', label: 'MAC' },
  { key: 'vendor', label: 'Fabricant / image' },
  { key: 'network', label: 'Réseau' },
  { key: 'ports', label: 'Ports' },
  { key: 'os', label: 'OS' },
  { key: 'seen', label: 'Vu' },
];

let sort: { key: Col; dir: 1 | -1 } = { key: 'ip', dir: 1 };

function sortValue(r: Row, key: Col): string | number {
  switch (key) {
    case 'status':
      return isOnline(r.d) ? 0 : 1;
    case 'name':
      return deviceName(r.d).toLowerCase();
    case 'type':
      return typeLabel(r.d);
    case 'ip':
      return ipKey(r.i?.ip);
    case 'mac':
      return r.i?.mac ?? '~';
    case 'vendor':
      return (r.i ? ifaceVendor(r.d, r.i) : (r.d.vendor ?? r.d.image ?? '')).toLowerCase() || '~';
    case 'network':
      return r.i ? netLabel(r.net, r.i.network_id) : '~';
    case 'ports':
      return r.d.ports.length;
    case 'os':
      return (r.d.os ?? '~').toLowerCase();
    case 'seen':
      return -(r.i?.last_seen ?? r.d.last_seen);
  }
}

/** One row per interface (devices without interfaces get one row), filtered like the map. */
export function tableRows(): Row[] {
  const snap = state.snapshot;
  if (!snap) return [];
  const nets = new Map(snap.networks.map((n) => [n.id, n]));
  const f = state.filters;
  const q = f.query.trim().toLowerCase();
  const rows: Row[] = [];
  for (const d of snap.devices) {
    if (f.kind !== 'all' && d.kind !== f.kind) continue;
    if (!f.offline && !isOnline(d)) continue;
    const list: (Iface | null)[] = d.interfaces.length ? d.interfaces : [null];
    for (const i of list) {
      if (f.network && i?.network_id !== f.network) continue;
      const net = i ? nets.get(i.network_id) : undefined;
      if (q) {
        const hay = [deviceName(d), d.hostname, i?.ip, i?.mac, i?.vendor, d.vendor, d.image, d.os, net?.name, net?.cidr, typeLabel(d), portsSummary(d)]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) continue;
      }
      rows.push({ d, i, net });
    }
  }
  const { key, dir } = sort;
  rows.sort((a, b) => {
    const va = sortValue(a, key);
    const vb = sortValue(b, key);
    if (va < vb) return -dir;
    if (va > vb) return dir;
    return ipKey(a.i?.ip) < ipKey(b.i?.ip) ? -1 : 1;
  });
  return rows;
}

export function renderTable(root: HTMLElement, onOpen: (id: string) => void): void {
  const rows = tableRows();
  const total = state.snapshot?.stats.interfaces ?? 0;
  const head = h(
    'tr',
    {},
    COLS.map((c) => {
      const active = sort.key === c.key;
      return h(
        'th',
        { scope: 'col', 'aria-sort': active ? (sort.dir === 1 ? 'ascending' : 'descending') : null },
        h(
          'button',
          {
            onclick: () => {
              sort = active ? { key: c.key, dir: sort.dir === 1 ? -1 : 1 } : { key: c.key, dir: 1 };
              renderTable(root, onOpen);
            },
          },
          c.label,
          icon(active ? (sort.dir === 1 ? ArrowUp : ArrowDown) : ArrowUpDown),
        ),
      );
    }),
  );

  const body = h('tbody');
  const cards = h('div.cards');
  for (const r of rows) {
    const { d, i, net } = r;
    const open = (): void => onOpen(d.id);
    const portsTitle = portsSummary(d);
    const off = !isOnline(d) || (i && i.status !== 'online');
    body.append(
      h(
        'tr',
        { class: [off ? 'off' : '', state.selected === d.id ? 'selected' : ''].join(' '), tabindex: 0, onclick: open, onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && open()) as EventListener },
        h('td', {}, statusBadge(d)),
        h('td', {}, h('div.cell-name', {}, deviceIcon(d), h('div', {}, h('div.t', {}, deviceName(d)), d.hostname && d.hostname !== deviceName(d) ? h('div.s', {}, d.hostname) : null))),
        h('td', {}, typeLabel(d)),
        h('td.mono', {}, i?.ip ?? '—'),
        h('td.mono', {}, i?.mac ?? '—'),
        h('td', {}, h('span.ellipsis', { title: i ? ifaceVendor(d, i) : '' }, (i ? ifaceVendor(d, i) : d.vendor ?? d.image) || '—')),
        h('td', {}, i ? h(`span.badge${net?.kind === 'docker' ? '.info' : ''}`, {}, netLabel(net, i.network_id)) : '—'),
        h('td', { title: portsTitle || 'Aucun port connu' }, d.ports.length ? h('span.badge.accent', {}, String(d.ports.length)) : h('span', { style: 'color:var(--color-text-faint)' }, '0')),
        h('td', {}, h('span.ellipsis', { title: d.os ?? '' }, d.os ?? '—')),
        h('td', { title: new Date((i?.last_seen ?? d.last_seen) * 1000).toLocaleString('fr-FR') }, timeAgo(i?.last_seen ?? d.last_seen)),
      ),
    );
    cards.append(
      h(
        'div.row-card.card',
        { onclick: open, role: 'button', tabindex: 0 },
        h('div.cell-name', {}, deviceIcon(d), h('div', { style: 'min-width:0;flex:1' }, h('div.t', {}, deviceName(d)), h('div.s', {}, typeLabel(d))), statusBadge(d)),
        h(
          'div.meta',
          {},
          h('span.mono', {}, i?.ip ?? '—'),
          i?.mac ? h('span.mono', {}, i.mac) : null,
          i ? h('span', {}, netLabel(net, i.network_id)) : null,
          d.ports.length ? h('span', {}, `${d.ports.length} port(s)`) : null,
          h('span', {}, timeAgo(i?.last_seen ?? d.last_seen)),
        ),
      ),
    );
  }

  const empty = rows.length
    ? null
    : h('div.empty', {}, icon(SearchX), h('div', {}, state.snapshot ? 'Aucun résultat pour ces filtres.' : 'Chargement…'));
  root.replaceChildren(
    h('div.table-wrap', {}, h('table.data', {}, h('caption.sr-only', {}, 'Inventaire des interfaces réseau'), h('thead', {}, head), body), empty),
    cards,
    h('div.table-foot', {}, h('span', {}, `${rows.length} interface(s) affichée(s) sur ${total}`), h('span', {}, 'Tri naturel des adresses IP')),
  );
  if (empty) cards.append(empty.cloneNode(true));
}
