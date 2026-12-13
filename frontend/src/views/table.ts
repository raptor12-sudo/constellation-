import { ArrowDown, ArrowUp, ArrowUpDown, Boxes, ChevronDown, ChevronRight, ExternalLink, ScrollText, SearchX } from 'lucide';
import { state, toggleGroup } from '../state';
import type { Device, Iface, Net } from '../types';
import { h, icon } from '../util/dom';
import { deviceName, ifaceVendor, ipKey, isOnline, netLabel, portsSummary, timeAgo, typeLabel } from '../util/format';
import { composeGroups, groupOfDevice, type ComposeGroup } from '../util/groups';
import { deviceIcon, groupBadge, imageCell, statusBadge } from './details';
import { openContainerLogs } from './container-logs';
import { checkImagesButton, updateBadge } from './container-actions';
import { containerSearchText, dockerHostAddress, dockerHostName, hostMetaOf, linksOf, portLinks } from '../util/docker';
import { certCountdown } from './device-extras';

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
/** Interfaces (one row per interface), web services (one row per web endpoint) or containers. */
let mode: 'ifaces' | 'web' | 'docker' = 'ifaces';

function modeSwitch(root: HTMLElement, onOpen: (id: string) => void): HTMLElement {
  const b = (m: typeof mode, label: string): HTMLElement =>
    h('button', { 'aria-pressed': String(mode === m), onclick: () => ((mode = m), renderTable(root, onOpen)) }, label);
  return h('div.segmented.table-mode', { role: 'group', 'aria-label': 'Vue du tableau' }, b('ifaces', 'Interfaces'), b('web', 'Services web'), b('docker', 'Conteneurs'));
}

/** Puts `text` in the toolbar search (used by tag chips). */
function searchFor(text: string): void {
  const input = document.querySelector<HTMLInputElement>('.toolbar input[type="search"]');
  if (!input) return;
  input.value = text;
  input.dispatchEvent(new Event('input'));
}

const stop = (e: Event): void => e.stopPropagation();

/** Containers with one-click access: published ports, Traefik routes, labels, logs. */
function renderDocker(root: HTMLElement, onOpen: (id: string) => void): void {
  const q = state.filters.query.trim().toLowerCase();
  const snap = state.snapshot;
  const all = (snap?.devices ?? []).filter((d) => d.kind === 'container');
  const hostKeys = new Set(all.map((d) => hostMetaOf(d)?.key ?? 'local'));
  const multi = hostKeys.size > 1;
  const project = (d: Device): string => (typeof d.meta.compose_project === 'string' ? d.meta.compose_project : '');
  const shown = all
    .filter((d) => !q || `${deviceName(d)} ${project(d)} ${containerSearchText(d)} ${d.status}`.toLowerCase().includes(q))
    .sort((a, b) => (multi ? dockerHostName(a).localeCompare(dockerHostName(b)) : 0) || project(a).localeCompare(project(b)) || deviceName(a).localeCompare(deviceName(b)));
  const running = all.filter(isOnline).length;
  const updates = all.filter((d) => d.update?.status === 'available').length;
  const body = h(
    'tbody',
    {},
    shown.map((d) => {
      const l = linksOf(d);
      const ports = portLinks(d, dockerHostAddress(snap, d));
      const name = l.link
        ? h('a', { href: l.link, target: '_blank', rel: 'noopener noreferrer', onclick: stop, title: l.link }, deviceName(d))
        : deviceName(d);
      const link = (url: string, label: string): HTMLElement =>
        h('a.access-link', { href: url, target: '_blank', rel: 'noopener noreferrer', title: url, onclick: stop }, icon(ExternalLink), h('span', {}, label));
      return h(
        'tr',
        { class: isOnline(d) ? '' : 'off', tabindex: 0, onclick: () => onOpen(d.id), onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && onOpen(d.id)) as EventListener },
        h(
          'td',
          {},
          h(
            'div.cell-name',
            {},
            deviceIcon(d),
            h(
              'div',
              {},
              h('div.t', {}, name),
              l.tags?.length
                ? h('div.tags', { style: 'margin-top:2px' }, ...l.tags.map((t) => h('button.tag', { title: `Filtrer sur « ${t} »`, onclick: (e: Event) => (stop(e), searchFor(t)) }, t)))
                : null,
            ),
          ),
        ),
        multi ? h('td', {}, dockerHostName(d)) : null,
        h('td', {}, project(d) || '—'),
        h('td', {}, h('div.cell-image', {}, imageCell(d.image), d.update?.status === 'available' || d.update?.status === 'error' ? updateBadge(d) : null)),
        h('td', {}, statusBadge(d)),
        h('td', {}, ports.length ? h('div.cell-links', {}, ...ports.map((p) => (p.url ? link(p.url, p.label) : h('span.access-link.static', { title: p.title }, h('span', {}, p.label))))) : '—'),
        h('td', {}, l.traefik?.length ? h('div.cell-links', {}, ...l.traefik.map((u) => link(u, u.replace(/^https?:\/\//, '')))) : '—'),
        h(
          'td',
          {},
          h('button.btn.btn-ghost.btn-icon.btn-sm', { 'aria-label': `Journaux de ${deviceName(d)}`, title: 'Journaux en direct', onclick: (e: Event) => (stop(e), openContainerLogs(d)) }, icon(ScrollText)),
        ),
      );
    }),
  );
  const empty = shown.length
    ? null
    : h('div.empty', {}, icon(SearchX), h('div', {}, all.length ? 'Aucun résultat pour cette recherche.' : 'Aucun conteneur : Docker est-il accessible ?'));
  root.replaceChildren(
    h(
      'div.table-head-row',
      {},
      modeSwitch(root, onOpen),
      h('span.hint', {}, `${running} en cours · ${all.length - running} arrêté${all.length - running > 1 ? 's' : ''}${multi ? ` · ${hostKeys.size} hôtes Docker` : ''}${updates ? ` · ${updates} mise${updates > 1 ? 's' : ''} à jour` : ''}`),
      checkImagesButton(),
    ),
    h(
      'div.table-wrap',
      {},
      h(
        'table.data',
        {},
        h('caption.sr-only', {}, 'Conteneurs Docker'),
        h('thead', {}, h('tr', {}, ['Conteneur', ...(multi ? ['Hôte'] : []), 'Projet', 'Image', 'État', 'Ports publiés', 'Traefik', ''].map((l) => h('th', { scope: 'col' }, l)))),
        body,
      ),
      empty,
    ),
  );
}

/** Inventory of web admin interfaces: URL, page title, server, certificate and its expiry. */
function renderWeb(root: HTMLElement, onOpen: (id: string) => void): void {
  const q = state.filters.query.trim().toLowerCase();
  const rows = (state.snapshot?.devices ?? []).flatMap((d) => {
    const ip = d.interfaces.find((i) => i.ip && i.status === 'online')?.ip ?? d.interfaces.find((i) => i.ip)?.ip;
    return ip ? d.services.map((s) => ({ d, s, ip })) : [];
  });
  const shown = rows
    .filter(({ d, s, ip }) => !q || `${deviceName(d)} ${ip} ${s.title ?? ''} ${s.server ?? ''} ${s.cert?.subject ?? ''} ${s.cert?.san.join(' ') ?? ''}`.toLowerCase().includes(q))
    .sort((a, b) => (a.s.cert?.not_after ?? Infinity) - (b.s.cert?.not_after ?? Infinity) || ipKey(a.ip).localeCompare(ipKey(b.ip)) || a.s.port - b.s.port);
  const body = h(
    'tbody',
    {},
    shown.map(({ d, s, ip }) => {
      const url = `${s.tls ? 'https' : 'http'}://${ip}${s.port === (s.tls ? 443 : 80) ? '' : `:${s.port}`}/`;
      const cd = s.cert ? certCountdown(s.cert.not_after) : null;
      return h(
        'tr',
        { class: isOnline(d) ? '' : 'off', tabindex: 0, onclick: () => onOpen(d.id), onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && onOpen(d.id)) as EventListener },
        h('td', {}, h('div.cell-name', {}, deviceIcon(d), h('div', {}, h('div.t', {}, deviceName(d))))),
        h('td.mono', {}, h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', onclick: (e: Event) => e.stopPropagation() }, url)),
        h('td', {}, h('span.ellipsis', { title: s.title ?? '' }, s.title ?? '—')),
        h('td', {}, h('span.ellipsis', { title: s.server ?? '' }, s.server ?? '—')),
        h('td', {}, s.cert ? (s.cert.self_signed ? 'Auto-signé' : [s.cert.issuer_org, s.cert.issuer].filter(Boolean).join(' · ') || '—') : s.tls ? '—' : 'Sans TLS'),
        h('td', {}, cd ? h(`span.badge.${cd.level}`, { title: new Date((s.cert?.not_after ?? 0) * 1000).toLocaleDateString('fr-FR') }, cd.label) : '—'),
        h('td', { title: new Date(s.last_seen * 1000).toLocaleString('fr-FR') }, timeAgo(s.last_seen)),
      );
    }),
  );
  const empty = shown.length
    ? null
    : h('div.empty', {}, icon(SearchX), h('div', {}, rows.length ? 'Aucun résultat pour cette recherche.' : 'Aucun service web relevé : lancez un scan approfondi.'));
  root.replaceChildren(
    modeSwitch(root, onOpen),
    h(
      'div.table-wrap',
      {},
      h(
        'table.data',
        {},
        h('caption.sr-only', {}, 'Inventaire des interfaces web'),
        h('thead', {}, h('tr', {}, ['Appareil', 'Adresse', 'Titre de la page', 'Serveur', 'Certificat', 'Expiration', 'Vu'].map((l) => h('th', { scope: 'col' }, l)))),
        body,
      ),
      empty,
    ),
  );
}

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
  if (mode === 'web') return renderWeb(root, onOpen);
  if (mode === 'docker') return renderDocker(root, onOpen);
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

  // Compose projects: one summary row where its first row would be, its containers below when expanded.
  const groups = composeGroups(state.snapshot?.devices ?? []);
  const byGroup = new Map<string, Row[]>();
  for (const r of rows) {
    const g = groupOfDevice(groups, r.d.id);
    if (g) byGroup.set(g.id, [...(byGroup.get(g.id) ?? []), r]);
  }
  const display: (Row | { g: ComposeGroup; rows: Row[] })[] = [];
  const done = new Set<string>();
  for (const r of rows) {
    const g = groupOfDevice(groups, r.d.id);
    if (!g) display.push(r);
    else if (!done.has(g.id)) {
      done.add(g.id);
      const members = byGroup.get(g.id) ?? [];
      display.push({ g, rows: members });
      if (state.expanded.has(g.id)) display.push(...members.map((m) => ({ ...m, child: true })));
    }
  }

  const groupRow = (g: ComposeGroup, rs: Row[]): void => {
    const open = state.expanded.has(g.id);
    const ips = [...new Set(rs.map((r) => r.i?.ip).filter((x): x is string => !!x))];
    const netNames = [...new Set(rs.filter((r) => r.i).map((r) => netLabel(r.net, r.i?.network_id ?? '')))];
    const ports = g.members.reduce((n, m) => n + m.ports.length, 0);
    const images = [...new Set(g.members.map((m) => m.image).filter(Boolean))].join(', ');
    const ipText = ips.length ? `${ips[0]}${ips.length > 1 ? ` +${ips.length - 1}` : ''}` : '—';
    const seen = Math.max(...g.members.map((m) => m.last_seen));
    const openG = (): void => onOpen(g.id);
    const caret = (): HTMLElement =>
      h(
        'button.btn.btn-ghost.btn-icon.btn-sm.caret',
        {
          'aria-label': open ? `Regrouper ${g.project}` : `Détailler ${g.project}`,
          'aria-expanded': String(open),
          onclick: ((e: Event) => {
            e.stopPropagation();
            toggleGroup(g.id);
          }) as EventListener,
        },
        icon(open ? ChevronDown : ChevronRight),
      );
    const gIcon = (): HTMLElement => h('span.dev-icon', { style: '--c: var(--color-node-container-from)' }, icon(Boxes));
    body.append(
      h(
        'tr.group-row',
        { class: [g.running ? '' : 'off', state.selected === g.id ? 'selected' : ''].join(' '), tabindex: 0, onclick: openG, onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && openG()) as EventListener },
        h('td', {}, groupBadge(g)),
        h('td', {}, h('div.cell-name', {}, caret(), gIcon(), h('div', {}, h('div.t', {}, g.project), h('div.s', {}, `${g.members.length} conteneurs`)))),
        h('td', {}, 'Projet compose'),
        h('td.mono', { title: ips.join(', ') }, ipText),
        h('td.mono', {}, '—'),
        h('td', {}, h('span.ellipsis', { title: images }, images || '—')),
        h('td', {}, netNames.length ? h('span.badge.info', { title: netNames.join(', ') }, netNames.length > 1 ? `${netNames[0]} +${netNames.length - 1}` : netNames[0]) : '—'),
        h('td', {}, ports ? h('span.badge.accent', {}, String(ports)) : h('span', { style: 'color:var(--color-text-faint)' }, '0')),
        h('td', {}, '—'),
        h('td', { title: new Date(seen * 1000).toLocaleString('fr-FR') }, timeAgo(seen)),
      ),
    );
    cards.append(
      h(
        'div.row-card.card.group-card',
        { onclick: openG, role: 'button', tabindex: 0 },
        h('div.cell-name', {}, caret(), gIcon(), h('div', { style: 'min-width:0;flex:1' }, h('div.t', {}, g.project), h('div.s', {}, `Projet compose · ${g.members.length} conteneurs`)), groupBadge(g)),
        h('div.meta', {}, h('span.mono', {}, ipText), netNames.length ? h('span', {}, netNames.join(', ')) : null, ports ? h('span', {}, `${ports} port(s)`) : null),
      ),
    );
  };

  for (const item of display) {
    if ('g' in item) {
      groupRow(item.g, item.rows);
      continue;
    }
    const r: Row & { child?: boolean } = item;
    const { d, i, net } = r;
    const open = (): void => onOpen(d.id);
    const portsTitle = portsSummary(d);
    const off = !isOnline(d) || (i && i.status !== 'online');
    body.append(
      h(
        'tr',
        { class: [off ? 'off' : '', r.child ? 'child' : '', state.selected === d.id ? 'selected' : ''].join(' '), tabindex: 0, onclick: open, onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && open()) as EventListener },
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
        { class: r.child ? 'child' : '', onclick: open, role: 'button', tabindex: 0 },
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
    modeSwitch(root, onOpen),
    h('div.table-wrap', {}, h('table.data', {}, h('caption.sr-only', {}, 'Inventaire des interfaces réseau'), h('thead', {}, head), body), empty),
    cards,
    h('div.table-foot', {}, h('span', {}, `${rows.length} interface(s) affichée(s) sur ${total}`), h('span', {}, 'Tri naturel des adresses IP')),
  );
  if (empty) cards.append(empty.cloneNode(true));
}
