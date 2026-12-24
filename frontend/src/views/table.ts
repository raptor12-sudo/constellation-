import { ArrowDown, ArrowUp, ArrowUpDown, Boxes, ChevronDown, ChevronRight, ExternalLink, ScrollText, SearchX } from 'lucide';
import { state, toggleGroup } from '../state';
import type { Device, Iface, Net } from '../types';
import { h, icon } from '../util/dom';
import { deviceName, ifaceVendor, ipKey, isOnline, netLabel, portsSummary, timeAgo, typeLabel } from '../util/format';
import { composeGroups, groupOfDevice, type ComposeGroup } from '../util/groups';
import { deviceIcon, groupBadge, imageCell, statusBadge } from './details';
import { openContainerLogs } from './container-logs';
import { checkImagesButton, updateBadge } from './container-actions';
import { freePorts, portInventory, type PortRow, type PortSource } from '../util/ports';
import { containerSearchText, dockerHostAddress, dockerHostName, hostMetaOf, linksOf, portLinks } from '../util/docker';
import { certCountdown } from './device-extras';
import { api, ApiError } from '../api';
import { toast } from './toast';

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
type TableMode = 'ifaces' | 'web' | 'docker' | 'ports';
let mode: TableMode = 'ifaces';
/** Each table route shows one inventory (they used to be sub-modes of one page). */
const ROUTE_MODE: Partial<Record<string, TableMode>> = { devices: 'ifaces', containers: 'docker', ports: 'ports', web: 'web' };
let portSource: PortSource | 'all' = 'all';
let conflictsOnly = false;
let freeFrom = 8000;
let freeProto = 'tcp';

/** Devices: one section, three inventories (interfaces, containers, web services). */
function modeSwitch(_root: HTMLElement, _onOpen: (id: string) => void): HTMLElement {
  if (mode === 'ports') return h('p.page-desc', { style: 'margin:0' }, 'Ports en écoute, publiés et ouverts sur le réseau, conflits, ports libres et scan ciblé.');
  const tab = (m: TableMode, route: string, label: string): HTMLElement =>
    h('a.subtab', { href: `#/${route}`, 'aria-current': mode === m ? 'page' : null }, label);
  return h(
    'nav.subtabs',
    { 'aria-label': 'Inventaires' },
    tab('ifaces', 'devices', 'Appareils'),
    tab('docker', 'containers', 'Conteneurs'),
    tab('web', 'web', 'Services web'),
  );
}

let scanTargets = '';
let scanForm: HTMLElement | null = null;

/** Deep scan of chosen IPs (ports, services, OS), from the Port Scanner page.
 *  Built once and reused, so a live refresh never loses what is being typed. */
function targetScanForm(): HTMLElement {
  if (scanForm) return scanForm;
  const input = h('input.input', {
    value: scanTargets,
    placeholder: '192.168.1.10, 192.168.1.20…',
    'aria-label': 'Adresses IP à analyser',
    spellcheck: 'false',
    autocomplete: 'off',
  }) as HTMLInputElement;
  const err = h('span.field-error', { 'aria-live': 'polite' });
  const btn = h('button.btn.btn-primary.btn-sm', { type: 'submit' }, 'Analyser les ports');
  const form = h(
    'form.scan-form',
    {},
    h('div', {}, h('div.t', {}, 'Scan approfondi ciblé'), h('div.hint', { style: 'margin:0' }, 'nmap sur les IP choisies : ports ouverts, services et système. Uniquement dans les sous-réseaux analysés.')),
    h('div.scan-form-row', {}, input, btn),
    err,
  );
  input.addEventListener('input', () => (scanTargets = input.value));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const ips = input.value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
    const bad = ips.find((ip) => !/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(ip) || ip.split('.').some((o) => Number(o) > 255));
    if (!ips.length || bad) {
      err.textContent = bad ? `IP invalide : ${bad}` : 'Saisissez au moins une adresse IPv4.';
      return;
    }
    err.textContent = '';
    btn.disabled = true;
    api
      .startScan('deep', ips)
      .then(() => toast('info', 'Scan approfondi lancé', `${ips.length} adresse${ips.length > 1 ? 's' : ''}`))
      .catch((e: unknown) => {
        err.textContent = e instanceof ApiError ? e.message : 'Scan non lancé';
      })
      .finally(() => (btn.disabled = false));
  });
  scanForm = form;
  return form;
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
  const mobileCards: HTMLElement[] = [];
  const body = h(
    'tbody',
    {},
    shown.map((d) => {
      const l = linksOf(d);
      const ports = portLinks(d, dockerHostAddress(snap, d));
      const name = (): HTMLElement | string =>
        l.link
          ? h('a', { href: l.link, target: '_blank', rel: 'noopener noreferrer', onclick: stop, title: l.link }, deviceName(d))
          : deviceName(d);
      const tags = (): HTMLElement[] =>
        (l.tags ?? []).map((t) => h('button.tag', { title: `Filtrer sur « ${t} »`, onclick: (e: Event) => (stop(e), searchFor(t)) }, t));
      const link = (url: string, label: string): HTMLElement =>
        h('a.access-link', { href: url, target: '_blank', rel: 'noopener noreferrer', title: url, onclick: stop }, icon(ExternalLink), h('span', {}, label));
      const portLinksEl = (): HTMLElement | null =>
        ports.length
          ? h('div.cell-links', {}, ...ports.map((p) => (p.url ? link(p.url, p.label) : h('span.access-link.static', { title: p.title }, h('span', {}, p.label)))))
          : null;
      const traefikEl = (): HTMLElement | null =>
        l.traefik?.length ? h('div.cell-links', {}, ...l.traefik.map((u) => link(u, u.replace(/^https?:\/\//, '')))) : null;
      const open = (): void => onOpen(d.id);
      mobileCards.push(
        h(
          'div.row-card.card',
          {
            tabindex: 0,
            role: 'button',
            onclick: open,
            onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && e.target === e.currentTarget && open()) as EventListener,
          },
          h(
            'div.cell-name',
            {},
            deviceIcon(d),
            h(
              'div',
              { style: 'min-width:0;flex:1' },
              h('div.t', {}, name()),
              l.tags?.length ? h('div.tags', { style: 'margin-top:2px' }, ...tags()) : null,
            ),
            statusBadge(d),
          ),
          h(
            'div.meta',
            {},
            multi ? h('span', {}, `Hôte : ${dockerHostName(d)}`) : null,
            h('span', {}, `Projet : ${project(d) || '—'}`),
            h('span', {}, 'Image : ', imageCell(d.image), d.update?.status === 'available' || d.update?.status === 'error' ? updateBadge(d) : null),
          ),
          ports.length ? h('div', {}, h('div.hint', { style: 'margin:0 0 2px' }, 'Ports publiés'), portLinksEl()) : null,
          l.traefik?.length ? h('div', {}, h('div.hint', { style: 'margin:0 0 2px' }, 'Traefik'), traefikEl()) : null,
          h(
            'div',
            { style: 'display:flex;justify-content:flex-end' },
            h(
              'button.btn.btn-sm',
              { 'aria-label': `Journaux de ${deviceName(d)}`, title: 'Journaux en direct', onclick: (e: Event) => (stop(e), openContainerLogs(d)) },
              icon(ScrollText),
              'Journaux',
            ),
          ),
        ),
      );
      return h(
        'tr',
        { class: isOnline(d) ? '' : 'off', tabindex: 0, onclick: open, onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && e.target === e.currentTarget && open()) as EventListener },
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
              h('div.t', {}, name()),
              l.tags?.length ? h('div.tags', { style: 'margin-top:2px' }, ...tags()) : null,
            ),
          ),
        ),
        multi ? h('td', {}, dockerHostName(d)) : null,
        h('td', {}, project(d) || '—'),
        h('td', {}, h('div.cell-image', {}, imageCell(d.image), d.update?.status === 'available' || d.update?.status === 'error' ? updateBadge(d) : null)),
        h('td', {}, statusBadge(d)),
        h('td', {}, portLinksEl() ?? '—'),
        h('td', {}, traefikEl() ?? '—'),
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
    h('div.cards', {}, mobileCards, empty ? empty.cloneNode(true) : null),
  );
}

const SOURCE_LABELS: Record<PortSource, string> = {
  listen: 'Écoute locale',
  published: 'Publié (Docker)',
  internal: 'Interne (Docker)',
  scan: 'Scan réseau',
};

const SOURCE_HINTS: Record<PortSource, string> = {
  listen: 'Socket ouvert sur cette machine (lu dans /proc/net)',
  published: 'Port de l’hôte Docker redirigé vers le conteneur',
  internal: 'Port déclaré par le conteneur mais non publié : joignable seulement depuis ses réseaux Docker',
  scan: 'Port ouvert trouvé par le scan réseau (nmap)',
};

/** Port inventory (à la portracker): sockets of this machine, Docker ports, scan results. */
function renderPorts(root: HTMLElement, onOpen: (id: string) => void): void {
  const q = state.filters.query.trim().toLowerCase();
  const all = portInventory(state.snapshot);
  const conflicts = all.filter((r) => r.conflicts.length);
  const shown = all.filter(
    (r) =>
      (portSource === 'all' || r.source === portSource) &&
      (!conflictsOnly || r.conflicts.length) &&
      (!q || `${r.port} ${r.proto} ${r.owner} ${r.hostName} ${r.binds.join(' ')} ${SOURCE_LABELS[r.source]}`.toLowerCase().includes(q)),
  );
  const rerender = (): void => renderPorts(root, onOpen);
  const bindText = (r: PortRow): string => {
    if (r.source === 'internal') return 'réseaux Docker';
    if (!r.binds.length) return '—';
    const any = r.binds.filter((b) => b === '0.0.0.0' || b === '::' || b === '');
    if (any.length === r.binds.length) return any.length === 1 && any[0] === '::' ? 'toutes (IPv6)' : 'toutes';
    return r.binds.join(', ');
  };
  const state_ = (r: PortRow): HTMLElement => {
    if (r.conflicts.length) return h('span.badge.err', { title: `Aussi demandé par : ${r.conflicts.join(', ')}` }, `Conflit · ${r.conflicts.join(', ')}`);
    if (r.localOnly) return h('span.badge.off', { title: 'Lié à la boucle locale : inaccessible depuis le réseau' }, 'Local uniquement');
    if (!r.active) return h('span.badge.off', {}, r.source === 'scan' ? 'Hors ligne' : 'Arrêté');
    return h('span.badge.ok', {}, 'Actif');
  };
  const body = h(
    'tbody',
    {},
    shown.map((r) =>
      h(
        'tr',
        { class: r.active ? '' : 'off', tabindex: r.deviceId ? 0 : -1, onclick: () => r.deviceId && onOpen(r.deviceId), onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && r.deviceId && onOpen(r.deviceId)) as EventListener },
        h(
          'td.mono',
          {},
          r.url ? h('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer', title: r.url, onclick: stop }, String(r.port)) : String(r.port),
          r.target !== undefined && r.target !== r.port ? h('span', { style: 'color: var(--color-text-muted)' }, ` → ${r.target}`) : null,
        ),
        h('td', {}, r.proto.toUpperCase()),
        h('td', {}, r.owner),
        h('td', {}, r.hostName),
        h('td.mono', {}, bindText(r)),
        h('td', { title: SOURCE_HINTS[r.source] }, SOURCE_LABELS[r.source]),
        h('td', {}, state_(r)),
      ),
    ),
  );
  const srcBtn = (v: PortSource | 'all', label: string): HTMLElement =>
    h('button', { 'aria-pressed': String(portSource === v), onclick: () => ((portSource = v), rerender()) }, label);
  const from = h('input.input.input-sm', { type: 'number', min: '1', max: '65535', value: String(freeFrom), 'aria-label': 'Premier port à essayer', style: 'width: 6.5em' }) as HTMLInputElement;
  const proto = h('select.input.input-sm', { 'aria-label': 'Protocole' }, h('option', { value: 'tcp', selected: freeProto === 'tcp' }, 'TCP'), h('option', { value: 'udp', selected: freeProto === 'udp' }, 'UDP')) as HTMLSelectElement;
  const result = h('span.free-ports');
  const showFree = (): void => {
    freeFrom = Math.min(65535, Math.max(1, Number(from.value) || 1));
    freeProto = proto.value;
    const list = freePorts(all, freeProto, freeFrom);
    result.replaceChildren(...(list.length ? list.map((p) => h('span.badge.accent.mono', {}, String(p))) : [h('span', {}, 'aucun')]));
  };
  from.addEventListener('input', showFree);
  proto.addEventListener('change', showFree);
  showFree();
  const finder = h(
    'div.free-finder',
    { title: 'Ports libres sur cette machine : ni ouverts, ni réservés par un conteneur (même arrêté)' },
    h('span', {}, 'Ports libres à partir de'),
    from,
    proto,
    result,
  );
  const empty = shown.length ? null : h('div.empty', {}, icon(SearchX), h('div', {}, all.length ? 'Aucun port pour ces critères.' : 'Aucun port connu : lancez un scan.'));
  root.replaceChildren(
    h('div.table-head-row', {}, modeSwitch(root, onOpen), h('span.hint', {}, `${all.length} ports${conflicts.length ? ` · ${conflicts.length} en conflit` : ''}`)),
    targetScanForm(),
    h(
      'div.ports-tools',
      {},
      h('div.segmented', { role: 'group', 'aria-label': 'Origine des ports' }, srcBtn('all', 'Tous'), srcBtn('listen', 'Écoute locale'), srcBtn('published', 'Publiés'), srcBtn('internal', 'Internes'), srcBtn('scan', 'Scan réseau')),
      h('label.check', {}, h('input', { type: 'checkbox', checked: conflictsOnly, onchange: (e: Event) => ((conflictsOnly = (e.target as HTMLInputElement).checked), rerender()) }), 'Conflits seulement'),
      finder,
    ),
    h(
      'div.table-wrap',
      {},
      h('table.data', {}, h('caption.sr-only', {}, 'Inventaire des ports'), h('thead', {}, h('tr', {}, ['Port', 'Proto', 'Service', 'Machine', 'Adresse', 'Origine', 'État'].map((l) => h('th', { scope: 'col' }, l)))), body),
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

/** One row per interface (devices without interfaces get one row), with the toolbar filters. */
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
  mode = ROUTE_MODE[state.route] ?? ('ifaces' as TableMode);
  if (mode === 'web') return renderWeb(root, onOpen);
  if (mode === 'docker') return renderDocker(root, onOpen);
  if (mode === 'ports') return renderPorts(root, onOpen);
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
        h('td', {}, ports ? h('span.badge.accent', {}, String(ports)) : h('span', { style: 'color:var(--color-text-muted)' }, '0')),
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
        { class: [off ? 'off' : '', r.child ? 'child' : '', state.selected === d.id ? 'selected' : ''].join(' '), tabindex: 0, onclick: open, onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && e.target === e.currentTarget && open()) as EventListener },
        h('td', {}, statusBadge(d)),
        h('td', {}, h('div.cell-name', {}, deviceIcon(d), h('div', {}, h('div.t', {}, deviceName(d)), d.hostname && d.hostname !== deviceName(d) ? h('div.s', {}, d.hostname) : null))),
        h('td', {}, typeLabel(d)),
        h('td.mono', {}, i?.ip ?? '—'),
        h('td.mono', {}, i?.mac ?? '—'),
        h('td', {}, h('span.ellipsis', { title: i ? ifaceVendor(d, i) : '' }, (i ? ifaceVendor(d, i) : d.vendor ?? d.image) || '—')),
        h('td', {}, i ? h(`span.badge${net?.kind === 'docker' ? '.info' : ''}`, {}, netLabel(net, i.network_id)) : '—'),
        h('td', { title: portsTitle || 'Aucun port connu' }, d.ports.length ? h('span.badge.accent', {}, String(d.ports.length)) : h('span', { style: 'color:var(--color-text-muted)' }, '0')),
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
