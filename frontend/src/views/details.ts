import { Boxes, Container, ExternalLink, Info, Layers, Map as MapIcon, Network, ScanSearch, ScrollText, Trash, X } from 'lucide';
import { api, ApiError } from '../api';
import { ICONS, deviceVisual } from '../graph/icons';
import { runningTypes, state, toggleGroup, update } from '../state';
import type { Device, Net } from '../types';
import { h, icon } from '../util/dom';
import { groupIdOf, type ComposeGroup } from '../util/groups';
import { dateTime, deviceName, isOnline, isUnhealthy, netLabel, statusLabel, timeAgo, typeLabel } from '../util/format';
import { confirmDialog } from './dialog';
import { toast } from './toast';
import { announcementsSection, historySection, isNew, notesEditor, quickActions, servicesSection } from './device-extras';
import { alertItem, alertsFor } from './alerts';
import { openContainerLogs } from './container-logs';
import { containerActions, updateBadge } from './container-actions';
import { dockerHostAddress, dockerHostName, hostMetaOf, linksOf, portLinks, registryUrl } from '../util/docker';

export function deviceIcon(d: Device, large = false): HTMLElement {
  const v = deviceVisual(d);
  return h(`span.dev-icon${large ? '.lg' : ''}`, { style: `--c: var(${v.color})` }, icon(ICONS[v.icon]));
}

export function statusBadge(d: Device): HTMLElement {
  if (isNew(d) && isOnline(d)) return h('span.badge.info', {}, h('span.dot.new'), 'Nouveau');
  const cls = isUnhealthy(d) ? 'err' : isOnline(d) ? 'ok' : 'off';
  return h(`span.badge.${cls}`, {}, h(`span.dot.${isUnhealthy(d) ? 'error' : isOnline(d) ? 'online' : ''}`), statusLabel(d));
}

const RISKS: Record<string, string> = {
  privileged: 'Mode privilégié',
  docker_socket: 'Accès au socket Docker',
  host_root_rw: 'Racine de l’hôte en écriture',
  host_network: 'Réseau de l’hôte',
  host_pid: 'Processus de l’hôte visibles',
  root_user: 'Tourne en root',
  sensitive_caps: 'Capacités sensibles',
};

function bytes(n: unknown): string | null {
  if (typeof n !== 'number' || n <= 0) return null;
  const u = ['o', 'Ko', 'Mo', 'Go', 'To'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) (v /= 1024), i++;
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
}

/** "Analyse Docker" section built from `meta.analysis` (docker inspect). */
function dockerAnalysis(a: Record<string, unknown>): HTMLElement {
  const iso = (v: unknown) => (typeof v === 'string' && !v.startsWith('0001') ? Date.parse(v) / 1000 : null);
  const started = iso(a.started_at);
  const finished = iso(a.finished_at);
  const risks = Array.isArray(a.risks) ? (a.risks as string[]) : [];
  const mounts = Array.isArray(a.mounts) ? (a.mounts as Record<string, unknown>[]) : [];
  const caps = Array.isArray(a.cap_add) ? (a.cap_add as string[]) : [];
  const limits = [bytes(a.memory_limit) && `mémoire ${bytes(a.memory_limit)}`, typeof a.cpu_limit === 'number' && `${a.cpu_limit} CPU`].filter(Boolean).join(' · ');
  return h(
    'section.section',
    {},
    h('h3', {}, h('span', {}, 'Analyse Docker')),
    kv([
      ['Démarré', started ? `${timeAgo(started)} · ${dateTime(started)}` : null],
      ['Arrêté', finished ? `${dateTime(finished)}${typeof a.exit_code === 'number' ? ` (code ${a.exit_code})` : ''}` : null],
      ['Redémarrages', typeof a.restart_count === 'number' ? String(a.restart_count) : null],
      ['Politique', typeof a.restart_policy === 'string' && a.restart_policy ? a.restart_policy : null],
      ['Utilisateur', typeof a.user === 'string' ? h('span.mono', {}, a.user) : null],
      ['Limites', limits || 'aucune'],
      ['Système de fichiers', a.read_only ? 'lecture seule' : 'modifiable'],
      ['Capacités ajoutées', caps.length ? h('span.mono', {}, caps.join(', ')) : null],
      ['Taille de l’image', bytes(a.image_size)],
      ['Mémoire saturée', a.oom_killed ? h('span.badge.err', {}, 'tué (OOM)') : null],
    ]),
    mounts.length
      ? h(
          'div.ports',
          {},
          mounts.map((m) =>
            h('div.port', { title: String(m.type ?? '') }, h('b', {}, String(m.destination ?? '')), h('span', {}, `${String(m.source ?? '—')}${m.rw ? '' : ' (lecture seule)'}`)),
          ),
        )
      : null,
    risks.length
      ? h('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px' }, risks.map((r) => h(`span.badge.${r === 'root_user' ? 'warn' : 'err'}`, {}, RISKS[r] ?? r)))
      : h('p.hint', {}, 'Aucun point d’attention détecté.'),
  );
}

/** "Connexion" section from the Omada controller (`meta.l2`): where the device is plugged in. */
function l2Section(l: Record<string, unknown>): HTMLElement {
  const str = (k: string): string | null => (typeof l[k] === 'string' && l[k] ? (l[k] as string) : null);
  const num = (k: string): number | null => (typeof l[k] === 'number' ? (l[k] as number) : null);
  const role = str('role');
  const signal = num('signal');
  const up = str('uplink_name') ?? str('uplink_mac');
  const bars = signal === null ? null : h(`span.signal.q${Math.min(4, Math.max(1, Math.ceil(signal / 25)))}`, { title: `${signal} %` }, h('i'), h('i'), h('i'), h('i'), h('b', {}, `${signal} %`));
  return h(
    'section.section',
    {},
    h('h3', {}, h('span', {}, 'Connexion'), h('span.hint', {}, 'contrôleur Omada')),
    kv([
      ['Rôle', role === 'switch' ? 'Switch' : role === 'ap' ? 'Point d’accès' : role === 'gateway' ? 'Passerelle' : null],
      ['Modèle', str('model')],
      ['Lien', l.wireless ? `Wi-Fi${str('ssid') ? ` · ${str('ssid')}` : ''}` : up ? 'Câble' : null],
      [l.stale === true ? 'Dernier branchement' : 'Branché sur', up ? `${up}${str('uplink_port') ? ` · port ${str('uplink_port')}` : ''}` : null],
      ['Signal', bars],
      ['RSSI', num('rssi') !== null ? `${num('rssi')} dBm` : null],
      ['VLAN', num('vlan') !== null ? String(num('vlan')) : null],
      ['Clients', num('clients') !== null ? String(num('clients')) : null],
      ['Site', str('site')],
    ]),
  );
}

function kv(rows: [string, Node | string | null | undefined][]): HTMLElement {
  const dl = h('dl.kv');
  for (const [k, v] of rows) {
    if (v === null || v === undefined || v === '') continue;
    dl.append(h('dt', {}, k), h('dd', {}, v));
  }
  return dl;
}

function deepTarget(d: Device): string | null {
  const v4 = (ip: string | null): ip is string => !!ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip);
  return d.interfaces.find((i) => v4(i.ip) && i.network_id.startsWith('subnet:'))?.ip ?? d.interfaces.find((i) => v4(i.ip) && i.network_id !== 'docker:host')?.ip ?? null;
}

/** Renders the details of a device (shared by the side panel and the mobile bottom sheet). */
export function renderDetails(d: Device | undefined, onClose: () => void): HTMLElement {
  if (!d) {
    return h('div.details-empty', {}, icon(Info), h('div', {}, 'Sélectionnez un appareil sur la carte ou dans le tableau pour voir ses détails.'));
  }
  const nets = new Map<string, Net>((state.snapshot?.networks ?? []).map((n) => [n.id, n]));
  const target = deepTarget(d);
  const deepRunning = runningTypes().has('deep');
  const meta = d.meta ?? {};
  const str = (k: string): string | null => (typeof meta[k] === 'string' ? (meta[k] as string) : null);

  const scanBtn = h(
    'button.btn.btn-primary',
    {
      disabled: !target || deepRunning,
      title: !target ? 'Aucune adresse IPv4 à analyser' : deepRunning ? 'Un scan approfondi est déjà en cours' : null,
      onclick: async () => {
        if (!target) return;
        scanBtn.disabled = true;
        try {
          await api.startScan('deep', [target]);
          toast('info', 'Scan approfondi lancé', `${deviceName(d)} (${target})`);
        } catch (e) {
          toast('error', 'Impossible de lancer le scan', e instanceof ApiError ? e.message : undefined);
          scanBtn.disabled = false;
        }
      },
    },
    icon(ScanSearch),
    'Scan approfondi de cet appareil',
  );
  const forgetBtn = h(
    'button.btn.btn-danger',
    {
      disabled: d.role === 'self',
      title: d.role === 'self' ? 'Cet hôte ne peut pas être oublié' : null,
      onclick: async () => {
        const ok = await confirmDialog(
          `Oublier « ${deviceName(d)} » ?`,
          'L’appareil et son historique sont supprimés. Il réapparaîtra s’il est de nouveau détecté lors d’un prochain scan.',
          'Oublier',
          true,
        );
        if (!ok) return;
        try {
          await api.forget(d.id);
          toast('ok', 'Appareil oublié', deviceName(d));
          onClose();
        } catch (e) {
          toast('error', 'Suppression impossible', e instanceof ApiError ? e.message : undefined);
        }
      },
    },
    icon(Trash),
    'Oublier',
  );

  const ifaces = d.interfaces.map((i) => {
    const n = nets.get(i.network_id);
    const online = i.status === 'online';
    return h(
      'div.iface.card',
      {},
      h('div.top', {}, icon(n?.kind === 'docker' ? Container : Network), h('b', {}, i.ip ?? '—'), h(`span.badge.${online ? 'ok' : 'off'}`, {}, online ? 'Active' : 'Inactive')),
      h('div.row', {}, h('span', {}, 'Réseau'), h('span', {}, `${netLabel(n, i.network_id)}${n?.kind === 'subnet' && n.name ? ` · ${n.name}` : ''}`)),
      i.mac
        ? h(
            'div.row',
            {},
            h('span', {}, 'MAC'),
            h('span', {}, h('span.mono', {}, i.mac), d.kind === 'host' && i.randomized ? h('span.badge.info', { title: 'Adresse MAC privée (bit « administré localement ») : le téléphone ou l’ordinateur peut en changer.', style: 'margin-left:6px' }, 'MAC privée') : null),
          )
        : null,
      i.vendor ? h('div.row', {}, h('span', {}, 'Fabricant'), h('span', {}, i.vendor)) : null,
      i.ipv6 ? h('div.row', {}, h('span', {}, 'IPv6'), h('span.mono', {}, i.ipv6)) : null,
      i.gateway ? h('div.row', {}, h('span', {}, 'Passerelle'), h('span.mono', {}, i.gateway)) : null,
      h('div.row', {}, h('span', {}, 'Vu'), h('span', {}, timeAgo(i.last_seen))),
    );
  });

  const ports = d.ports.length
    ? h(
        'div.ports',
        {},
        d.ports.map((p) =>
          h('div.port', { title: [p.service, p.product, p.version].filter(Boolean).join(' ') }, h('b', {}, `${p.port}/${p.proto}`), h('span', {}, [p.service, p.product].filter(Boolean).join(' · ') || '—')),
        ),
      )
    : h('p.hint', {}, d.deep_scanned ? 'Aucun port ouvert détecté.' : 'Pas encore analysé : lancez un scan approfondi.');

  const published = Array.isArray(meta.published) ? (meta.published as unknown[]).map(String) : [];

  return h(
    'div.details-inner',
    {},
    h(
      'div.details-head',
      {},
      deviceIcon(d, true),
      h('div', { style: 'min-width:0' }, h('h2', {}, deviceName(d)), h('div.sub', {}, statusBadge(d), typeLabel(d), d.hostname && d.hostname !== d.name ? h('span.mono', {}, d.hostname) : null)),
      h('button.btn.btn-ghost.btn-icon.btn-sm.close', { 'aria-label': 'Fermer les détails', onclick: onClose }, icon(X)),
    ),
    h(
      'div.details-actions',
      {},
      state.route !== 'map' ? h('a.btn', { href: '#/map', title: 'Voir l’appareil sur la carte' }, icon(MapIcon), 'Sur la carte') : null,
      d.kind === 'container' ? h('button.btn', { onclick: () => openContainerLogs(d) }, icon(ScrollText), 'Journaux') : null,
      ...containerActions(d),
      scanBtn,
      forgetBtn,
    ),
    d.health?.alert ? deviceAlerts(d) : null,
    quickActions(d),
    d.role !== 'self' ? notesEditor(d) : null,
    h('section.section', {}, h('h3', {}, h('span', {}, `Interfaces (${d.interfaces.length})`)), ...ifaces),
    h('section.section', {}, h('h3', {}, h('span', {}, `Ports ouverts (${d.ports.length})`)), ports),
    d.kind === 'container' ? containerAccess(d) : null,
    servicesSection(d),
    announcementsSection(d),
    h(
      'section.section',
      {},
      h('h3', {}, h('span', {}, d.kind === 'container' ? 'Conteneur' : 'Système')),
      kv(
        d.kind === 'container'
          ? [
              ['Image', imageCell(d.image)],
              ['Mise à jour', updateBadge(d, true)],
              ['Hôte Docker', hostMetaOf(d) ? dockerHostName(d) : null],
              ['Plateforme', d.os],
              ['Santé', str('health') ? h(`span.badge.${str('health') === 'healthy' ? 'ok' : str('health') === 'unhealthy' ? 'err' : 'warn'}`, {}, str('health') ?? '') : null],
              ['Projet', str('compose_project') ? h('button.link', { title: 'Voir le projet', onclick: () => update({ selected: groupIdOf(str('compose_project') ?? '') }) }, str('compose_project') ?? '') : null],
              ['Service', str('compose_service')],
              ['Mode réseau', str('network_mode')],
              ['Ports publiés', published.length ? h('span.mono', {}, published.join(', ')) : null],
              ['ID', str('container_id') ? h('span.mono', {}, str('container_id') ?? '') : null],
            ]
          : [
              ['OS', d.os ? `${d.os}${d.os_accuracy ? ` (${d.os_accuracy} %)` : ''}` : 'Inconnu'],
              ['Famille', d.os_family],
              ['Fabricant', d.vendor],
              ['Nom d’hôte', d.hostname ? h('span.mono', {}, d.hostname) : null],
              ['Rôle', d.role === 'self' ? 'Hôte de Constellation' : d.role === 'gateway' ? 'Passerelle par défaut' : null],
              ['Proxy-ARP', typeof meta.proxy_arp === 'number' ? `répond pour ${meta.proxy_arp} adresses IP (routeur ou répéteur Wi-Fi)` : null],
            ],
      ),
    ),
    meta.l2 && typeof meta.l2 === 'object' ? l2Section(meta.l2 as Record<string, unknown>) : null,
    d.kind === 'container' && meta.analysis && typeof meta.analysis === 'object' ? dockerAnalysis(meta.analysis as Record<string, unknown>) : null,
    h(
      'section.section',
      {},
      h('h3', {}, h('span', {}, 'Historique')),
      kv([
        ['Première vue', dateTime(d.first_seen)],
        ['Dernière vue', `${timeAgo(d.last_seen)} · ${dateTime(d.last_seen)}`],
        ['Analyse', d.deep_scanned ? `${timeAgo(d.deep_scanned)}` : 'Jamais'],
      ]),
    ),
    historySection(d),
  );
}


/** Image name, linked to its registry page when the registry is known. */
export function imageCell(image: string | null): HTMLElement {
  const url = registryUrl(image);
  return url
    ? h('a.mono', { href: url, target: '_blank', rel: 'noopener noreferrer', title: 'Ouvrir la page de l’image sur son registre', onclick: (e: Event) => e.stopPropagation() }, image ?? '')
    : h('span.mono', {}, image ?? '—');
}

/** One-click access to a container: published ports, Traefik routes, its own link and tags. */
function containerAccess(d: Device): HTMLElement | null {
  const l = linksOf(d);
  const ports = portLinks(d, dockerHostAddress(state.snapshot, d));
  const ext = (url: string, label = url): HTMLElement =>
    h('a.access-link', { href: url, target: '_blank', rel: 'noopener noreferrer', title: url }, icon(ExternalLink), h('span', {}, label));
  const items = [
    l.link ? ext(l.link, `${deviceName(d)} (lien)`) : null,
    ...(l.traefik ?? []).map((u) => ext(u, u.replace(/^https?:\/\//, ''))),
    ...ports.map((p) => (p.url ? ext(p.url, `:${p.label}`) : h('span.access-link.static', { title: p.title }, h('span', {}, p.label)))),
  ].filter((x): x is HTMLElement => !!x);
  if (!items.length && !l.tags?.length) return null;
  return h(
    'section.section',
    {},
    h('h3', {}, h('span', { title: 'Ports publiés, routes Traefik et libellés constellation.* / dockpeek.*' }, 'Accès')),
    items.length ? h('div.access', {}, ...items) : null,
    l.tags?.length ? h('div.tags', {}, ...l.tags.map((t) => h('span.tag', {}, t))) : null,
  );
}

/** Live alerts of a device, loaded from the alert centre (cached per state version). */
function deviceAlerts(d: Device): HTMLElement {
  const list = h('ul.alert-list.compact', {}, h('li.hint', {}, 'Chargement…'));
  void alertsFor(d.id)
    .then((rows) => list.replaceChildren(...(rows.length ? rows.map((a) => alertItem(a)) : [h('li.hint', {}, 'Aucune alerte en cours.')])))
    .catch(() => list.replaceChildren(h('li.hint', {}, 'Alertes indisponibles.')));
  return h('section.section', {}, h('h3', {}, h('span', {}, 'Alertes en cours')), list);
}

/** Details of a compose project shown as one node: summary and its containers. */
export function renderGroupDetails(g: ComposeGroup, onClose: () => void): HTMLElement {
  const nets = new Map<string, Net>((state.snapshot?.networks ?? []).map((n) => [n.id, n]));
  const open = state.expanded.has(g.id);
  const netIds = [...new Set(g.members.flatMap((m) => m.interfaces.map((i) => i.network_id)))];
  const published = [...new Set(g.members.flatMap((m) => (Array.isArray(m.meta?.published) ? (m.meta.published as unknown[]).map(String) : [])))];
  const images = [...new Set(g.members.map((m) => m.image).filter(Boolean))];
  const risks = new Map<string, string[]>();
  for (const m of g.members) {
    const a = m.meta?.analysis as Record<string, unknown> | undefined;
    for (const r of Array.isArray(a?.risks) ? (a.risks as string[]) : []) risks.set(r, [...(risks.get(r) ?? []), deviceName(m)]);
  }

  const openMember = (id: string): void => {
    toggleGroup(g.id, true);
    update({ selected: id });
  };
  const members = g.members.map((m) =>
    h(
      'div.iface.card.member',
      { role: 'button', tabindex: 0, title: 'Voir ce conteneur', onclick: () => openMember(m.id), onkeydown: ((e: KeyboardEvent) => e.key === 'Enter' && openMember(m.id)) as EventListener },
      h('div.top', {}, deviceIcon(m), h('b', {}, deviceName(m)), statusBadge(m)),
      typeof m.meta?.compose_service === 'string' && m.meta.compose_service !== deviceName(m) ? h('div.row', {}, h('span', {}, 'Service'), h('span', {}, m.meta.compose_service)) : null,
      h('div.row', {}, h('span', {}, 'Image'), h('span.mono.ellipsis', {}, m.image ?? '—')),
      h('div.row', {}, h('span', {}, 'IP'), h('span.mono', {}, m.interfaces.map((i) => i.ip).filter(Boolean).join(', ') || '—')),
      m.ports.length ? h('div.row', {}, h('span', {}, 'Ports'), h('span.mono', {}, m.ports.map((p) => `${p.port}/${p.proto}`).join(', '))) : null,
    ),
  );

  return h(
    'div.details-inner',
    {},
    h(
      'div.details-head',
      {},
      h('span.dev-icon.lg', { style: '--c: var(--color-node-container-from)' }, icon(Boxes)),
      h('div', { style: 'min-width:0' }, h('h2', {}, g.project), h('div.sub', {}, groupBadge(g), 'Projet compose')),
      h('button.btn.btn-ghost.btn-icon.btn-sm.close', { 'aria-label': 'Fermer les détails', onclick: onClose }, icon(X)),
    ),
    h('div.details-actions', {}, h('button.btn.btn-primary', { 'aria-pressed': String(open), onclick: () => toggleGroup(g.id) }, icon(Layers), open ? 'Regrouper sur la carte' : 'Détailler sur la carte')),
    h(
      'section.section',
      {},
      h('h3', {}, h('span', {}, 'Résumé')),
      kv([
        ['Conteneurs', `${g.members.length} (${g.running} actifs)`],
        ['Réseaux', netIds.length ? netIds.map((id) => netLabel(nets.get(id), id)).join(', ') : null],
        ['Ports publiés', published.length ? h('span.mono', {}, published.join(', ')) : null],
        ['Images', images.length ? h('span.mono', {}, images.join(', ')) : null],
      ]),
      risks.size
        ? h('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px' }, [...risks].map(([r, who]) => h(`span.badge.${r === 'root_user' ? 'warn' : 'err'}`, { title: who.join(', ') }, `${RISKS[r] ?? r} (${who.length})`)))
        : h('p.hint', {}, 'Aucun point d’attention détecté.'),
    ),
    h('section.section', {}, h('h3', {}, h('span', {}, `Conteneurs (${g.members.length})`)), ...members),
  );
}

/** Status of a compose project: all up, partly up, stopped or in error. */
export function groupBadge(g: ComposeGroup): HTMLElement {
  if (g.unhealthy) return h('span.badge.err', {}, h('span.dot.error'), 'En erreur');
  if (g.running === g.members.length) return h('span.badge.ok', {}, h('span.dot.online'), `${g.running}/${g.members.length} actifs`);
  if (g.running) return h('span.badge.warn', {}, h('span.dot'), `${g.running}/${g.members.length} actifs`);
  return h('span.badge.off', {}, h('span.dot'), 'Arrêté');
}
