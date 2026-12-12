import { Container, Info, Network, ScanSearch, Trash, X } from 'lucide';
import { api, ApiError } from '../api';
import { ICONS, deviceVisual } from '../graph/icons';
import { runningTypes, state } from '../state';
import type { Device, Net } from '../types';
import { h, icon } from '../util/dom';
import { dateTime, deviceName, isOnline, isUnhealthy, netLabel, statusLabel, timeAgo, typeLabel } from '../util/format';
import { confirmDialog } from './dialog';
import { toast } from './toast';

export function deviceIcon(d: Device, large = false): HTMLElement {
  const v = deviceVisual(d);
  return h(`span.dev-icon${large ? '.lg' : ''}`, { style: `--c: var(${v.color})` }, icon(ICONS[v.icon]));
}

export function statusBadge(d: Device): HTMLElement {
  const cls = isUnhealthy(d) ? 'err' : isOnline(d) ? 'ok' : 'off';
  return h(`span.badge.${cls}`, {}, h(`span.dot.${isUnhealthy(d) ? 'error' : isOnline(d) ? 'online' : ''}`), statusLabel(d));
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
      i.mac ? h('div.row', {}, h('span', {}, 'MAC'), h('span.mono', {}, i.mac)) : null,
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
    h('div.details-actions', {}, scanBtn, forgetBtn),
    h('section.section', {}, h('h3', {}, h('span', {}, `Interfaces (${d.interfaces.length})`)), ...ifaces),
    h('section.section', {}, h('h3', {}, h('span', {}, `Ports ouverts (${d.ports.length})`)), ports),
    h(
      'section.section',
      {},
      h('h3', {}, h('span', {}, d.kind === 'container' ? 'Conteneur' : 'Système')),
      kv(
        d.kind === 'container'
          ? [
              ['Image', h('span.mono', {}, d.image ?? '—')],
              ['Plateforme', d.os],
              ['Santé', str('health') ? h(`span.badge.${str('health') === 'healthy' ? 'ok' : str('health') === 'unhealthy' ? 'err' : 'warn'}`, {}, str('health') ?? '') : null],
              ['Projet', str('compose_project')],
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
            ],
      ),
    ),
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
  );
}

