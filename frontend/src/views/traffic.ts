import { Pause, Play, RotateCcw, Settings as SettingsIcon } from 'lucide';
import { api, ApiError } from '../api';
import { state } from '../state';
import type { Device, TrafficReport } from '../types';
import { h, icon } from '../util/dom';
import { clock, deviceName, timeAgo } from '../util/format';
import { bars, bytesFmt, countFmt, ipIndex, meter, pageHead, panel, poll, statCard } from './page-kit';
import { toast } from './toast';

/** Common service names, so a flow reads "HTTPS" rather than "443". */
const SERVICES: Record<string, string> = {
  'TCP/20': 'FTP données', 'TCP/21': 'FTP', 'TCP/22': 'SSH', 'TCP/23': 'Telnet', 'TCP/25': 'SMTP', 'UDP/53': 'DNS', 'TCP/53': 'DNS',
  'UDP/67': 'DHCP', 'UDP/68': 'DHCP', 'TCP/80': 'HTTP', 'UDP/123': 'NTP', 'UDP/137': 'NetBIOS', 'UDP/138': 'NetBIOS', 'TCP/139': 'NetBIOS',
  'UDP/161': 'SNMP', 'TCP/443': 'HTTPS', 'UDP/443': 'QUIC', 'TCP/445': 'SMB', 'UDP/514': 'Syslog', 'TCP/554': 'RTSP', 'TCP/631': 'IPP',
  'TCP/853': 'DNS sur TLS', 'TCP/993': 'IMAPS', 'TCP/1883': 'MQTT', 'UDP/1900': 'SSDP', 'TCP/2049': 'NFS', 'TCP/3306': 'MySQL',
  'TCP/3389': 'RDP', 'UDP/3478': 'STUN', 'TCP/5000': 'HTTP alt', 'TCP/5432': 'PostgreSQL', 'UDP/5353': 'mDNS', 'TCP/5900': 'VNC',
  'TCP/6379': 'Redis', 'TCP/8080': 'HTTP alt', 'TCP/8443': 'HTTPS alt', 'TCP/8883': 'MQTT TLS', 'TCP/9100': 'Impression', 'UDP/51820': 'WireGuard',
};

export function serviceName(proto: string, port: number | null): string {
  if (port === null) return proto;
  return SERVICES[`${proto}/${port}`] ?? `${proto} ${port}`;
}

/** Traffic: what goes over the network, packet by packet, from the tcpdump capture. */
export function createTraffic(openDevice: (id: string) => void): HTMLElement {
  const view = h('section.view.view-page.view-traffic', { 'aria-label': 'Trafic' });
  let report: TrafficReport | null = null;
  let error = '';
  let paused = false;

  const load = async (): Promise<void> => {
    try {
      report = await api.traffic();
      error = '';
    } catch (e) {
      error = e instanceof ApiError ? e.message : 'Trafic indisponible';
    }
    render();
  };
  poll(() => !paused && void load(), 2000, () => state.route === 'traffic');

  const who = (ip: string, idx: Map<string, Device>): HTMLElement => {
    const d = idx.get(ip);
    if (d) return h('button.link-btn', { title: ip, onclick: (e: Event) => (e.stopPropagation(), openDevice(d.id)) }, deviceName(d));
    return h('span.mono', {}, ip);
  };
  const endpoint = (ip: string, port: number | null, idx: Map<string, Device>): HTMLElement =>
    h('span.endpoint', {}, who(ip, idx), port !== null ? h('span.mono.muted', {}, `:${port}`) : null);

  function disabled(r: TrafficReport | null): HTMLElement {
    return h(
      'div.card.callout',
      {},
      h('h3', {}, 'Capture du trafic désactivée'),
      h('p', {}, 'Constellation peut lire les en-têtes des paquets qui passent par son interface réseau, avec tcpdump : qui parle à qui, avec quel protocole, sur quel port et quel volume. Le contenu des paquets n’est jamais lu ni enregistré, et les statistiques restent en mémoire.'),
      h('p.hint', {}, 'Sur un réseau avec un switch, cette machine ne voit que son propre trafic, la diffusion et le multicast. Pour voir tout le réseau : un port miroir (SPAN) sur le switch, ou Constellation installé sur le routeur.'),
      r?.error ? h('p.field-error', {}, r.error) : null,
      h('a.btn.btn-primary', { href: '#/settings' }, icon(SettingsIcon), 'Activer dans les réglages'),
    );
  }

  function render(): void {
    const actions = [
      h('button.btn', { 'aria-pressed': String(paused), onclick: () => ((paused = !paused), render()) }, icon(paused ? Play : Pause), paused ? 'Reprendre' : 'Pause'),
      h('button.btn', {
        onclick: () =>
          void api
            .resetTraffic()
            .then(load)
            .catch((e: unknown) => toast('error', 'Remise à zéro impossible', e instanceof ApiError ? e.message : undefined)),
      }, icon(RotateCcw), 'Remettre à zéro'),
    ];
    const r = report;
    const head = pageHead('Trafic', 'Paquets observés par tcpdump : protocoles, services, machines et flux, en direct.', ...(r?.enabled ? actions : []));
    if (error) return view.replaceChildren(head, h('div.empty', {}, error));
    if (!r) return view.replaceChildren(head, h('div.page-loading', {}, 'Chargement…'));
    if (!r.enabled) return view.replaceChildren(head, disabled(r));

    const idx = ipIndex(state.snapshot);
    const lastMin = r.timeline[r.timeline.length - 1];
    const rate = lastMin ? (lastMin[2] * 8) / 60 : 0;
    const status = r.error
      ? h('div.card.callout.err', {}, h('b', {}, 'Capture arrêtée : '), r.error)
      : !r.running
        ? h('div.card.callout', {}, 'Capture en cours de démarrage…')
        : null;
    const total = r.total.bytes || 1;
    const external = r.total.bytes - r.local.bytes;

    // Minute timeline padded to the last hour.
    const now = Date.now();
    const start = now - (now % 60_000) - 59 * 60_000;
    const byMin = new Map(r.timeline.map((t) => [t[0], t[2]]));
    const series = Array.from({ length: 60 }, (_, i) => byMin.get(start + i * 60_000) ?? 0);

    const protos = panel(
      'Protocoles',
      h(
        'ul.plain-list',
        {},
        r.protocols.map((p) => h('li', {}, h('b', { style: 'min-width:4.5em' }, p.name), meter(p.bytes / total), h('span.spacer'), h('span.mono', {}, bytesFmt(p.bytes)), h('span.muted.mono', { style: 'min-width:6em;text-align:right' }, `${countFmt(p.packets)} paq.`))),
      ),
    );
    const services = panel(
      'Services',
      h(
        'ul.plain-list',
        {},
        r.services.slice(0, 12).map((s) => h('li', {}, h('b', {}, serviceName(s.proto, s.port)), h('span.muted.mono', {}, `${s.proto.toLowerCase()}/${s.port}`), h('span.spacer'), h('span.mono', {}, bytesFmt(s.bytes)))),
      ),
    );
    const talkers = panel(
      'Machines les plus actives',
      h(
        'ul.plain-list',
        {},
        r.hosts.slice(0, 12).map((x) =>
          h('li', {}, who(x.ip, idx), x.local ? null : h('span.badge.info', {}, 'Internet'), h('span.spacer'), h('span.mono', { title: 'Envoyé' }, `↑ ${bytesFmt(x.sent.bytes)}`), h('span.mono', { title: 'Reçu', style: 'min-width:6.5em;text-align:right' }, `↓ ${bytesFmt(x.received.bytes)}`)),
        ),
      ),
    );

    const flows = h(
      'div.table-wrap',
      {},
      h(
        'table.data',
        {},
        h('caption.sr-only', {}, 'Flux réseau'),
        h('thead', {}, h('tr', {}, ['Client', '', 'Serveur', 'Service', 'Paquets', 'Volume', 'Dernier paquet'].map((l) => h('th', { scope: 'col' }, l)))),
        h(
          'tbody',
          {},
          r.flows.slice(0, 60).map((f) =>
            h(
              'tr',
              {},
              h('td', {}, endpoint(f.client, null, idx)),
              h('td.muted', { 'aria-hidden': 'true' }, '→'),
              h('td', {}, endpoint(f.server, f.port, idx), f.external ? h('span.badge.info', { style: 'margin-left:6px' }, 'Internet') : null),
              h('td', {}, serviceName(f.proto, f.port)),
              h('td.num', {}, countFmt(f.packets)),
              h('td.num', {}, bytesFmt(f.bytes)),
              h('td.muted', {}, timeAgo(f.last / 1000)),
            ),
          ),
        ),
      ),
    );

    const packets = h(
      'div.packet-log',
      { role: 'log', 'aria-label': 'Derniers paquets' },
      r.recent.slice(0, 60).map((p) =>
        h(
          'div.pkt',
          {},
          h('span.muted.mono', {}, clock(p.ts / 1000)),
          h('span.pkt-proto', {}, p.proto),
          endpoint(p.src, p.sport, idx),
          h('span.muted', {}, '→'),
          endpoint(p.dst, p.dport, idx),
          h('span.spacer'),
          h('span.muted', {}, serviceName(p.proto, p.sport !== null && p.dport !== null ? Math.min(p.sport, p.dport) : null)),
          h('span.mono', { style: 'min-width:5em;text-align:right' }, `${p.len} o`),
        ),
      ),
    );

    view.replaceChildren(
      head,
      status ?? h('span'),
      h(
        'div.stat-grid',
        {},
        statCard('Paquets', countFmt(r.total.packets), r.since ? `depuis ${timeAgo(r.since / 1000)}` : 'aucun pour l’instant'),
        statCard('Volume', bytesFmt(r.total.bytes)),
        statCard('Débit (dernière minute)', rate >= 1e6 ? `${(rate / 1e6).toFixed(1)} Mbit/s` : `${(rate / 1e3).toFixed(1)} kbit/s`),
        statCard('Local / Internet', `${Math.round((r.local.bytes / total) * 100)} % local`, `${bytesFmt(external)} vers ou depuis Internet`),
        statCard('Interface', r.iface ?? '—', r.demo ? 'trafic simulé (démo)' : 'tcpdump, en-têtes seulement'),
      ),
      panel('Volume par minute (dernière heure)', h('div.chart', {}, bars(series, 600, 80, 'Octets par minute'))),
      h('div.panel-grid', {}, protos, services, talkers),
      panel('Flux', h('p.hint', {}, 'Une ligne par conversation : le client contacte le service du serveur. Les plus gros volumes d’abord.'), flows),
      panel('Derniers paquets', h('p.hint', {}, 'Chaque paquet vu par l’interface : heure, protocole, source → destination, service et taille. Le contenu n’est jamais lu.'), packets),
      h('p.hint', {}, 'Sur un réseau avec un switch, cette machine ne voit que son propre trafic, la diffusion et le multicast ; un port miroir (SPAN) ou une installation sur le routeur montre tout le réseau.'),
    );
  }

  return view;
}
