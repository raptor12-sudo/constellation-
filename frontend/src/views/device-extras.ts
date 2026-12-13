// Device card extras: quick actions (Wake-on-LAN, shortcuts per open port), notes and labels,
// and the device's history.
import { Copy, ExternalLink, History, Power, ShieldCheck, Star } from 'lucide';
import { api, ApiError } from '../api';
import { state } from '../state';
import type { Announcement, Device, DeviceEvent, Notes, Port, WebService } from '../types';
import { h, icon } from '../util/dom';
import { dateTime, deviceName, isOnline, timeAgo } from '../util/format';
import { toast } from './toast';

/** A host found since the last review ("nouveau, non validé"). */
export function isNew(d: Device): boolean {
  return d.kind === 'host' && d.role !== 'self' && d.notes?.approved === false;
}

function primaryV4(d: Device): string | null {
  const v4 = (ip: string | null): ip is string => !!ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip);
  return (
    d.interfaces.find((i) => v4(i.ip) && i.status === 'online' && !i.network_id.startsWith('docker:'))?.ip ??
    d.interfaces.find((i) => v4(i.ip))?.ip ??
    null
  );
}

interface Shortcut {
  label: string;
  title: string;
  href?: string;
  copy?: string;
}

const HTTPS_PORTS = new Set([443, 8443, 9443, 10443, 5001, 8006, 4443]);
const HTTP_PORTS = new Set([80, 8080, 8000, 8008, 8081, 8888, 3000, 5000, 9000, 9090, 8123, 32400, 81, 5080]);

/** Shortcuts generated from the open ports: web pages, ssh/RDP commands, file shares, VNC. */
export function shortcuts(d: Device): Shortcut[] {
  const ip = primaryV4(d);
  if (!ip) return [];
  const out: Shortcut[] = [];
  const seen = new Set<string>();
  const add = (s: Shortcut): void => {
    const k = s.href ?? s.copy ?? s.label;
    if (!seen.has(k)) (seen.add(k), out.push(s));
  };
  for (const p of d.ports as Port[]) {
    if (p.proto !== 'tcp') continue;
    const svc = (p.service ?? '').toLowerCase();
    const tls = svc.includes('https') || svc.includes('ssl') || HTTPS_PORTS.has(p.port);
    const named = d.services?.find((x) => x.port === p.port)?.title;
    const webLabel = named ? (named.length > 28 ? `${named.slice(0, 27)}…` : named) : `Web ${p.port}`;
    if (tls && (svc.includes('http') || HTTPS_PORTS.has(p.port))) {
      add({ label: webLabel, title: `Ouvrir https://${ip}:${p.port}`, href: `https://${ip}${p.port === 443 ? '' : `:${p.port}`}/` });
    } else if (svc.startsWith('http') || HTTP_PORTS.has(p.port)) {
      add({ label: webLabel, title: `Ouvrir http://${ip}:${p.port}`, href: `http://${ip}${p.port === 80 ? '' : `:${p.port}`}/` });
    } else if (p.port === 22 || svc === 'ssh') {
      add({ label: 'SSH', title: 'Copier la commande ssh', copy: `ssh ${p.port === 22 ? '' : `-p ${p.port} `}${ip}` });
    } else if (p.port === 3389 || svc.includes('ms-wbt')) {
      add({ label: 'Bureau à distance', title: 'Copier la commande RDP', copy: `mstsc /v:${ip}` });
    } else if (p.port === 445 || svc.includes('microsoft-ds')) {
      add({ label: 'Partage SMB', title: `Ouvrir smb://${ip}`, href: `smb://${ip}/` });
    } else if (p.port === 5900 || svc.startsWith('vnc')) {
      add({ label: 'VNC', title: `Ouvrir vnc://${ip}:${p.port}`, href: `vnc://${ip}:${p.port}` });
    }
  }
  return out;
}

async function copy(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast('ok', 'Copié', text);
  } catch {
    // Clipboard API needs HTTPS or localhost; fall back to a prompt the user can copy from.
    window.prompt('Copiez la commande :', text);
  }
}

/** "Accès rapide" section: Wake-on-LAN and one button per useful open port. */
export function quickActions(d: Device): HTMLElement | null {
  const list = shortcuts(d);
  const macs = d.interfaces.some((i) => i.mac);
  const wol = d.kind === 'host' && d.role !== 'self' && macs;
  if (!list.length && !wol) return null;
  const wake = h(
    'button.btn.btn-sm',
    {
      title: isOnline(d) ? 'L’appareil est déjà en ligne' : 'Envoyer un paquet magique sur le réseau local',
      onclick: async () => {
        wake.disabled = true;
        try {
          const r = await api.wake(d.id);
          toast('ok', r.demo ? 'Wake-on-LAN (démo : rien n’est envoyé)' : 'Wake-on-LAN envoyé', deviceName(d));
        } catch (e) {
          toast('error', 'Wake-on-LAN impossible', e instanceof ApiError ? e.message : undefined);
        } finally {
          wake.disabled = false;
        }
      },
    },
    icon(Power),
    'Réveiller (WoL)',
  ) as HTMLButtonElement;
  return h(
    'section.section',
    {},
    h('h3', {}, h('span', {}, 'Accès rapide')),
    h(
      'div.shortcuts',
      {},
      wol ? wake : null,
      list.map((s) =>
        s.href
          ? h('a.btn.btn-sm', { href: s.href, target: '_blank', rel: 'noopener noreferrer', title: s.title }, icon(ExternalLink), s.label)
          : h('button.btn.btn-sm', { title: s.title, onclick: () => void copy(s.copy ?? '') }, icon(Copy), s.label),
      ),
    ),
  );
}

/** Notes, owner, labels, critical flag; saved on demand. */
export function notesEditor(d: Device): HTMLElement {
  const n: Notes = d.notes ?? { notes: '', tags: [], owner: '', critical: false, approved: true };
  const notes = h('textarea.input', { rows: 3, maxlength: 4000, placeholder: 'Ex. Switch baie n°2 · port 14 · ne pas redémarrer avant 20 h' }, n.notes) as HTMLTextAreaElement;
  notes.value = n.notes;
  const owner = h('input.input', { value: n.owner, maxlength: 120, placeholder: 'Responsable' }) as HTMLInputElement;
  const tags = h('input.input', { value: n.tags.join(', '), maxlength: 400, placeholder: 'Étiquettes séparées par des virgules (prod, caméras…)' }) as HTMLInputElement;
  const critical = h('input', { type: 'checkbox', role: 'switch', checked: n.critical }) as HTMLInputElement;
  const save = async (approved = n.approved): Promise<void> => {
    const body: Notes = {
      notes: notes.value,
      owner: owner.value,
      tags: tags.value.split(',').map((t) => t.trim()).filter(Boolean),
      critical: critical.checked,
      approved,
    };
    try {
      await api.saveNotes(d.id, body);
      toast('ok', approved && !n.approved ? 'Appareil validé' : 'Notes enregistrées', deviceName(d));
    } catch (e) {
      toast('error', 'Enregistrement impossible', e instanceof ApiError ? e.message : undefined);
    }
  };
  return h(
    'section.section.notes',
    {},
    h('h3', {}, h('span', {}, 'Notes et responsable')),
    d.kind === 'host' && d.role !== 'self' && !n.approved
      ? h('div.new-banner', {}, h('span', {}, 'Nouvel appareil, pas encore validé.'), h('button.btn.btn-sm.btn-primary', { onclick: () => void save(true) }, icon(ShieldCheck), 'Valider'))
      : null,
    notes,
    h('div.notes-row', {}, owner, tags),
    h('label.switch-row', {}, critical, icon(Star), 'Machine critique (alerte si elle ne répond plus)'),
    h('div', { style: 'display:flex;justify-content:flex-end' }, h('button.btn.btn-sm', { onclick: () => void save() }, 'Enregistrer')),
  );
}

const cache = new Map<string, { at: number; events: DeviceEvent[] }>();
const EVENT_ICON: Record<string, string> = {
  new: 'new',
  online: 'ok',
  offline: 'off',
  ip_change: 'info',
  ip_reassigned: 'warn',
  port_opened: 'warn',
  port_closed: 'info',
  stopped: 'off',
  started: 'ok',
  alert: 'err',
  alert_resolved: 'ok',
};

/** "Journal de l’appareil": loaded lazily, cached a few seconds (the card re-renders often). */
export function historySection(d: Device): HTMLElement {
  const list = h('ol.timeline', {}, h('li.hint', {}, 'Chargement…'));
  const render = (events: DeviceEvent[]): void => {
    list.replaceChildren(
      ...(events.length
        ? events.map((e) =>
            h(
              `li.ev.${EVENT_ICON[e.kind] ?? 'info'}`,
              {},
              h('span.dot'),
              h('div', {}, h('div.t', {}, e.message), h('div.s', { title: dateTime(e.ts) }, `${timeAgo(e.ts)} · ${dateTime(e.ts)}`)),
            ),
          )
        : [h('li.hint', {}, 'Rien à signaler pour l’instant.')]),
    );
  };
  const hit = cache.get(d.id);
  if (hit && Date.now() - hit.at < 10_000) render(hit.events);
  else
    void api
      .events(d.id, 50)
      .then((events) => {
        cache.set(d.id, { at: Date.now(), events });
        render(events);
      })
      .catch(() => list.replaceChildren(h('li.hint', {}, 'Historique indisponible.')));
  return h('section.section', {}, h('h3', {}, h('span', {}, 'Journal de l’appareil'), icon(History)), list);
}

/** Number of hosts waiting for review. */
export function newCount(): number {
  return (state.snapshot?.devices ?? []).filter(isNew).length;
}

/** Days left before `notAfter` (negative once expired), and the matching level. */
export function certCountdown(notAfter: number, now = Date.now() / 1000): { days: number; level: 'ok' | 'info' | 'warn' | 'err'; label: string } {
  const left = notAfter - now;
  const days = Math.ceil(left / 86400);
  if (left <= 0) return { days, level: 'err', label: `expiré depuis ${Math.max(1, -days)} j` };
  const level = left <= 86400 ? 'err' : left <= 7 * 86400 ? 'warn' : left <= 30 * 86400 ? 'info' : 'ok';
  return { days, level, label: `J-${days}` };
}

function serviceUrl(ip: string, s: WebService): string {
  const def = s.tls ? 443 : 80;
  return `${s.tls ? 'https' : 'http'}://${ip}${s.port === def ? '' : `:${s.port}`}/`;
}

/** "Services web": landing page titles and certificates read by the probes after a deep scan. */
export function servicesSection(d: Device): HTMLElement | null {
  const ip = primaryV4(d);
  if (!d.services?.length || !ip) return null;
  const items = d.services.map((s) => {
    const c = s.cert;
    const cd = c ? certCountdown(c.not_after) : null;
    return h(
      'div.service.card',
      {},
      h(
        'div.top',
        {},
        h('a.mono', { href: serviceUrl(ip, s), target: '_blank', rel: 'noopener noreferrer' }, `${s.tls ? 'https' : 'http'} :${s.port}`),
        cd ? h(`span.badge.${cd.level}`, { title: `Expire le ${dateTime(c?.not_after ?? 0)}` }, cd.label) : null,
      ),
      h('div.t', {}, s.title ?? h('span.hint', {}, 'Sans titre')),
      s.server ? h('div.row', {}, h('span', {}, 'Serveur'), h('span', {}, s.server)) : null,
      c
        ? [
            h('div.row', {}, h('span', {}, 'Certificat'), h('span.mono', {}, c.subject ?? '—')),
            h('div.row', {}, h('span', {}, 'Émetteur'), h('span', {}, c.self_signed ? 'Auto-signé' : [c.issuer_org, c.issuer].filter(Boolean).join(' · ') || '—')),
            h('div.row', {}, h('span', {}, 'Expire le'), h('span', {}, dateTime(c.not_after))),
            c.san.length ? h('div.row', {}, h('span', {}, 'Noms (SAN)'), h('span.mono', { title: c.san.join(', ') }, c.san.slice(0, 4).join(', ') + (c.san.length > 4 ? ` +${c.san.length - 4}` : ''))) : null,
          ]
        : null,
      s.favicon_mmh3 !== null ? h('div.row', {}, h('span', {}, 'Favicon'), h('span.mono', { title: 'Empreinte MurmurHash3 (compatible Shodan http.favicon.hash)' }, String(s.favicon_mmh3))) : null,
    );
  });
  return h('section.section', {}, h('h3', {}, h('span', {}, `Services web (${d.services.length})`)), ...items);
}

/** Readable names of common DNS-SD service types. */
const MDNS_LABELS: Record<string, string> = {
  '_ipp._tcp': 'Impression IPP',
  '_ipps._tcp': 'Impression IPP (TLS)',
  '_printer._tcp': 'Impression LPD',
  '_pdl-datastream._tcp': 'Impression brute (9100)',
  '_scanner._tcp': 'Scanner',
  '_uscan._tcp': 'Scanner (eSCL)',
  '_airplay._tcp': 'AirPlay',
  '_raop._tcp': 'AirPlay audio',
  '_googlecast._tcp': 'Google Cast',
  '_amzn-wplay._tcp': 'Amazon Fire TV',
  '_androidtvremote2._tcp': 'Android TV',
  '_spotify-connect._tcp': 'Spotify Connect',
  '_sonos._tcp': 'Sonos',
  '_hap._tcp': 'HomeKit',
  '_hap._udp': 'HomeKit (Thread)',
  '_matter._tcp': 'Matter',
  '_esphomelib._tcp': 'ESPHome',
  '_home-assistant._tcp': 'Home Assistant',
  '_smb._tcp': 'Partage SMB',
  '_afpovertcp._tcp': 'Partage AFP',
  '_adisk._tcp': 'Time Machine',
  '_nfs._tcp': 'Partage NFS',
  '_ssh._tcp': 'SSH',
  '_sftp-ssh._tcp': 'SFTP',
  '_device-info._tcp': 'Informations appareil',
  '_companion-link._tcp': 'Appareil Apple',
  '_axis-video._tcp': 'Caméra Axis',
  '_rtsp._tcp': 'Flux RTSP',
  '_http._tcp': 'Interface web',
  '_workstation._tcp': 'Poste de travail',
};

/** `urn:schemas-upnp-org:device:MediaRenderer:1` → `MediaRenderer`. */
function upnpType(t: string): string {
  const m = /:device:([^:]+)/.exec(t);
  return m ? m[1] : t;
}

const ANNOUNCE_FIELDS: [string, string][] = [
  ['friendly_name', 'Nom'],
  ['fn', 'Nom'],
  ['manufacturer', 'Fabricant'],
  ['usb_mfg', 'Fabricant'],
  ['model_name', 'Modèle'],
  ['model', 'Modèle'],
  ['md', 'Modèle'],
  ['ty', 'Modèle'],
  ['usb_mdl', 'Modèle'],
  ['model_number', 'Référence'],
  ['port', 'Port'],
  ['host', 'Hôte'],
  ['server', 'Serveur'],
];

function announceItem(a: Announcement): HTMLElement {
  const title = a.proto === 'ssdp' ? `UPnP · ${upnpType(a.service)}` : `mDNS · ${MDNS_LABELS[a.service] ?? a.service}`;
  const seen = new Set<string>();
  const rows = ANNOUNCE_FIELDS.flatMap(([k, label]) => {
    const v = a.fields[k];
    if (!v || seen.has(label)) return [];
    seen.add(label);
    return [h('div.row', {}, h('span', {}, label), h(k === 'port' || k === 'host' ? 'span.mono' : 'span', {}, v))];
  });
  const showInstance = a.proto === 'mdns' && a.instance && a.instance !== a.fields.fn;
  return h(
    'div.service.card',
    {},
    h('div.top', {}, h('span', { title: a.service }, title), h('span.hint', { title: dateTime(a.last_seen) }, timeAgo(a.last_seen))),
    showInstance ? h('div.t', {}, a.instance) : null,
    ...rows,
  );
}

/** What the device announces about itself on the LAN (mDNS, SSDP). */
export function announcementsSection(d: Device): HTMLElement | null {
  if (!d.announcements?.length) return null;
  return h(
    'section.section',
    {},
    h('h3', {}, h('span', { title: 'Services annoncés par l’appareil lui-même en mDNS (Bonjour) ou SSDP (UPnP)' }, `Annonces réseau (${d.announcements.length})`)),
    ...d.announcements.map(announceItem),
  );
}
