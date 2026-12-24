// What the network equipment knows of a device: ports, power, radios, connection. Shared by the
// panel beside the map and by the full card. A block without data is not drawn.
import { Zap } from 'lucide';
import { l2Of, type MapNode, type NetMap, type PortInfo } from '../graph/links';
import { h, icon } from '../util/dom';
import { deviceName, plural, timeAgo } from '../util/format';
import { flow, stateMark, STATE_LABEL } from './netmap';
import { bytesFmt, meter } from './page-kit';

type Row = [string, Node | string | null | undefined | false];

export function rows(list: Row[], cls = ''): HTMLElement | null {
  const shown = list.filter(([, v]) => v);
  return shown.length ? h('dl', { class: cls }, shown.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v as Node | string)])) : null;
}

const speedText = (mbit: number): string => (mbit >= 1000 ? `${(mbit / 1000).toLocaleString('fr-FR')} Gbit/s` : `${mbit} Mbit/s`);
const watts = (w: number): string => `${w.toLocaleString('fr-FR', { maximumFractionDigits: 1 })} W`;
const duration = (s: number): string => (s >= 2 * 86400 ? `${Math.floor(s / 86400)} j` : s >= 7200 ? `${Math.floor(s / 3600)} h` : `${Math.max(1, Math.floor(s / 60))} min`);
const gauge = (label: Node | string, percent: number, text = `${percent} %`): HTMLElement => h('div.gauge', {}, h('span', {}, label), h('span', {}, text), meter(percent / 100, percent > 70 ? 'warn' : ''));

export function signalBars(signal: number): HTMLElement {
  return h(`span.signal.q${Math.min(4, Math.max(1, Math.ceil(signal / 25)))}`, { title: `${signal} %` }, h('i'), h('i'), h('i'), h('i'), h('b', {}, `${signal} %`));
}

/** What is plugged into a port. A device that left does not hide the one that took its place, and
 * is not shown on a port the controller says is free. */
export function pluggedInto(p: PortInfo, kids: MapNode[]): MapNode[] {
  const here = kids.filter((k) => k.link?.medium === 'cable' && k.link.port === String(p.port));
  const now = here.filter((k) => !k.link!.old);
  return now.length || p.link === false ? now : here;
}

/** `go` selects a device; `data-peek` lets the map light the one a port leads to. */
export function equipment(n: MapNode, map: NetMap, go: (id: string) => void): (HTMLElement | null)[] {
  const d = n.device;
  const l = l2Of(d);
  const on = d.status === 'online';
  const up = n.link?.certain ? map.nodes.get(n.link.parent) : undefined;
  const kids = n.kids.filter((k) => k.link?.medium !== 'docker');
  const title = (t: string, ...rest: (Node | string | null)[]): HTMLElement => h('h3', {}, t, rest);
  const pick = (k: MapNode, right: (Node | string | null)[] = []): HTMLElement =>
    h('button.pick', { 'data-k': `go-${k.device.id}`, 'data-peek': k.device.id, onclick: () => go(k.device.id) }, stateMark(k.state), h('span.t', {}, deviceName(k.device)), right, k.state === 'ok' ? null : h('span.muted', {}, STATE_LABEL[k.state]));

  const wifi = kids.filter((k) => k.link?.medium === 'wifi');
  const wired = kids.filter((k) => k.link?.medium === 'cable' && k.link.port);
  const total = (l.ports ?? []).reduce((t, p) => t + (p.poe ?? 0), 0);
  const infra = l.role === 'switch' || l.role === 'ap' || l.role === 'gateway';

  const facts = rows([
    ['Modèle', infra && l.model],
    ['Version', l.firmware && [l.firmware, l.upgrade ? 'mise à jour disponible' : ''].filter(Boolean).join(', ')],
    [n.link?.medium === 'docker' ? 'Machine' : l.stale ? 'Dernier branchement' : 'Branché sur', up ? h('button.link', { 'data-k': 'up', 'data-peek': up.device.id, onclick: () => go(up.device.id) }, deviceName(up.device)) : (l.uplink_name ?? null)],
    [n.link?.medium === 'wifi' ? 'Wi-Fi' : 'Port', n.link?.medium === 'wifi' ? [l.ssid, l.band].filter(Boolean).join(', ') : l.uplink_port],
    ['Signal', on && l.signal !== undefined ? signalBars(l.signal) : null],
    ['Puissance reçue', on && l.rssi !== undefined ? `${l.rssi} dBm` : null],
    ['VLAN', l.vlan !== undefined && String(l.vlan)],
    ['Alimentation PoE', n.poe !== undefined && watts(n.poe)],
    ['Débit moyen', n.rate && flow(n.rate)],
    [infra ? 'Allumé depuis' : 'Connecté depuis', on && !n.readAt && l.uptime !== undefined && duration(l.uptime)],
    ['Trafic de la connexion', on && !infra && l.down_bytes !== undefined && `↓ ${bytesFmt(l.down_bytes)} · ↑ ${bytesFmt(l.up_bytes ?? 0)}`],
    ['Site', l.site],
    ['Dernier relevé', !!n.readAt && timeAgo(n.readAt)],
  ]);

  const load = on && (l.cpu !== undefined || l.mem !== undefined) ? h('div', {}, title('Charge'), l.cpu !== undefined ? gauge('Processeur', l.cpu) : null, l.mem !== undefined ? gauge('Mémoire', l.mem) : null) : null;

  const wan = (l.ports ?? [])
    .filter((p) => p.wan)
    .map((p) =>
      h(
        'div',
        {},
        title(`Internet, port ${p.port}`),
        rows([
          ['État', p.link === false ? 'débranché' : p.internet === undefined ? null : p.internet ? 'connecté' : 'pas d’Internet'],
          ['Adresse', p.ip ? h('span.mono', {}, p.ip) : null],
          ['Vitesse', !!p.speed && speedText(p.speed)],
          ['Débit moyen', on && !n.readAt && p.down !== undefined && flow({ down: p.down, up: p.up ?? 0 })],
        ]),
      ),
    );

  const radios =
    on && l.radios?.length
      ? h(
          'div',
          {},
          title('Radios'),
          l.radios.map((r) => {
            const name = h('span', {}, h('b', {}, r.band), ' ', h('span.muted', {}, [r.channel && `canal ${r.channel}`, r.width, r.power && `${r.power} dBm`].filter(Boolean).join(', ')));
            return r.busy === undefined ? h('div.gauge', {}, name) : gauge(name, r.busy, `occupé à ${r.busy} %`);
          }),
        )
      : null;

  const ssids = [...new Set(wifi.map((k) => k.link?.ssid).filter((s) => s !== undefined))].sort();
  const nets = ssids.length ? h('div', {}, title('Réseaux Wi-Fi'), rows(ssids.map((s): Row => [s, plural(wifi.filter((k) => k.link?.ssid === s).length, 'appareil', 'appareils')]))) : null;
  const heard = (k: MapNode): number => (k.device.status === 'online' ? (k.link?.signal ?? 101) : 102);
  const clients = wifi.length
    ? h('div', {}, title('Appareils en Wi-Fi', h('small', {}, 'signal le plus faible d’abord')), h('div.picks', {}, [...wifi].sort((a, b) => heard(a) - heard(b)).map((k) => pick(k, [k.link?.signal === undefined ? null : signalBars(k.link.signal)]))))
    : null;

  // Without the controller's list, only the ports in use are known.
  const known = !!l.ports?.length;
  const list: PortInfo[] = known ? l.ports! : [...new Set(wired.map((k) => k.link!.port!))].map(Number).filter(Number.isInteger).sort((a, b) => a - b).map((port) => ({ port }));
  const at = (p: PortInfo): MapNode[] => pluggedInto(p, kids);
  const shown = new Set(list.map((p) => String(p.port)));
  const two = list.length > 8;
  const face = (p: PortInfo): HTMLElement => {
    const here = at(p);
    const bad = here.some((k) => k.state === 'down' || k.state === 'cut');
    const lit = p.link ?? here.some((k) => k.device.status === 'online');
    const what = [here.map((k) => deviceName(k.device)).join(', ') || (p.wan ? 'Internet' : p.link ? 'appareil non identifié' : p.link === false ? 'libre' : 'état inconnu'), p.speed && speedText(p.speed), p.poe !== undefined && `PoE ${watts(p.poe)}`, p.blocked && 'bloqué (boucle)', bad && 'en panne ou coupé'].filter(Boolean).join(', ');
    return h(
      `button.port-key${bad || p.blocked ? '.bad' : lit ? '.up' : ''}`,
      { 'data-k': `port-${p.port}`, 'data-peek': here[0]?.device.id, disabled: !here.length, 'aria-label': `Port ${p.port}, ${what}`, title: `Port ${p.port} : ${what}`, onclick: () => go(here[0].device.id) },
      String(p.port),
      p.poe === undefined ? null : icon(Zap),
    );
  };
  // As on the front of the switch: odd ports above, even ones below.
  const inOrder = two ? [...list.filter((_, i) => i % 2 === 0), ...list.filter((_, i) => i % 2 === 1)] : list;
  const used = list.filter((p) => p.link).length;
  const others = wired.filter((k) => !shown.has(k.link!.port!));
  const ports = list.length || others.length
    ? h(
        'div',
        {},
        title('Ports'),
        !list.length ? null : h('div.port-face', { style: `--cols:${two ? Math.ceil(list.length / 2) : list.length}` }, inOrder.map(face)),
        h('p.muted', {}, known ? `${plural(used, 'port utilisé', 'ports utilisés')} sur ${list.length}${total ? `, ${watts(total)} fournis en PoE` : ''}` : 'Seuls les ports utilisés sont connus.'),
        h('div.picks', {}, list.flatMap((p) => at(p).map((k) => pick(k, [h('span.mono.muted', {}, [`P${p.port}`, p.poe === undefined ? '' : watts(p.poe)].filter(Boolean).join(' · '))]))), others.map((k) => pick(k, [h('span.mono.muted', {}, k.link!.port!)]))),
      )
    : null;

  const note = n.state === 'cut' ? h('p.muted', {}, 'Cet appareil n’est pas en panne : l’équipement auquel il est branché ne répond plus.') : null;
  return [note, facts, load, ...wan, radios, nets, ports, clients];
}
