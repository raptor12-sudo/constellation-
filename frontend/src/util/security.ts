import type { Alert, Device, Severity, StateSnapshot } from '../types';
import { deviceName, isOnline, plural } from './format';
import { portInventory } from './ports';

/** A security observation derived from real scan data, with what to do about it. */
export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  /** Title that reads well before « sur <appareil> ». */
  short?: string;
  hint?: string;
  detail: string;
  advice: string;
  devices: string[];
}

/** Ports whose exposure is a known risk on a home or small office network. */
const RISKY: Record<string, { label: string; sev: Severity; advice: string }> = {
  'tcp/23': { label: 'Telnet', sev: 'critical', advice: 'Désactivez Telnet (mots de passe en clair) et utilisez SSH.' },
  'tcp/2375': { label: 'API Docker sans TLS', sev: 'critical', advice: 'Fermez le port 2375 : il donne le contrôle total de l’hôte. Utilisez le socket local ou TLS (2376).' },
  'tcp/21': { label: 'FTP', sev: 'warning', advice: 'FTP transmet les identifiants en clair : préférez SFTP.' },
  'tcp/445': { label: 'SMB', sev: 'warning', advice: 'Gardez SMB sur le réseau local, désactivez SMBv1 et protégez les partages par mot de passe.' },
  'tcp/139': { label: 'NetBIOS', sev: 'warning', advice: 'NetBIOS n’est plus nécessaire sur un réseau moderne : désactivez-le.' },
  'tcp/3389': { label: 'Bureau à distance (RDP)', sev: 'warning', advice: 'N’exposez pas RDP : passez par un VPN et activez l’authentification réseau (NLA).' },
  'tcp/5900': { label: 'VNC', sev: 'warning', advice: 'VNC est souvent peu protégé : mot de passe fort, ou accès via SSH / VPN uniquement.' },
  'tcp/6379': { label: 'Redis', sev: 'warning', advice: 'Liez Redis à 127.0.0.1 ou à un réseau Docker interne et activez requirepass.' },
  'tcp/27017': { label: 'MongoDB', sev: 'warning', advice: 'Liez MongoDB à l’adresse locale et activez l’authentification.' },
  'tcp/9200': { label: 'Elasticsearch', sev: 'warning', advice: 'Activez la sécurité d’Elasticsearch et ne l’exposez pas au réseau.' },
  'tcp/11211': { label: 'Memcached', sev: 'warning', advice: 'Memcached n’a pas d’authentification : liez-le à l’adresse locale.' },
  'udp/161': { label: 'SNMP', sev: 'info', advice: 'Changez la communauté « public » et limitez SNMP aux adresses de supervision.' },
  'tcp/3306': { label: 'MySQL / MariaDB', sev: 'info', advice: 'Si aucun autre appareil n’en a besoin, liez la base à l’adresse locale.' },
  'tcp/5432': { label: 'PostgreSQL', sev: 'info', advice: 'Si aucun autre appareil n’en a besoin, liez la base à l’adresse locale.' },
  'tcp/1883': { label: 'MQTT sans TLS', sev: 'info', advice: 'Activez l’authentification du broker, ou MQTT sur TLS (8883).' },
};

const DOCKER_RISKS: Record<string, { label: string; sev: Severity; advice: string }> = {
  privileged: { label: 'Conteneurs en mode privilégié', sev: 'warning', advice: 'Retirez --privileged et accordez seulement les capacités nécessaires (cap_add).' },
  docker_socket: { label: 'Conteneurs avec le socket Docker', sev: 'warning', advice: 'Le socket Docker donne le contrôle de l’hôte : montez-le en lecture seule ou via un proxy de socket filtrant.' },
  host_root_rw: { label: 'Racine de l’hôte montée en écriture', sev: 'critical', advice: 'Ne montez pas / en écriture dans un conteneur.' },
  host_pid: { label: 'Conteneurs voyant les processus de l’hôte', sev: 'warning', advice: 'Retirez pid: host sauf pour un outil de supervision qui en a besoin.' },
  host_network: { label: 'Conteneurs sur le réseau de l’hôte', sev: 'info', advice: 'Le réseau de l’hôte retire l’isolation réseau : préférez des ports publiés.' },
  sensitive_caps: { label: 'Capacités sensibles accordées', sev: 'info', advice: 'Vérifiez que chaque capacité ajoutée (NET_ADMIN, SYS_ADMIN…) est vraiment utile.' },
  root_user: { label: 'Conteneurs qui tournent en root', sev: 'info', advice: 'Quand l’image le permet, définissez un utilisateur non root (user: 1000:1000).' },
};

export const SEV_ORDER: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };

export function findings(snap: StateSnapshot | null, alerts: Alert[] = []): Finding[] {
  if (!snap) return [];
  const out: Finding[] = [];
  const devices = snap.devices;
  const byId = new Map(devices.map((d) => [d.id, d]));

  if (snap.features?.auth === false) {
    out.push({
      id: 'auth',
      severity: 'critical',
      title: 'Interface sans mot de passe',
      detail: 'Toute personne qui atteint ce port voit l’inventaire complet du réseau.',
      advice: 'Définissez AUTH_PASSWORD dans l’environnement puis redémarrez Constellation.',
      devices: [],
    });
  }

  for (const a of alerts) {
    if (a.status === 'resolved') continue;
    if (!['gateway_spoof', 'gateway_mac_changed', 'ip_conflict', 'new_on_critical'].includes(a.kind)) continue;
    out.push({
      id: `alert-${a.id}`,
      severity: a.severity,
      title: a.title,
      detail: a.detail,
      advice:
        a.kind === 'ip_conflict'
          ? 'Deux appareils utilisent la même IP : réservez les adresses dans le DHCP du routeur.'
          : a.kind.startsWith('gateway')
            ? 'Vérifiez qu’aucun appareil ne se fait passer pour la passerelle (usurpation ARP).'
            : 'Vérifiez cet appareil arrivé sur un réseau marqué critique.',
      devices: a.device_id ? [a.device_id] : [],
    });
  }

  // Risky ports, one finding per service.
  const ports = new Map<string, Set<string>>();
  for (const d of devices) {
    if (d.kind !== 'host' || !isOnline(d)) continue;
    for (const p of d.ports) {
      const key = `${p.proto}/${p.port}`;
      if (RISKY[key]) ports.set(key, (ports.get(key) ?? new Set()).add(d.id));
    }
  }
  for (const [key, ids] of ports) {
    const r = RISKY[key];
    out.push({
      id: `port-${key}`,
      severity: r.sev,
      title: `${r.label} ouvert (${key.replace('/', ' ')})`,
      short: `${r.label} ouvert`,
      hint: `Port ${key.split('/')[1]}`,
      detail: `Sur ${[...ids].map((id) => deviceName(byId.get(id) as Device)).join(', ')}.`,
      advice: r.advice,
      devices: [...ids],
    });
  }

  // Certificates.
  const now = Date.now() / 1000;
  const expired: string[] = [];
  const soon: string[] = [];
  let soonest = Infinity;
  const selfSigned: string[] = [];
  for (const d of devices) {
    for (const s of d.services) {
      if (!s.cert) continue;
      if (s.cert.not_after < now) expired.push(d.id);
      else if (s.cert.not_after - now < 14 * 86400) {
        soon.push(d.id);
        soonest = Math.min(soonest, s.cert.not_after - now);
      }
      if (s.cert.self_signed) selfSigned.push(d.id);
    }
  }
  const names = (ids: string[]): string => [...new Set(ids)].map((id) => deviceName(byId.get(id) as Device)).join(', ');
  if (expired.length) out.push({ id: 'cert-expired', severity: 'critical', title: 'Certificats expirés', short: 'Certificat expiré', detail: `Sur ${names(expired)}.`, advice: 'Renouvelez le certificat (Let’s Encrypt, ou celui de l’appareil).', devices: [...new Set(expired)] });
  if (soon.length) out.push({ id: 'cert-soon', severity: 'warning', title: 'Certificats qui expirent sous 14 jours', short: 'Certificat bientôt expiré', hint: `Expire dans ${plural(Math.max(1, Math.ceil(soonest / 86400)), 'jour', 'jours')}${new Set(soon).size > 1 ? ' au plus tôt' : ''}`, detail: `Sur ${names(soon)}.`, advice: 'Vérifiez que le renouvellement automatique fonctionne.', devices: [...new Set(soon)] });
  if (selfSigned.length) out.push({ id: 'cert-self', severity: 'info', title: 'Certificats auto-signés', detail: `Sur ${names(selfSigned)}.`, advice: 'Normal pour un équipement local ; pour un service utilisé souvent, préférez une autorité locale ou Let’s Encrypt.', devices: [...new Set(selfSigned)] });

  // Docker analysis.
  const risks = new Map<string, string[]>();
  for (const d of devices) {
    const a = d.meta.analysis as Record<string, unknown> | undefined;
    for (const r of Array.isArray(a?.risks) ? (a.risks as string[]) : []) risks.set(r, [...(risks.get(r) ?? []), d.id]);
  }
  for (const [r, ids] of risks) {
    const k = DOCKER_RISKS[r];
    if (!k) continue;
    out.push({ id: `docker-${r}`, severity: k.sev, title: k.label, detail: `${ids.length} : ${names(ids)}.`, advice: k.advice, devices: ids });
  }

  // Port conflicts on this machine.
  const conflicts = portInventory(snap).filter((r) => r.conflicts.length);
  if (conflicts.length) {
    out.push({
      id: 'port-conflicts',
      severity: 'warning',
      title: 'Conflits de ports',
      detail: conflicts.map((r) => `${r.port}/${r.proto} : ${r.owner} et ${r.conflicts.join(', ')}`).join(' · '),
      advice: 'Changez le port publié d’un des services : sinon il ne démarrera pas.',
      devices: conflicts.map((r) => r.deviceId).filter((x): x is string => !!x),
    });
  }

  // Image updates.
  const updates = devices.filter((d) => d.update?.status === 'available');
  if (updates.length) out.push({ id: 'updates', severity: 'info', title: 'Mises à jour d’images disponibles', detail: names(updates.map((d) => d.id)), advice: 'Les mises à jour corrigent souvent des failles : appliquez-les après lecture des notes de version.', devices: updates.map((d) => d.id) });

  // Devices nobody reviewed.
  const unknown = devices.filter((d) => d.kind === 'host' && d.id !== 'self' && !d.notes.approved && isOnline(d));
  if (unknown.length) out.push({ id: 'unknown', severity: 'warning', title: 'Appareils non validés en ligne', detail: names(unknown.map((d) => d.id)), advice: 'Identifiez chaque appareil puis validez-le (fiche de l’appareil) : un inconnu peut être un intrus.', devices: unknown.map((d) => d.id) });

  return out.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
}

/** 100 when nothing was found; each finding lowers the score by its severity. */
export function securityScore(list: Finding[]): number {
  const cost = { critical: 20, warning: 6, info: 1 };
  return Math.max(0, 100 - list.reduce((n, f) => n + cost[f.severity], 0));
}
