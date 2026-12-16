import { LogOut, Plus, RotateCcw, Trash } from 'lucide';
import { api, ApiError, setToken } from '../api';
import type { FeatureFlags, ScanType, Settings, SettingsResponse } from '../types';
import { setShowOffline, state } from '../state';
import { h, icon } from '../util/dom';
import { toast } from './toast';
import { pageHead } from './page-kit';
import { createUpdateSection } from './update';
import { createNotifySection } from './notify';

/** Mirrors backend Config::validate / parse_subnet: IPv4 CIDR, prefix between /16 and /32. */
export function validateCidr(raw: string): string | null {
  const s = raw.trim();
  if (!s) return 'Saisissez un sous-réseau, par exemple 192.168.1.0/24.';
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(s);
  if (!m) return 'Format attendu : a.b.c.d/nn (IPv4 uniquement).';
  if (m.slice(1, 5).some((o) => Number(o) > 255)) return 'Chaque octet doit être compris entre 0 et 255.';
  const p = Number(m[5]);
  if (p > 32) return 'Le préfixe doit être compris entre /16 et /32.';
  if (p < 16) return 'Préfixe trop large : /16 au minimum (65 536 adresses).';
  return null;
}

const SCANS: { key: ScanType; title: string; desc: string }[] = [
  { key: 'fast', title: 'Découverte rapide', desc: 'Ping et ARP sur les sous-réseaux (nmap -sn).' },
  { key: 'deep', title: 'Scan approfondi', desc: 'Ports, services et système d’exploitation.' },
  { key: 'docker', title: 'Docker', desc: 'Conteneurs et réseaux via le socket Docker.' },
];

const MAX_MIN = 7 * 24 * 60;

export interface AccountInfo {
  authEnabled: boolean;
  user: string | null;
}

/** Settings page: account, features, subnets, schedule, deep scan, display. */
export async function renderSettingsPage(root: HTMLElement, account: AccountInfo): Promise<void> {
  root.replaceChildren(h('div.page-loading', {}, 'Chargement des réglages…'));
  let data: SettingsResponse;
  try {
    data = await api.settings();
  } catch (e) {
    root.replaceChildren(h('div.empty', {}, h('div', {}, 'Réglages indisponibles'), h('div.hint', {}, e instanceof ApiError ? e.message : '')));
    return;
  }
  const body = h('div.settings-body');
  // Built once: it polls on its own while an update runs.
  const updateSec = createUpdateSection();
  const notifySec = createNotifySection();
  let draft: Settings = structuredClone(data);
  const errors = new Map<string, string>();

  const saveBtn = h('button.btn.btn-primary', { onclick: () => void save() }, 'Enregistrer');
  const refreshValidity = (): void => {
    saveBtn.disabled = errors.size > 0;
  };

  function render(): void {
    errors.clear();
    const subnetRows = draft.subnets.map((s, idx) => {
      const input = h('input.input', { value: s, 'aria-label': `Sous-réseau ${idx + 1}`, spellcheck: 'false', autocomplete: 'off', inputmode: 'decimal' });
      const err = h('div.field-error', { 'aria-live': 'polite' });
      const check = (): void => {
        const msg = validateCidr(input.value);
        input.classList.toggle('invalid', !!msg);
        input.setAttribute('aria-invalid', String(!!msg));
        err.textContent = msg ?? '';
        if (msg) errors.set(`subnet${idx}`, msg);
        else errors.delete(`subnet${idx}`);
        draft.subnets[idx] = input.value.trim();
        refreshValidity();
      };
      input.addEventListener('input', check);
      check();
      return h(
        'div',
        {},
        h(
          'div.field-row',
          {},
          input,
          h('button.btn.btn-ghost.btn-icon', {
            'aria-label': 'Retirer ce sous-réseau',
            onclick: () => {
              draft.subnets.splice(idx, 1);
              render();
            },
          }, icon(Trash)),
        ),
        err,
      );
    });

    const detected = data.detected_subnets;
    const subnets = h(
      'section.field-group',
      {},
      h('h3', {}, 'Sous-réseaux'),
      h('p', {}, draft.subnets.length ? 'Seuls ces sous-réseaux sont analysés.' : 'Aucun sous-réseau saisi : Constellation analyse ceux détectés automatiquement.'),
      h('div.field-list', {}, subnetRows),
      h(
        'div',
        { style: 'display:flex;gap:8px;margin-top:8px;flex-wrap:wrap' },
        h('button.btn.btn-sm', {
          disabled: draft.subnets.length >= 16,
          onclick: () => {
            draft.subnets.push('');
            render();
            body.querySelector<HTMLInputElement>('.field-row:last-of-type input')?.focus();
          },
        }, icon(Plus), 'Ajouter un sous-réseau'),
      ),
      detected.length
        ? h(
            'p.hint',
            {},
            'Détectés sur cet hôte : ',
            ...detected.flatMap((d, i) => [
              i ? ', ' : '',
              h('button', {
                type: 'button',
                title: 'Ajouter à la liste',
                onclick: () => {
                  if (!draft.subnets.includes(d)) draft.subnets.push(d);
                  render();
                },
              }, d),
            ]),
          )
        : null,
    );

    const sched = h(
      'section.field-group',
      {},
      h('h3', {}, 'Planification'),
      h('p', {}, 'Intervalle entre deux scans automatiques, en minutes.'),
      h(
        'div.card',
        {},
        SCANS.map((s) => {
          const minutes = Math.max(1, Math.round(draft.intervals[s.key] / 60));
          const num = h('input.input', { type: 'number', min: 1, max: MAX_MIN, step: 1, value: minutes, 'aria-label': `Intervalle ${s.title} en minutes`, disabled: !draft.enabled[s.key] });
          const toggle = h('input', { type: 'checkbox', role: 'switch', 'aria-label': `Activer ${s.title}`, checked: draft.enabled[s.key] });
          const validate = (): void => {
            const v = Number(num.value);
            const ok = Number.isInteger(v) && v >= 1 && v <= MAX_MIN;
            num.classList.toggle('invalid', !ok && draft.enabled[s.key]);
            if (ok || !draft.enabled[s.key]) errors.delete(`int-${s.key}`);
            else errors.set(`int-${s.key}`, 'invalid');
            if (ok) draft.intervals[s.key] = v * 60;
            refreshValidity();
          };
          num.addEventListener('input', validate);
          toggle.addEventListener('change', () => {
            draft.enabled[s.key] = toggle.checked;
            num.disabled = !toggle.checked;
            validate();
          });
          return h(
            'div.sched',
            {},
            h('div', {}, h('div.t', {}, s.title), h('div.d', {}, s.desc)),
            h('label.num', {}, num, 'min'),
            h('label.switch', {}, toggle, h('span')),
          );
        }),
      ),
    );

    const top = h('input.input', { type: 'number', min: 1, max: 1000, step: 1, value: draft.deep_top_ports, style: 'width:96px;text-align:right', 'aria-label': 'Nombre de ports les plus courants' });
    top.addEventListener('input', () => {
      const v = Number(top.value);
      const ok = Number.isInteger(v) && v >= 1 && v <= 1000;
      top.classList.toggle('invalid', !ok);
      if (ok) {
        draft.deep_top_ports = v;
        errors.delete('top');
      } else errors.set('top', 'invalid');
      refreshValidity();
    });
    const ctr = h('input', { type: 'checkbox', role: 'switch', checked: draft.deep_containers, 'aria-label': 'Scanner aussi les conteneurs' });
    ctr.addEventListener('change', () => (draft.deep_containers = ctr.checked));

    const deep = h(
      'section.field-group',
      {},
      h('h3', {}, 'Scan approfondi'),
      h('p', {}, 'Plus de ports = scan plus long.'),
      h(
        'div.card',
        {},
        h('div.check-row', {}, h('div', {}, h('div.t', { style: 'font-weight:500;color:var(--color-text-strong)' }, 'Ports les plus courants'), h('div.hint', { style: 'margin:0' }, 'Entre 1 et 1000 (nmap --top-ports).')), top),
        h('div.check-row', {}, h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-text-strong)' }, 'Scanner aussi les conteneurs'), h('div.hint', { style: 'margin:0' }, 'Analyse les IP des conteneurs Docker.')), h('label.switch', {}, ctr, h('span'))),
      ),
    );
    const flags: FeatureFlags = draft.features ?? { lan_discovery: true, image_update_check: false, docker_actions: false, traffic_capture: false, update_check: false };
    flags.traffic_capture ??= false;
    flags.update_check ??= false;
    draft.features = flags;
    const feature = (key: keyof FeatureFlags, title: string, hint: string, locked = ''): HTMLElement => {
      const input = h('input', { type: 'checkbox', role: 'switch', checked: flags[key], disabled: !!locked && !flags[key], 'aria-label': title }) as HTMLInputElement;
      input.addEventListener('change', () => (flags[key] = input.checked));
      return h(
        'div.check-row',
        {},
        h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-text-strong)' }, title), h('div.hint', { style: 'margin:0' }, hint), locked ? h('div.hint', { style: 'margin:2px 0 0;color:var(--color-status-warning)' }, locked) : null),
        h('label.switch', {}, input, h('span')),
      );
    };
    const features = h(
      'section.field-group',
      {},
      h('h3', {}, 'Fonctionnalités'),
      h('p', {}, 'Activez seulement ce dont vous avez besoin. Valeurs par défaut : variables d’environnement.'),
      h(
        'div.card',
        {},
        feature('lan_discovery', 'Découverte mDNS et SSDP', 'Après chaque scan rapide, demande aux appareils leur nom et leur modèle (Bonjour, UPnP). Rien ne sort du réseau local.'),
        feature('image_update_check', 'Mises à jour des images Docker', 'Compare chaque image à son registre (Docker Hub, ghcr.io…). Seule l’empreinte du manifeste est demandée : c’est le seul accès à Internet.'),
        feature(
          'docker_actions',
          'Actions sur les conteneurs',
          'Boutons démarrer, arrêter, redémarrer et mettre à jour, avec confirmation.',
          data.docker_actions_locked ? 'Définissez AUTH_PASSWORD pour pouvoir l’activer : sans mot de passe, n’importe qui sur le réseau pourrait arrêter vos services.' : '',
        ),
        feature('update_check', 'Vérifier les nouvelles versions', 'Une fois par jour, demande à github.com le numéro de la dernière version (aucune donnée envoyée). Sans cette option, la recherche ne se fait que sur demande.'),
        feature(
          'traffic_capture',
          'Capture du trafic (tcpdump)',
          'Lit les en-têtes des paquets qui passent par l’interface : qui parle à qui, protocoles, ports, volumes. Le contenu n’est jamais lu ni enregistré ; les statistiques restent en mémoire. Nécessite tcpdump.',
        ),
      ),
    );
    const offline = h('input', { type: 'checkbox', role: 'switch', checked: state.filters.offline, 'aria-label': 'Afficher les anciens réseaux et les appareils hors ligne' }) as HTMLInputElement;
    offline.addEventListener('change', () => setShowOffline(offline.checked));
    const display = h(
      'section.field-group',
      {},
      h('h3', {}, 'Affichage'),
      h('p', {}, 'Préférences de ce navigateur, appliquées tout de suite.'),
      h(
        'div.card',
        {},
        h(
          'div.check-row',
          {},
          h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-text-strong)' }, 'Anciens réseaux et appareils hors ligne'), h('div.hint', { style: 'margin:0' }, 'Désactivé : la carte ne montre que les réseaux où Constellation est branché et les appareils actifs.')),
          h('label.switch', {}, offline, h('span')),
        ),
      ),
    );
    const accountRows = account.authEnabled
      ? [
          h('div.check-row', {}, h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-text-strong)' }, account.user ? `Connecté : ${account.user}` : 'Connecté'), h('div.hint', { style: 'margin:0' }, 'Compte administrateur unique défini par AUTH_USERNAME et AUTH_PASSWORD (ou AUTH_PASSWORD_HASH). La session expire après AUTH_TTL_SECONDS.')),
            h('button.btn.btn-sm', { onclick: () => (setToken(null), location.reload()) }, icon(LogOut), 'Se déconnecter')),
        ]
      : [
          h('div.check-row', {}, h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-status-warning)' }, 'Authentification désactivée'), h('div.hint', { style: 'margin:0' }, 'Toute personne qui atteint ce port voit l’inventaire. Définissez AUTH_PASSWORD (et AUTH_USERNAME, « admin » par défaut) dans l’environnement puis redémarrez.'))),
        ];
    const accountSec = h(
      'section.field-group',
      {},
      h('h3', {}, 'Compte et accès'),
      h('p', {}, 'Constellation a un seul compte, configuré par variables d’environnement : il n’y a pas encore de gestion de plusieurs utilisateurs ni de rôles.'),
      h('div.card', {}, accountRows),
    );
    body.replaceChildren(updateSec, accountSec, notifySec, features, subnets, sched, deep, display);
    refreshValidity();
  }

  async function save(): Promise<void> {
    if (errors.size) return;
    saveBtn.disabled = true;
    try {
      const body: Settings = {
        subnets: draft.subnets.map((s) => s.trim()).filter(Boolean),
        intervals: draft.intervals,
        enabled: draft.enabled,
        deep_top_ports: draft.deep_top_ports,
        deep_containers: draft.deep_containers,
        features: draft.features,
      };
      data = await api.saveSettings(body);
      draft = structuredClone(data);
      render();
      toast('ok', 'Réglages enregistrés', 'Appliqués immédiatement, sans redémarrage.');
    } catch (e) {
      toast('error', 'Réglages refusés', e instanceof ApiError ? e.message : undefined);
    }
    refreshValidity();
  }

  const resetBtn = h(
    'button.btn.btn-ghost.left',
    {
      title: 'Revenir aux valeurs des variables d’environnement',
      onclick: async () => {
        try {
          data = await api.resetSettings();
          draft = structuredClone(data);
          render();
          toast('info', 'Réglages réinitialisés', 'Valeurs des variables d’environnement restaurées.');
        } catch (e) {
          toast('error', 'Réinitialisation impossible', e instanceof ApiError ? e.message : undefined);
        }
      },
    },
    icon(RotateCcw),
    'Réinitialiser',
  );

  const cancelBtn = h('button.btn', { onclick: () => ((draft = structuredClone(data)), render()) }, 'Annuler les modifications');
  render();
  root.replaceChildren(
    pageHead('Réglages', 'Configuration et utilisateurs : compte, fonctionnalités, sous-réseaux, planification des scans et affichage.'),
    body,
    h('div.settings-actions', {}, resetBtn, h('span.spacer'), cancelBtn, saveBtn),
  );
}
