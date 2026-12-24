import { api } from '../api';
import { state, subscribe } from '../state';
import type { Alert } from '../types';
import { h, keepFocus } from '../util/dom';
import { deviceName } from '../util/format';
import { findings, securityScore, type Finding } from '../util/security';
import { pageHead, statCard } from './page-kit';

const SEV_LABEL = { critical: 'Critique', warning: 'Attention', info: 'Info' };
const SEV_CLASS = { critical: 'err', warning: 'warn', info: 'info' };

let wanted: string | null = null;

/** Opens the Security page on one finding. */
export function showFinding(id: string): void {
  wanted = id;
  location.hash = '#/security';
}

/** Security: findings drawn from the scans, each with a recommendation. */
export function createSecurity(openDevice: (id: string) => void): HTMLElement {
  const view = h('section.view.view-page.view-security', { 'aria-label': 'Sécurité' });
  let alerts: Alert[] = [];
  let loadedAt = 0;

  const load = async (): Promise<void> => {
    loadedAt = Date.now();
    alerts = await api.alerts().catch(() => alerts);
    render();
    reveal();
    wanted = null;
  };

  // Finding to bring into view once drawn (see showFinding).
  const reveal = (): void => {
    const el = [...view.querySelectorAll<HTMLElement>('[data-finding]')].find((x) => x.dataset.finding === wanted);
    if (!el) return;
    wanted = null;
    el.scrollIntoView({ block: 'start' });
    el.focus({ preventScroll: true });
  };

  const card = (f: Finding): HTMLElement => {
    const devs = f.devices.map((id) => state.snapshot?.devices.find((d) => d.id === id)).filter((d) => d !== undefined);
    return h(
      `article.finding.card.${SEV_CLASS[f.severity]}`,
      { 'data-finding': f.id, 'data-k': f.id, tabindex: -1 },
      h('div.finding-head', {}, h(`span.badge.${SEV_CLASS[f.severity]}`, {}, SEV_LABEL[f.severity]), h('h3', {}, f.title)),
      h('p', {}, f.detail),
      h('p.advice', {}, h('b', {}, 'Recommandation : '), f.advice),
      devs.length ? h('div.chips', {}, devs.slice(0, 12).map((d) => h('button.chip', { onclick: () => openDevice(d.id) }, deviceName(d)))) : null,
    );
  };

  function render(): void {
    const snap = state.snapshot;
    if (!snap) return;
    const list = findings(snap, alerts);
    const score = securityScore(list);
    const n = (s: Finding['severity']): number => list.filter((f) => f.severity === s).length;
    keepFocus(view, () => view.replaceChildren(
      pageHead('Sécurité', 'Constats tirés des scans (ports, certificats, conteneurs, appareils inconnus) et quoi faire pour chacun.'),
      h(
        'div.stat-grid',
        {},
        statCard('Score', `${score}/100`, 'indicatif : 100 = aucun constat', score >= 85 ? 'ok' : score >= 60 ? 'warn' : 'err'),
        statCard('Critiques', String(n('critical')), '', n('critical') ? 'err' : 'ok'),
        statCard('À surveiller', String(n('warning')), '', n('warning') ? 'warn' : 'ok'),
        statCard('Informations', String(n('info'))),
      ),
      list.length ? h('div.findings', {}, list.map(card)) : h('div.empty', {}, 'Aucun constat : rien de risqué n’a été détecté. Lancez un scan approfondi pour vérifier les ports.'),
      h('p.hint', {}, 'Ces constats s’appuient seulement sur ce que Constellation a observé : un port non scanné ou un appareil hors ligne n’y figure pas. Ce n’est pas un audit de vulnérabilités.'),
    ));
  }

  subscribe((c) => {
    if (state.route !== 'security') return;
    if (c.has('route') || Date.now() - loadedAt > 30_000) void load();
    else if (c.has('snapshot')) render();
  });
  return view;
}
