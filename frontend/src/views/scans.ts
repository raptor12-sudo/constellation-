import { api, ApiError } from '../api';
import { state, subscribe } from '../state';
import type { ScanRow, ScanType } from '../types';
import { h } from '../util/dom';
import { dateTime, scanLabel } from '../util/format';
import { pageHead, statCard } from './page-kit';

const STATUS: Record<string, [string, string]> = {
  done: ['ok', 'Terminé'],
  running: ['info', 'En cours'],
  failed: ['err', 'Échec'],
  interrupted: ['off', 'Interrompu'],
};

function duration(r: ScanRow): string {
  if (!r.finished) return '—';
  const s = Math.max(0, r.finished - r.started);
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`;
}

/** Scan History: every scan, its trigger, duration and outcome. */
export function createScans(): HTMLElement {
  const view = h('section.view.view-page.view-scans', { 'aria-label': 'Historique des scans' });
  let rows: ScanRow[] = [];
  let error = '';
  let filter: ScanType | 'all' = 'all';
  let sig = '';

  const load = async (): Promise<void> => {
    try {
      rows = await api.scans(300);
      error = '';
    } catch (e) {
      error = e instanceof ApiError ? e.message : 'Historique indisponible';
    }
    render();
  };

  function render(): void {
    const seg = h(
      'div.segmented',
      { role: 'group', 'aria-label': 'Type de scan' },
      (['all', 'fast', 'docker', 'deep'] as const).map((t) =>
        h('button', { 'aria-pressed': String(filter === t), onclick: () => ((filter = t), render()) }, t === 'all' ? 'Tous' : scanLabel(t)),
      ),
    );
    const head = pageHead('Historique des scans', 'Chaque scan lancé, automatiquement ou à la main, avec sa durée et son résultat.', seg);
    if (error) return view.replaceChildren(head, h('div.empty', {}, error));
    const shown = rows.filter((r) => filter === 'all' || r.type === filter);
    const day = Date.now() / 1000 - 86400;
    const last24 = rows.filter((r) => r.started >= day);
    const failed = last24.filter((r) => r.status === 'failed').length;
    const done = rows.filter((r) => r.status === 'done' && r.finished);
    const avg = done.length ? done.reduce((n, r) => n + ((r.finished ?? r.started) - r.started), 0) / done.length : 0;
    view.replaceChildren(
      head,
      h(
        'div.stat-grid',
        {},
        statCard('Scans (24 h)', String(last24.length)),
        statCard('Échecs (24 h)', String(failed), '', failed ? 'err' : 'ok'),
        statCard('Durée moyenne', done.length ? `${Math.round(avg)} s` : '—'),
        statCard('Conservés', String(rows.length), 'derniers scans'),
      ),
      h(
        'div.table-wrap',
        {},
        h(
          'table.data',
          {},
          h('caption.sr-only', {}, 'Historique des scans'),
          h('thead', {}, h('tr', {}, ['N°', 'Type', 'Déclenchement', 'Début', 'Durée', 'Statut', 'Résultat'].map((l) => h('th', { scope: 'col' }, l)))),
          h(
            'tbody',
            {},
            shown.map((r) => {
              const [cls, label] = STATUS[r.status] ?? ['off', r.status];
              return h(
                'tr.static',
                {},
                h('td.mono.muted', {}, `#${r.id}`),
                h('td', {}, h('b', {}, scanLabel(r.type))),
                h('td', {}, r.trigger === 'manual' ? 'Manuel' : r.trigger === 'schedule' ? 'Planifié' : r.trigger === 'action' ? 'Après une action' : r.trigger),
                h('td', {}, dateTime(r.started)),
                h('td.num', {}, duration(r)),
                h('td', {}, h(`span.badge.${cls}`, {}, label)),
                h('td', { class: r.error ? 'err-text' : 'muted' }, r.error ?? r.summary ?? ''),
              );
            }),
          ),
        ),
        shown.length ? null : h('div.empty', {}, 'Aucun scan.'),
      ),
    );
  }

  subscribe((c) => {
    if (state.route !== 'scans') return;
    // Reload when a scan starts or ends (the snapshot's scan state changes).
    const s = state.snapshot?.scans;
    const next = JSON.stringify([s?.running.map((r) => r.id), Object.values(s?.last ?? {}).map((r) => r?.id)]);
    if (c.has('route') || next !== sig) {
      sig = next;
      void load();
    }
  });
  return view;
}
