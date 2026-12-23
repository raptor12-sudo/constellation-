import { ArrowUpCircle, Copy, History, LoaderCircle, RefreshCw, RotateCcw } from 'lucide';
import { api, ApiError } from '../api';
import type { NotesSection, UpdateStatus } from '../types';
import { h, icon } from '../util/dom';
import { dateTime, timeAgo } from '../util/format';
import { confirmDialog } from './dialog';
import { toast } from './toast';

/** **bold**, `code` and *italic* as DOM nodes (never as HTML). */
function inline(text: string): Node[] {
  const out: Node[] = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push(document.createTextNode(text.slice(last, m.index)));
    const t = m[0];
    if (t.startsWith('**')) out.push(h('b', {}, t.slice(2, -2)));
    else if (t.startsWith('`')) out.push(h('code', {}, t.slice(1, -1)));
    else out.push(h('i', {}, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(document.createTextNode(text.slice(last)));
  return out;
}

/** Changelog section: "- " starts an item, indented lines continue it, the rest are paragraphs. */
export function renderNotes(s: NotesSection): HTMLElement {
  const blocks: { li: boolean; text: string }[] = [];
  for (const raw of s.lines) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    if (/^\s*- /.test(line) && !/^\s{2,}- /.test(line)) blocks.push({ li: true, text: line.replace(/^\s*- /, '') });
    else if (/^\s+/.test(line) && blocks.length) blocks[blocks.length - 1].text += ` ${line.trim()}`;
    else blocks.push({ li: false, text: line.trim() });
  }
  const body: HTMLElement[] = [];
  let ul: HTMLElement | null = null;
  for (const b of blocks) {
    if (b.li) {
      if (!ul) body.push((ul = h('ul')));
      ul.append(h('li', {}, inline(b.text)));
    } else {
      ul = null;
      body.push(h('p', {}, inline(b.text)));
    }
  }
  return h('div.notes', {}, h('h4', {}, `Version ${s.version}`), body);
}

/** Settings → Update: version, release notes, update, rollback, nightly update. */
export function createUpdateSection(): HTMLElement {
  const root = h('section.field-group.update-section', { id: 'update' });
  let st: UpdateStatus | null = null;
  let busy = false;
  let timer = 0;

  const load = async (): Promise<void> => {
    try {
      st = await api.updateStatus();
    } catch (e) {
      root.replaceChildren(h('h3', {}, 'Mise à jour'), h('p.field-error', {}, e instanceof ApiError ? e.message : 'Indisponible'));
      return;
    }
    render();
    watch();
  };

  // While an update runs: follow its log, and reload once the new version answers.
  const watch = (): void => {
    window.clearTimeout(timer);
    if (st?.job?.state !== 'running') return;
    timer = window.setTimeout(async () => {
      if (!root.isConnected) return;
      try {
        const health = await fetch('/api/health').then((r) => r.json() as Promise<{ version: string }>);
        if (st && health.version !== st.current) {
          toast('ok', `Constellation ${health.version} installé`, 'Rechargement de la page…');
          window.setTimeout(() => location.reload(), 1500);
          return;
        }
      } catch {
        /* restarting */
      }
      await load().catch(() => watch());
    }, 2500);
  };

  const action = async (fn: () => Promise<UpdateStatus>, ok?: string): Promise<void> => {
    busy = true;
    render();
    try {
      st = await fn();
      if (ok) toast('info', ok);
    } catch (e) {
      toast('error', 'Action refusée', e instanceof ApiError ? e.message : undefined);
    }
    busy = false;
    render();
    watch();
  };

  function render(): void {
    const s = st;
    if (!s) return;
    const running = s.job?.state === 'running';
    const badge = s.available
      ? h('span.badge.info', {}, `Version ${s.latest} disponible`)
      : s.latest
        ? h('span.badge.ok', {}, 'À jour')
        : h('span.badge.off', {}, 'Non vérifié');
    const checkBtn = h(
      'button.btn',
      { disabled: busy || running || s.demo, onclick: () => void action(() => api.checkUpdate()) },
      icon(busy ? LoaderCircle : RefreshCw, busy ? 'spin' : ''),
      'Rechercher une mise à jour',
    );
    const updateBtn =
      s.available && s.can_update
        ? h(
            'button.btn.btn-primary',
            {
              disabled: busy || running,
              onclick: async () => {
                const yes = await confirmDialog(
                  `Mettre à jour vers ${s.latest} ?`,
                  'Constellation télécharge la version, vérifie son empreinte, redémarre (une dizaine de secondes) et revient à la version actuelle si la nouvelle ne répond pas.',
                  'Mettre à jour',
                );
                if (yes) void action(() => api.applyUpdate('update'), 'Mise à jour lancée');
              },
            },
            icon(ArrowUpCircle),
            `Mettre à jour vers ${s.latest}`,
          )
        : null;
    const rollbackBtn =
      s.previous && s.can_update
        ? h(
            'button.btn.btn-ghost',
            {
              disabled: busy || running,
              onclick: async () => {
                const yes = await confirmDialog('Revenir à la version précédente ?', 'Le binaire conservé lors de la dernière mise à jour est remis en place, puis Constellation redémarre. Si le format de la base a changé depuis, la base sauvegardée avant la mise à jour est restaurée : tout ce qui a été enregistré depuis (appareils, notes, historique, réglages) n’y figurera pas. La base actuelle est alors conservée dans le dossier « backups » des données, sans être fusionnée.', 'Revenir en arrière', true);
                if (yes) void action(() => api.applyUpdate('rollback'), 'Retour en arrière lancé');
              },
            },
            icon(RotateCcw),
            'Version précédente',
          )
        : null;

    const head = h(
      'div.card.update-card',
      {},
      h(
        'div.update-row',
        {},
        h('div', {}, h('div.update-version', {}, `Constellation ${s.current}`, badge), h('div.hint', { style: 'margin:0' }, s.checked ? `Dernière vérification ${timeAgo(s.checked)} · github.com/${s.repo}` : `Versions publiées sur github.com/${s.repo}`)),
        h('div.page-actions', {}, rollbackBtn, checkBtn, updateBtn),
      ),
      s.check_error ? h('p.field-error', {}, s.check_error) : null,
      !s.can_update && s.reason
        ? h(
            'div.update-manual',
            {},
            h('p', {}, s.reason),
            s.demo
              ? null
              : h(
                  'div.cmd',
                  {},
                  h('code', {}, s.command),
                  h('button.btn.btn-ghost.btn-icon', { 'aria-label': 'Copier la commande', onclick: () => void navigator.clipboard?.writeText(s.command).then(() => toast('ok', 'Commande copiée')) }, icon(Copy)),
                ),
          )
        : null,
    );

    const job = s.job
      ? h(
          `div.card.update-job.${s.job.state}`,
          {},
          h(
            'div.update-row',
            {},
            h(
              'b',
              {},
              s.job.state === 'running'
                ? h('span', { style: 'display:inline-flex;gap:8px;align-items:center' }, icon(LoaderCircle, 'spin'), s.job.kind === 'rollback' ? 'Retour en arrière en cours…' : `Mise à jour vers ${s.job.to} en cours…`)
                : s.job.state === 'failed'
                  ? s.job.kind === 'rollback'
                    ? 'Le retour en arrière a échoué'
                    : `La mise à jour vers ${s.job.to} a échoué : la version ${s.current} est toujours en place`
                  : 'Terminé',
            ),
            h('span.muted', {}, `lancée ${timeAgo(s.job.started)}`),
          ),
          s.job.log.length ? h('pre.update-log', {}, s.job.log.join('\n')) : null,
        )
      : null;

    const autoInput = h('input', { type: 'checkbox', role: 'switch', checked: !!s.auto_update, disabled: !s.can_update || s.auto_update === null || busy, 'aria-label': 'Mise à jour automatique chaque nuit' }) as HTMLInputElement;
    autoInput.addEventListener('change', () => void action(() => api.setAutoUpdate(autoInput.checked), autoInput.checked ? 'Mise à jour nocturne activée' : 'Mise à jour nocturne désactivée'));
    const auto = h(
      'div.card',
      {},
      h(
        'div.check-row',
        {},
        h('div', {}, h('div', { style: 'font-weight:500;color:var(--color-text-strong)' }, 'Mise à jour automatique chaque nuit'), h('div.hint', { style: 'margin:0' }, s.auto_update === null ? 'Indisponible ici (minuteur systemd constellation-update.timer absent).' : 'Vers 3 h 30, installe la dernière version si elle est plus récente (minuteur systemd).')),
        h('label.switch', {}, autoInput, h('span')),
      ),
      s.last
        ? h('div.check-row', {}, h('div.hint', { style: 'margin:0' }, `${s.last.kind === 'rollback' ? 'Dernier retour en arrière' : 'Dernière mise à jour depuis l’interface'} : ${s.last.from} → ${s.last.to}, ${dateTime(s.last.ts)}`))
        : null,
    );

    const notes = s.notes.length ? h('div.card.notes-card', {}, h('h4.notes-title', {}, 'Nouveautés à installer'), s.notes.map(renderNotes)) : null;
    const mine = s.current_notes
      ? h('details.card.notes-card', {}, h('summary', {}, icon(History), `Nouveautés de la version installée (${s.current})`), renderNotes(s.current_notes))
      : null;

    root.replaceChildren(
      h('h3', {}, 'Mise à jour'),
      h('p', {}, 'Installez les nouvelles versions depuis l’interface. La recherche contacte github.com uniquement quand vous la demandez (ou chaque jour si l’option « Vérifier les nouvelles versions » est activée).'),
      head,
      job ?? h('span'),
      notes ?? h('span'),
      auto,
      mine ?? h('span'),
    );
  }

  root.append(h('h3', {}, 'Mise à jour'), h('p.hint', {}, 'Chargement…'));
  void load();
  return root;
}
