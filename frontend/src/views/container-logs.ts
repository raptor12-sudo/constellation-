import { Download, Pause, Play, Trash2 } from 'lucide';
import { getToken } from '../api';
import type { Device } from '../types';
import { h, icon } from '../util/dom';
import { deviceName } from '../util/format';
import { openModal } from './dialog';

interface LogLine {
  ts?: string;
  stream: 'stdout' | 'stderr';
  text: string;
}

/** Lines kept in the browser; older ones are dropped. Nothing is stored server-side. */
const MAX_LINES = 5000;
const TAIL = 300;

function shortTime(ts?: string): string {
  if (!ts) return '';
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleTimeString('fr-FR');
}

/** Live logs of a container, streamed from the Docker API (Server-Sent Events). */
export function openContainerLogs(d: Device): void {
  const lines: LogLine[] = [];
  let paused = false;
  let pending: LogLine[] = [];
  let follow = true;
  let showTs = true;
  let query = '';

  const out = h('div.log-view', { role: 'log', 'aria-live': 'off', tabindex: 0 });
  const status = h('span.log-status.hint', {}, 'Connexion…');
  const count = h('span.hint', {});

  const matches = (l: LogLine): boolean => !query || l.text.toLowerCase().includes(query);
  const row = (l: LogLine): HTMLElement =>
    h(`div.log-line${l.stream === 'stderr' ? '.err' : ''}`, {}, showTs && l.ts ? h('span.ts', { title: l.ts }, shortTime(l.ts)) : null, h('span.msg', {}, l.text));
  const redraw = (): void => {
    out.replaceChildren(...lines.filter(matches).map(row));
    count.textContent = `${lines.length} ligne${lines.length > 1 ? 's' : ''}`;
    if (follow) out.scrollTop = out.scrollHeight;
  };
  const append = (batch: LogLine[]): void => {
    lines.push(...batch);
    const drop = lines.length - MAX_LINES;
    if (drop > 0) {
      lines.splice(0, drop);
      for (let i = 0; i < drop && out.firstChild; i++) out.firstChild.remove();
    }
    const frag = document.createDocumentFragment();
    for (const l of batch) if (matches(l)) frag.append(row(l));
    out.append(frag);
    count.textContent = `${lines.length} ligne${lines.length > 1 ? 's' : ''}`;
    if (follow) out.scrollTop = out.scrollHeight;
  };

  // Lines arrive one event at a time: draw them once per frame.
  let queued: LogLine[] = [];
  let frame = 0;
  const push = (l: LogLine): void => {
    if (paused) {
      pending.push(l);
      return;
    }
    queued.push(l);
    if (!frame)
      frame = requestAnimationFrame(() => {
        frame = 0;
        const b = queued;
        queued = [];
        append(b);
      });
  };

  const token = getToken();
  const qs = new URLSearchParams({ tail: String(TAIL), follow: 'true' });
  if (token) qs.set('token', token);
  const es = new EventSource(`/api/devices/${encodeURIComponent(d.id)}/logs?${qs}`);
  es.addEventListener('open', () => (status.textContent = 'En direct'));
  es.addEventListener('line', (e) => {
    try {
      push(JSON.parse((e as MessageEvent<string>).data) as LogLine);
    } catch {
      /* malformed line: ignored */
    }
  });
  es.addEventListener('error', (e) => {
    const data = (e as MessageEvent<string>).data;
    if (data) {
      try {
        status.textContent = `Erreur : ${(JSON.parse(data) as { error: string }).error}`;
      } catch {
        status.textContent = 'Erreur';
      }
    } else if (es.readyState === EventSource.CLOSED) {
      status.textContent = 'Déconnecté';
    } else {
      status.textContent = 'Reconnexion…';
    }
  });
  es.addEventListener('end', () => {
    es.close();
    status.textContent = 'Flux terminé (conteneur arrêté ?)';
  });

  const pauseBtn = h('button.btn.btn-ghost.btn-sm', {
    onclick: () => {
      paused = !paused;
      pauseBtn.replaceChildren(icon(paused ? Play : Pause), paused ? 'Reprendre' : 'Pause');
      if (!paused && pending.length) {
        append(pending);
        pending = [];
      }
    },
  }, icon(Pause), 'Pause');
  const filter = h('input.input', {
    type: 'search',
    placeholder: 'Filtrer les lignes…',
    'aria-label': 'Filtrer les lignes',
    oninput: (e: Event) => {
      query = (e.target as HTMLInputElement).value.trim().toLowerCase();
      redraw();
    },
  });
  const check = (label: string, value: boolean, set: (v: boolean) => void): HTMLElement =>
    h('label.check', {}, h('input', { type: 'checkbox', checked: value, onchange: (e: Event) => set((e.target as HTMLInputElement).checked) }), label);
  const download = (): void => {
    const text = lines.map((l) => `${l.ts ?? ''} ${l.stream === 'stderr' ? 'ERR ' : ''}${l.text}`.trim()).join('\n');
    const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: `${deviceName(d)}.log` });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  out.addEventListener('scroll', () => {
    const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 24;
    if (atBottom !== follow) {
      follow = atBottom;
      followBox.querySelector('input')!.checked = follow;
    }
  });
  const followBox = check('Suivre', follow, (v) => {
    follow = v;
    if (v) out.scrollTop = out.scrollHeight;
  });

  const m = openModal({
    title: `Journaux · ${deviceName(d)}`,
    description: `${TAIL} dernières lignes puis le flux en direct. Rien n’est enregistré par Constellation.`,
    body: h(
      'div.log-panel',
      {},
      h(
        'div.log-tools',
        {},
        filter,
        followBox,
        check('Horodatage', showTs, (v) => {
          showTs = v;
          redraw();
        }),
        pauseBtn,
        h('button.btn.btn-ghost.btn-sm', { onclick: () => ((lines.length = 0), redraw()) }, icon(Trash2), 'Effacer'),
        h('button.btn.btn-ghost.btn-sm', { onclick: download }, icon(Download), 'Télécharger'),
      ),
      out,
      h('div.log-foot', {}, status, count),
    ),
    footer: [],
    onClose: () => {
      es.close();
      if (frame) cancelAnimationFrame(frame);
    },
  });
  m.root.classList.add('modal-wide');
}
