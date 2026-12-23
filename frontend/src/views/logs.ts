import { ArrowDown, ChevronDown, ChevronUp, ScrollText, Trash } from 'lucide';
import { state, subscribe } from '../state';
import type { LogLevel, LogLine } from '../types';
import { h, icon } from '../util/dom';
import { clock } from '../util/format';

const PREF = 'constellation.dock';

interface DockPrefs {
  collapsed: boolean;
  height: number;
}

function loadPrefs(): DockPrefs {
  try {
    const p = JSON.parse(window.localStorage.getItem(PREF) ?? '{}') as Partial<DockPrefs>;
    return { collapsed: p.collapsed ?? true, height: typeof p.height === 'number' ? p.height : 220 };
  } catch {
    return { collapsed: true, height: 220 };
  }
}

function savePrefs(p: DockPrefs): void {
  try {
    window.localStorage.setItem(PREF, JSON.stringify(p));
  } catch {
    /* ignore */
  }
}

const LEVEL_RANK: Record<LogLevel, number> = { info: 0, warn: 1, error: 2 };
const LEVEL_LABEL: Record<LogLevel, string> = { info: 'info', warn: 'avert', error: 'erreur' };

/** One short line for the folded journal; the whole message is in the open one. */
function summary(l: LogLine): string {
  const head = l.message.split(' : ')[0];
  return head === 'Alerte' ? 'Nouvelle alerte' : head;
}

/** Journal dock: live SSE lines, level filter, auto-scroll that pauses when scrolled up, clear view. */
export function createLogs(): HTMLElement {
  const prefs = loadPrefs();
  let minLevel: LogLevel = 'info';
  let clearedAt = 0;
  let renderedUpTo = 0;
  let follow = true;

  const list = h('div.logs', { role: 'log', 'aria-live': 'off', 'aria-label': 'Journal des scans' });
  const resume = h('button.btn.btn-sm.paused-hint', { hidden: true, onclick: () => scrollToEnd() }, icon(ArrowDown), 'Reprendre le défilement');
  const body = h('div.dock-body', { style: `height:${prefs.height}px` }, list, resume);
  const live = h('span.live', {}, h('span.dot'), h('span', {}, 'Hors ligne'));
  const toggleIcon = h('span.chev', {}, icon(prefs.collapsed ? ChevronUp : ChevronDown));
  const last = h('div.dock-last', { title: 'Déplier le journal' });

  const filterBtns = (['info', 'warn', 'error'] as LogLevel[]).map((lv) =>
    h(
      'button',
      {
        'aria-pressed': String(lv === minLevel),
        onclick: () => {
          minLevel = lv;
          filterBtns.forEach((b, i) => b.setAttribute('aria-pressed', String(['info', 'warn', 'error'][i] === lv)));
          rerender();
        },
      },
      { info: 'Tout', warn: 'Avert. +', error: 'Erreurs' }[lv],
    ),
  );

  const dock = h('section.dock', { class: prefs.collapsed ? 'collapsed' : '', 'aria-label': 'Journal' });
  const toggle = (): void => {
    prefs.collapsed = !prefs.collapsed;
    dock.classList.toggle('collapsed', prefs.collapsed);
    toggleIcon.replaceChildren(icon(prefs.collapsed ? ChevronUp : ChevronDown));
    savePrefs(prefs);
    if (!prefs.collapsed) scrollToEnd();
    window.dispatchEvent(new Event('resize'));
  };

  const resize = h('div.dock-resize', { role: 'separator', 'aria-orientation': 'horizontal', 'aria-label': 'Redimensionner le journal' });
  resize.addEventListener('pointerdown', (e) => {
    const startY = e.clientY;
    const startH = body.getBoundingClientRect().height;
    resize.setPointerCapture(e.pointerId);
    const move = (ev: PointerEvent): void => {
      prefs.height = Math.round(Math.min(window.innerHeight * 0.7, Math.max(80, startH + (startY - ev.clientY))));
      body.style.height = `${prefs.height}px`;
      window.dispatchEvent(new Event('resize'));
    };
    const up = (): void => {
      resize.removeEventListener('pointermove', move);
      savePrefs(prefs);
    };
    resize.addEventListener('pointermove', move);
    resize.addEventListener('pointerup', up, { once: true });
  });

  last.addEventListener('click', () => toggle());
  dock.append(
    resize,
    h(
      'div.dock-head',
      {},
      h('button.dock-title.dock-toggle', { onclick: toggle, 'aria-label': 'Replier ou déplier le journal' }, icon(ScrollText), 'Journal', toggleIcon),
      live,
      last,
      h('span.spacer'),
      h(
        'div.dock-tools',
        {},
        h('div.segmented', { role: 'group', 'aria-label': 'Niveau minimal' }, filterBtns),
        h(
          'button.btn.btn-ghost.btn-sm',
          {
            onclick: () => {
              clearedAt = state.logs.at(-1)?.id ?? 0;
              rerender();
            },
            title: 'Effacer l’affichage (le journal reste enregistré)',
          },
          icon(Trash),
          h('span.btn-label', {}, 'Effacer l’affichage'),
        ),
      ),
    ),
    body,
  );

  const lineEl = (l: LogLine): HTMLElement =>
    h(
      `div.log`,
      { class: l.level },
      h('span.ts', { title: new Date(l.ts * 1000).toLocaleString('fr-FR') }, clock(l.ts)),
      h(`span.lv`, { class: l.level }, LEVEL_LABEL[l.level] ?? l.level),
      h('span.src', {}, l.source),
      h('span.msg', {}, l.message),
    );

  const visible = (l: LogLine): boolean => l.id > clearedAt && LEVEL_RANK[l.level] >= LEVEL_RANK[minLevel];

  function rerender(): void {
    const frag = document.createDocumentFragment();
    for (const l of state.logs) if (visible(l)) frag.append(lineEl(l));
    list.replaceChildren(frag);
    renderedUpTo = state.logs.at(-1)?.id ?? 0;
    if (!list.childElementCount) list.append(h('div.empty', { style: 'padding:24px' }, 'Aucune entrée.'));
    follow = true;
    scrollToEnd();
  }

  function appendNew(): void {
    const fresh = state.logs.filter((l) => l.id > renderedUpTo);
    if (!fresh.length) return;
    list.querySelector('.empty')?.remove();
    for (const l of fresh) if (visible(l)) list.append(lineEl(l));
    renderedUpTo = fresh[fresh.length - 1].id;
    while (list.childElementCount > 1000) list.firstElementChild?.remove();
    if (follow) scrollToEnd();
    else resume.hidden = false;
  }

  function scrollToEnd(): void {
    follow = true;
    resume.hidden = true;
    requestAnimationFrame(() => {
      body.scrollTop = body.scrollHeight;
    });
  }

  body.addEventListener('scroll', () => {
    const atEnd = body.scrollHeight - body.scrollTop - body.clientHeight < 24;
    follow = atEnd;
    if (atEnd) resume.hidden = true;
  });

  const renderLast = (): void => {
    const l = state.logs.at(-1);
    last.replaceChildren();
    if (l) last.append(h('span.ts', {}, clock(l.ts)), h('span.msg', {}, summary(l)));
  };

  subscribe((changed) => {
    if (changed.has('logs')) renderLast();
    if (changed.has('logs')) {
      if ((state.logs[0]?.id ?? 0) > renderedUpTo || renderedUpTo === 0) rerender();
      else appendNew();
    }
    if (changed.has('connected')) {
      live.replaceChildren(h(`span.dot${state.connected ? '.online' : ''}`), h('span', {}, state.connected ? 'En direct' : 'Reconnexion…'));
    }
    if (changed.has('route') && state.route === 'logs') scrollToEnd();
  });
  rerender();
  renderLast();
  return dock;
}
