import { Box, Search, Server, type IconNode } from 'lucide';
import { state } from '../state';
import { h, icon, isMobile, setChildren } from '../util/dom';
import { deviceName, statusLabel } from '../util/format';

/** A page or an action offered by the global search. */
export interface Command {
  group: 'Pages' | 'Actions';
  label: string;
  icon: IconNode;
  run: () => void;
}

interface Hit {
  group: string;
  label: string;
  sub: string;
  icon: IconNode;
  run: () => void;
}

const MAX_HITS = 12;
const norm = (s: string): string => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');

/** Devices by name, host name, IP, MAC or exact port, exact matches first; then pages and actions. */
export function search(raw: string, commands: Command[], openDevice: (id: string) => void): Hit[] {
  const q = norm(raw.trim());
  const cmds = commands.filter((c) => norm(c.label).includes(q)).map((c): Hit => ({ ...c, sub: c.group === 'Pages' ? 'Page' : 'Action' }));
  if (!q) return cmds;
  const mac = q.replace(/-/g, ':');
  const found: { rank: number; hit: Hit }[] = [];
  for (const d of state.snapshot?.devices ?? []) {
    const ips = [...new Set(d.interfaces.flatMap((i) => [i.ip, i.ipv6]).filter((x): x is string => !!x))];
    const keys = [deviceName(d), d.hostname ?? '', ...ips].map(norm);
    const macs = d.interfaces.map((i) => (i.mac ?? '').toLowerCase());
    const port = d.ports.some((p) => String(p.port) === q);
    const rank = keys.includes(q) || macs.includes(mac) ? 0 : port ? 1 : keys.some((k) => k.startsWith(q)) ? 2 : keys.some((k) => k.includes(q)) || macs.some((m) => m.includes(mac)) ? 3 : -1;
    if (rank < 0) continue;
    const shownIp = ips.find((i) => i.includes(q)) ?? ips[0];
    const shownMac = rank !== 1 && !keys.some((k) => k.includes(q)) ? d.interfaces.find((i) => i.mac?.toLowerCase().includes(mac))?.mac : null;
    found.push({
      rank,
      hit: {
        group: d.kind === 'host' ? 'Appareils' : 'Conteneurs',
        label: deviceName(d),
        sub: [shownIp ?? statusLabel(d), shownMac, port ? `port ${q}` : null].filter(Boolean).join(', '),
        icon: d.kind === 'host' ? Server : Box,
        run: () => openDevice(d.id),
      },
    });
  }
  const best = found.sort((a, b) => a.rank - b.rank).slice(0, MAX_HITS).map((f) => f.hit);
  // Grouped for reading, the group of the best match first.
  const first = best[0]?.group;
  return [...best.filter((x) => x.group === first), ...best.filter((x) => x.group !== first), ...cmds].slice(0, MAX_HITS);
}

/** Global search (Ctrl+K). The focus goes back to `from` when it closes without a choice. */
export function openPalette(from: HTMLElement, commands: Command[], openDevice: (id: string) => void): void {
  if (document.querySelector('.modal-backdrop')) return;
  let hits: Hit[] = [];
  let at = 0;
  const input = h('input', {
    role: 'combobox',
    'aria-expanded': 'true',
    'aria-controls': 'palette-results',
    'aria-autocomplete': 'list',
    'aria-label': 'Rechercher partout',
    placeholder: 'Nom, IP, MAC, port, page ou action',
    autocomplete: 'off',
    spellcheck: 'false',
  });
  const closeBtn = h('button.btn.btn-ghost', { 'aria-label': 'Fermer la recherche', onclick: () => close() }, isMobile() ? 'Fermer' : 'Échap');
  const results = h('div.palette-results', { id: 'palette-results', role: 'listbox', 'aria-label': 'Résultats' });
  const status = h('p.sr-only', { role: 'status' });
  const key = (k: string): HTMLElement => h('kbd', {}, k);
  const root = h(
    'div.modal-backdrop.palette',
    {},
    h(
      'div.modal',
      { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Recherche globale' },
      h('div.palette-input', {}, icon(Search), input, closeBtn),
      results,
      status,
      h('div.palette-foot', {}, h('span', {}, key('↑'), ' ', key('↓'), ' choisir'), h('span', {}, key('Entrée'), ' ouvrir'), h('span', {}, key('Échap'), ' fermer')),
    ),
  );
  const close = (): void => {
    root.remove();
    from.focus();
  };
  const choose = (hit: Hit | undefined): void => {
    if (!hit) return;
    close();
    hit.run();
  };
  const mark = (): void => {
    results.querySelectorAll('[role=option]').forEach((o, i) => {
      o.setAttribute('aria-selected', String(i === at));
      if (i === at) o.scrollIntoView({ block: 'nearest' });
    });
    if (hits.length) input.setAttribute('aria-activedescendant', `palette-${at}`);
    else input.removeAttribute('aria-activedescendant');
  };
  const draw = (): void => {
    hits = search(input.value, commands, openDevice);
    at = 0;
    setChildren(
      results,
      hits.flatMap((x, i) => [
        x.group === hits[i - 1]?.group ? null : h('h4', { role: 'presentation' }, x.group),
        h('div.palette-hit', { role: 'option', id: `palette-${i}`, onclick: () => choose(x) }, icon(x.icon), h('span', {}, x.label), h('small', {}, x.sub)),
      ]),
      hits.length ? null : h('p.muted', {}, 'Aucun résultat. Essayez un nom, une adresse IP ou un numéro de port.'),
    );
    status.textContent = hits.length ? `${hits.length} résultat${hits.length > 1 ? 's' : ''}` : 'Aucun résultat';
    mark();
  };
  input.addEventListener('input', draw);
  root.addEventListener('pointerdown', (e) => {
    if (e.target === root) close();
  });
  root.addEventListener('keydown', (e) => {
    // Nothing typed here reaches the shortcuts of the page.
    e.stopPropagation();
    if (e.key === 'Escape' || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k')) {
      e.preventDefault();
      close();
    } else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && hits.length) {
      e.preventDefault();
      at = (at + (e.key === 'ArrowDown' ? 1 : -1) + hits.length) % hits.length;
      mark();
    } else if (e.key === 'Enter' && document.activeElement === input) {
      // Otherwise the key press also activates the button that gets the focus back.
      e.preventDefault();
      choose(hits[at]);
    } else if (e.key === 'Tab') {
      e.preventDefault();
      (document.activeElement === input ? closeBtn : input).focus();
    }
  });
  document.body.append(root);
  draw();
  input.focus();
}
