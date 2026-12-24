import { h } from '../util/dom';

export interface MenuItem {
  title: string;
  desc: string;
  run: () => void;
}

/** Opens a keyboard-friendly menu under `btn`, inside `wrap` (the positioned parent). */
export function openMenu(wrap: HTMLElement, btn: HTMLElement, items: MenuItem[], note: string, onClose: () => void): void {
  if (wrap.querySelector('.menu')) return;
  const close = (focus: boolean): void => {
    menu.remove();
    btn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    if (focus) btn.focus();
    onClose();
  };
  const outside = (e: Event): void => {
    if (!menu.contains(e.target as Node)) close(false);
  };
  const menu = h(
    'div.menu',
    { role: 'menu' },
    items.map((i) => h('button', { role: 'menuitem', onclick: () => (close(true), i.run()) }, h('span', {}, h('span.t', {}, i.title), h('span.d', {}, i.desc)))),
    h('p.menu-note', {}, note),
  );
  menu.addEventListener('keydown', (e) => {
    const all = [...menu.querySelectorAll('button')];
    const at = all.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === 'ArrowDown') (e.preventDefault(), all[(at + 1) % all.length].focus());
    else if (e.key === 'ArrowUp') (e.preventDefault(), all[(at - 1 + all.length) % all.length].focus());
    else if (e.key === 'Escape') (e.stopPropagation(), close(true));
    else if (e.key === 'Tab') close(true);
  });
  wrap.append(menu);
  btn.setAttribute('aria-expanded', 'true');
  menu.querySelector('button')?.focus();
  document.addEventListener('pointerdown', outside, true);
}
