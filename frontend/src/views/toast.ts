import { CircleCheck, CircleX, Info, Sparkles, TriangleAlert, X } from 'lucide';
import { h, icon } from '../util/dom';

export type ToastKind = 'info' | 'ok' | 'warn' | 'error' | 'new';

let region: HTMLElement | null = null;

function ensureRegion(): HTMLElement {
  if (region && region.isConnected) return region;
  region = h('div.toasts', { role: 'status', 'aria-live': 'polite', 'aria-relevant': 'additions' });
  document.body.append(region);
  return region;
}

const ICON = { info: Info, ok: CircleCheck, warn: TriangleAlert, error: CircleX, new: Sparkles };

export function toast(kind: ToastKind, title: string, detail?: string, ms = 5000): void {
  const root = ensureRegion();
  const close = (): void => {
    el.classList.add('out');
    window.setTimeout(() => el.remove(), 220);
  };
  const el = h(
    `div.toast`,
    { class: kind, role: kind === 'error' ? 'alert' : null },
    icon(ICON[kind]),
    h('div', {}, h('div.t', {}, title), detail ? h('div.d', {}, detail) : null),
    h('button.x', { 'aria-label': 'Fermer', onclick: close }, icon(X)),
  );
  root.append(el);
  while (root.children.length > 4) root.firstElementChild?.remove();
  window.setTimeout(close, kind === 'error' ? ms * 2 : ms);
}
