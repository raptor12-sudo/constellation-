import { X } from 'lucide';
import { h, icon } from '../util/dom';

/** Generic modal shell with focus trap-lite, Escape and backdrop close. */
export function openModal(opts: {
  title: string;
  description?: string;
  body: Node;
  footer: Node[];
  onClose?: () => void;
  labelledBy?: string;
}): { close: () => void; root: HTMLElement } {
  const prevFocus = document.activeElement as HTMLElement | null;
  const titleId = `modal-${Math.random().toString(36).slice(2, 8)}`;
  const close = (): void => {
    document.removeEventListener('keydown', onKey, true);
    backdrop.remove();
    prevFocus?.focus?.();
    opts.onClose?.();
  };
  const onKey = (e: KeyboardEvent): void => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    }
  };
  const modal = h(
    'div.modal',
    { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId },
    h(
      'div.modal-head',
      {},
      h('div', {}, h('h2', { id: titleId }, opts.title), opts.description ? h('p', {}, opts.description) : null),
      h('button.btn.btn-ghost.btn-icon.close', { 'aria-label': 'Fermer', onclick: close }, icon(X)),
    ),
    h('div.modal-body', {}, opts.body),
    h('div.modal-foot', {}, ...opts.footer),
  );
  const backdrop = h('div.modal-backdrop', {
    onmousedown: ((e: MouseEvent) => {
      if (e.target === backdrop) close();
    }) as EventListener,
  });
  backdrop.append(modal);
  document.body.append(backdrop);
  document.addEventListener('keydown', onKey, true);
  requestAnimationFrame(() => {
    const first = modal.querySelector<HTMLElement>('.modal-body input, .modal-body button, .modal-foot .btn-primary');
    first?.focus();
  });
  return { close, root: modal };
}

export function confirmDialog(title: string, text: string, okLabel: string, danger = false): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: boolean): void => {
      if (done) return;
      done = true;
      m.close();
      resolve(v);
    };
    const cancel = h('button.btn', { onclick: () => finish(false) }, 'Annuler');
    const ok = h(`button.btn.${danger ? 'btn-danger' : 'btn-primary'}`, { onclick: () => finish(true) }, okLabel);
    const m = openModal({ title, body: h('p', { style: 'color: var(--color-text-secondary)' }, text), footer: [cancel, ok], onClose: () => finish(false) });
  });
}
