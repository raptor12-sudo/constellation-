import { createElement, type IconNode } from 'lucide';

type Attrs = Record<string, string | number | boolean | null | undefined | EventListener>;
type Child = Node | string | number | null | undefined | false;

/** Tiny hyperscript helper: h('div.card#id', { onclick }, children). Text is always escaped. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K | `${K}.${string}` | `${K}#${string}`,
  attrs: Attrs = {},
  ...children: (Child | Child[])[]
): HTMLElementTagNameMap[K] {
  const [, name, rest] = /^([a-z0-9]+)(.*)$/.exec(tag) ?? ['', tag, ''];
  const el = document.createElement(name as K);
  for (const m of rest.matchAll(/([.#])([^.#]+)/g)) {
    if (m[1] === '.') el.classList.add(m[2]);
    else el.id = m[2];
  }
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className += ` ${String(v)}`;
    else if (k === 'style') el.setAttribute('style', String(v));
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, String(v));
  }
  append(el, children);
  return el;
}

function append(el: Element, children: (Child | Child[])[]): void {
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

/** Lucide icon as an inline SVG element (decorative by default). */
export function icon(node: IconNode, cls = ''): SVGElement {
  const svg = createElement(node, { 'aria-hidden': 'true' });
  svg.classList.add('lucide');
  if (cls) for (const c of cls.split(' ')) svg.classList.add(c);
  return svg;
}

/** Replaces an element's children, skipping null / false entries. */
export function setChildren(el: Element, ...children: (Child | Child[])[]): void {
  el.replaceChildren();
  append(el, children);
}

/** Runs a re-render of `root` and gives the focus back to the control with the same `data-k`. */
export function keepFocus(root: HTMLElement, render: () => void): void {
  const at = document.activeElement;
  const key = at instanceof HTMLElement && root.contains(at) ? at.dataset.k : undefined;
  render();
  if (key) root.querySelector<HTMLElement>(`[data-k="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
}

export function isMobile(): boolean {
  return window.matchMedia('(max-width: 767px)').matches;
}
