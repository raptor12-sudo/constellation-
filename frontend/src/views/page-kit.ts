import { CircleAlert, Info, TriangleAlert } from 'lucide';
import type { Device, Severity, StateSnapshot } from '../types';
import { h, icon } from '../util/dom';

/** Page header shared by the dashboard sections (the top bar already shows the title). */
export function pageHead(title: string, desc: string, ...actions: (HTMLElement | null)[]): HTMLElement {
  return h('div.page-head', {}, h('div', {}, h('h2.sr-only', {}, title), h('p.page-desc', {}, desc)), h('div.page-actions', {}, actions));
}

const SEV = { critical: [CircleAlert, 'Critique'], warning: [TriangleAlert, 'Attention'], info: [Info, 'Info'] } as const;

/** Severity as a coloured icon and a readable label. */
export function sevMark(s: Severity): HTMLElement {
  return h(`span.sev-mark.${s}`, {}, icon(SEV[s][0]), SEV[s][1]);
}

export type Tone = 'ok' | 'warn' | 'err' | 'info' | '';

export function statCard(label: string, value: string, sub = '', tone: Tone = '', href?: string): HTMLElement {
  const body = [h('div.stat-label', {}, label), h(`div.stat-value${tone ? `.${tone}` : ''}`, {}, value), sub ? h('div.stat-sub', {}, sub) : null];
  return href ? h('a.stat-card.card', { href }, body) : h('div.stat-card.card', {}, body);
}

export function panel(title: string, ...children: (Node | string | null | (Node | null)[])[]): HTMLElement {
  return h('section.panel.card', {}, h('h3.panel-title', {}, title), ...children.flat());
}

const SVG = 'http://www.w3.org/2000/svg';

/** Small inline line chart; `values` oldest first. */
export function sparkline(values: number[], width = 120, height = 28, label = ''): SVGSVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('width', String(width));
  svg.setAttribute('height', String(height));
  svg.setAttribute('class', 'sparkline');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);
  if (values.length === 0) return svg;
  const max = Math.max(...values, 1);
  const min = Math.min(...values);
  const span = max - min || 1;
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(height - 2 - ((v - min) / span) * (height - 4)).toFixed(1)}`);
  if (values.length === 1) pts.push(`${width},${pts[0].split(',')[1]}`);
  const line = document.createElementNS(SVG, 'polyline');
  line.setAttribute('points', pts.join(' '));
  svg.append(line);
  return svg;
}

/** Vertical bars (timeline); `values` oldest first. */
export function bars(values: number[], width = 600, height = 80, label = ''): SVGSVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('class', 'bars');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);
  const max = Math.max(...values, 1);
  const w = width / Math.max(values.length, 1);
  values.forEach((v, i) => {
    const r = document.createElementNS(SVG, 'rect');
    const bh = Math.max(v > 0 ? 1.5 : 0, (v / max) * (height - 2));
    r.setAttribute('x', (i * w + 1).toFixed(1));
    r.setAttribute('y', (height - bh).toFixed(1));
    r.setAttribute('width', Math.max(1, w - 2).toFixed(1));
    r.setAttribute('height', bh.toFixed(1));
    svg.append(r);
  });
  return svg;
}

/** Horizontal share bar, 0..1. */
export function meter(ratio: number, tone: Tone = ''): HTMLElement {
  const pct = Math.max(0, Math.min(1, ratio)) * 100;
  return h(`span.meter${tone ? `.${tone}` : ''}`, {}, h('span', { style: `width:${pct.toFixed(1)}%` }));
}

export function bytesFmt(n: number): string {
  const u = ['o', 'Ko', 'Mo', 'Go', 'To'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) (v /= 1024), i++;
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
}

export function countFmt(n: number): string {
  return new Intl.NumberFormat('fr-FR').format(n);
}

/** Round-trip time in microseconds, shown in ms. */
export function rttFmt(us: number): string {
  const ms = us / 1000;
  return `${ms < 10 ? ms.toFixed(2) : ms.toFixed(ms < 100 ? 1 : 0)} ms`;
}

export function pctFmt(r: number): string {
  const p = r * 100;
  return `${p >= 99.95 ? '100' : p.toFixed(p >= 99 ? 2 : 1).replace('.', ',')} %`;
}

/** IP → device, from the current snapshot (online interfaces first). */
export function ipIndex(snap: StateSnapshot | null): Map<string, Device> {
  const m = new Map<string, Device>();
  for (const d of snap?.devices ?? []) {
    for (const i of d.interfaces) {
      if (!i.ip) continue;
      const prev = m.get(i.ip);
      if (!prev || i.status === 'online') m.set(i.ip, d);
    }
  }
  return m;
}

/** Runs `fn` now and every `ms` while `active()` holds; returns a stopper. */
export function poll(fn: () => void, ms: number, active: () => boolean): () => void {
  let timer = 0;
  const tick = (): void => {
    if (active() && !document.hidden) fn();
    timer = window.setTimeout(tick, ms);
  };
  tick();
  return () => window.clearTimeout(timer);
}
