import type cytoscape from 'cytoscape';
import { iconDataUri } from './icons';

/** Reads a CSS custom property from :root (so the map follows the active theme). */
export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || '#888888';
}

function parseColor(c: string): [number, number, number] {
  // The CSS minifier may shorten #FFFFFF to #fff.
  const short = /^#([0-9a-f])([0-9a-f])([0-9a-f])$/i.exec(c);
  if (short) return [1, 2, 3].map((i) => parseInt(short[i] + short[i], 16)) as [number, number, number];
  const hex = /^#([0-9a-f]{6})$/i.exec(c);
  if (hex) {
    const n = parseInt(hex[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  const rgb = /rgba?\(([^)]+)\)/.exec(c);
  if (rgb) {
    const [r, g, b] = rgb[1].split(',').map((x) => parseFloat(x));
    return [r, g, b];
  }
  return [136, 136, 136];
}

function toHex([r, g, b]: [number, number, number]): string {
  return `#${[r, g, b].map((v) => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, '0')).join('')}`;
}

/** Mixes a color with white (t > 0) or black (t < 0). */
export function shade(c: string, t: number): string {
  const rgb = parseColor(c);
  const target = t >= 0 ? 255 : 0;
  const k = Math.abs(t);
  return toHex(rgb.map((v) => v + (target - v) * k) as [number, number, number]);
}

export interface Palette {
  bg: string;
  nodeBg: string;
  label: string;
  edge: string;
  offline: string;
  error: string;
  accent: string;
  info: string;
  warning: string;
  mono: string;
  sans: string;
  dark: boolean;
  /** Color per visual key (e.g. "--color-category-nas"). */
  colors: Map<string, string>;
}

export function readPalette(keys: Iterable<string>): Palette {
  const colors = new Map<string, string>();
  for (const k of keys) colors.set(k, cssVar(k));
  return {
    bg: cssVar('--color-map-bg'),
    nodeBg: cssVar('--color-map-node-bg'),
    label: cssVar('--color-map-label'),
    edge: cssVar('--color-map-edge'),
    offline: cssVar('--color-node-offline'),
    error: cssVar('--color-status-error'),
    accent: cssVar('--color-accent-default'),
    info: cssVar('--color-status-info'),
    warning: cssVar('--color-status-warning'),
    mono: cssVar('--font-family-mono'),
    sans: cssVar('--font-family-sans'),
    dark: document.documentElement.dataset.theme === 'dark',
    colors,
  };
}

/** Mixes color `c` over background `bg` with opacity `a` (solid result, for tinted fills). */
function tint(c: string, bg: string, a: number): string {
  const x = parseColor(c);
  const y = parseColor(bg);
  return toHex(x.map((v, i) => y[i] + (v - y[i]) * a) as [number, number, number]);
}

type Block = cytoscape.StylesheetStyle;

/**
 * Minimal map style: light node discs with a colored ring and a colored Lucide icon, hubs tinted,
 * thin neutral edges that take the device color when highlighted.
 * Per-color blocks are generated for the (color, icon) pairs present in the graph.
 */
export function buildStyle(p: Palette, combos: Iterable<string>, _icons: Iterable<string>): cytoscape.StylesheetJson {
  const blocks: Block[] = [
    {
      selector: 'node',
      style: {
        width: 40,
        height: 40,
        shape: 'ellipse',
        'background-color': p.nodeBg,
        'background-width': '46%',
        'background-height': '46%',
        'background-clip': 'none',
        'border-width': 1.5,
        'border-color': p.edge,
        'underlay-padding': 6,
        'underlay-opacity': 0,
        'underlay-shape': 'ellipse',
        label: 'data(label)',
        color: p.label,
        'font-family': p.sans,
        'font-size': 13,
        'font-weight': 500,
        'text-valign': 'bottom',
        'text-halign': 'center',
        'text-margin-y': 6,
        'text-outline-color': p.bg,
        'text-outline-width': 3,
        'text-outline-opacity': 1,
        'min-zoomed-font-size': 7,
        'text-wrap': 'ellipsis',
        'text-max-width': '140px',
        'transition-property': 'opacity, underlay-opacity, border-width',
        'transition-duration': 180,
      },
    },
    {
      selector: 'node.hub',
      style: {
        width: 58,
        height: 58,
        'border-width': 2,
        'font-size': 13.5,
        'font-weight': 600,
        color: p.dark ? '#FAFAFA' : '#0A0A0A',
        'text-wrap': 'wrap',
        'text-max-width': '170px',
        'line-height': 1.3,
        'text-margin-y': 8,
      },
    },
    { selector: 'node.docker', style: { shape: 'round-rectangle', width: 52, height: 52, 'underlay-shape': 'round-rectangle' } },
    { selector: 'node.self', style: { shape: 'round-hexagon', width: 52, height: 52, 'border-width': 2, 'font-weight': 600 } },
    { selector: 'node.gateway', style: { shape: 'round-diamond', width: 50, height: 50, 'border-width': 2, 'font-weight': 600 } },
    { selector: 'node.container', style: { shape: 'round-rectangle', width: 36, height: 36, 'underlay-shape': 'round-rectangle' } },
    // Collapsed compose project: a larger "stacked" tile (double ring).
    { selector: 'node.group.collapsed', style: { width: 48, height: 48, 'border-width': 4, 'border-style': 'double', 'font-weight': 600, 'text-wrap': 'wrap' } },
    {
      selector: 'edge',
      style: {
        width: 1,
        'curve-style': 'straight',
        'line-color': p.edge,
        opacity: 1,
        label: '',
        'font-family': p.mono,
        'font-size': 10.5,
        color: p.label,
        'text-background-color': p.nodeBg,
        'text-background-opacity': 1,
        'text-background-shape': 'roundrectangle',
        'text-background-padding': '3px',
        'text-border-width': 1,
        'text-border-color': p.edge,
        'text-border-opacity': 1,
        'text-rotation': 'none',
        'transition-property': 'opacity, line-color, width',
        'transition-duration': 180,
      },
    },
    { selector: 'edge.trunk', style: { width: 1.5, 'line-style': 'dashed', 'line-dash-pattern': [5, 4] } },
    // Topology tree (Omada-style): right-angle links, port or SSID always written on the link.
    {
      selector: 'edge.uplink',
      // The port / SSID sits at the child's end, on its own vertical segment, so siblings never overlap.
      style: { 'curve-style': 'taxi', 'taxi-direction': 'downward', 'taxi-turn': '45%', 'taxi-turn-min-distance': 12, width: 1.4, 'target-label': 'data(ip)', 'target-text-offset': 34, 'font-size': 10 },
    },
    { selector: 'edge.uplink.wifi', style: { 'line-style': 'dotted', 'line-dash-pattern': [1, 4] } },
    { selector: 'edge.uplink.wan', style: { width: 2.2 } },
    { selector: 'node.internet', style: { width: 54, height: 54 } },
  ];

  for (const combo of combos) {
    const [key, ic] = combo.split('|');
    const c = p.colors.get(key) ?? p.edge;
    const sel = `[ck = "${key}"][ic = "${ic}"]`;
    blocks.push({
      selector: `node${sel}`,
      style: { 'border-color': c, 'underlay-color': c, 'background-image': iconDataUri(ic, c) },
    });
    blocks.push({
      selector: `node.hub${sel}`,
      style: { 'background-color': tint(c, p.nodeBg, p.dark ? 0.18 : 0.1) },
    });
    blocks.push({ selector: `node.off[ic = "${ic}"]`, style: { 'background-image': iconDataUri(ic, p.offline) } });
    blocks.push({ selector: `edge.hl[tk = "${key}"]`, style: { 'line-color': c } });
  }

  blocks.push(
    {
      selector: 'node.off',
      style: {
        'border-color': p.offline,
        'border-style': 'dashed',
        color: p.offline,
        opacity: 0.75,
      },
    },
    { selector: 'edge.off', style: { 'line-style': 'dashed', 'line-dash-pattern': [3, 4], opacity: 0.6 } },
    { selector: 'node.unhealthy', style: { 'border-color': p.error, 'border-width': 2.5 } },
    // Found since the last review: blue ring until the user validates it.
    { selector: 'node.new', style: { 'border-color': p.info, 'border-width': 3, 'underlay-color': p.info } },
    // Live alerts from the backend engine override everything else: orange = warning,
    // red = critical; a double ring means the alert is about security.
    { selector: 'node.alert-warning', style: { 'border-color': p.warning, 'border-width': 3, 'border-style': 'solid', 'underlay-color': p.warning, 'underlay-opacity': p.dark ? 0.22 : 0.16, 'underlay-padding': 6 } },
    { selector: 'node.alert-critical', style: { 'border-color': p.error, 'border-width': 3.5, 'border-style': 'solid', 'underlay-color': p.error, 'underlay-opacity': p.dark ? 0.28 : 0.2, 'underlay-padding': 7 } },
    { selector: 'node.sec', style: { 'border-style': 'double', 'border-width': 6 } },
    { selector: 'node.hl', style: { 'underlay-opacity': p.dark ? 0.22 : 0.14, 'z-index': 10 } },
    {
      selector: 'node:selected',
      style: { 'underlay-opacity': p.dark ? 0.3 : 0.2, 'underlay-padding': 9, 'border-width': 2.5, 'outline-width': 2, 'outline-color': p.accent, 'outline-offset': 4, 'outline-opacity': 0.9 },
    },
    { selector: 'edge.hl', style: { width: 1.75, label: 'data(ip)', 'z-index': 9 } },
    { selector: 'edge.uplink.hl', style: { label: '' } },
    { selector: 'edge.flow', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 4] } },
    { selector: '.faded', style: { opacity: 0.18 } },
    { selector: 'edge.faded', style: { opacity: 0.12 } },
    { selector: '.dim', style: { opacity: 0.2 } },
    // Expanded compose project: a light dashed box around its containers, title on top.
    {
      selector: 'node.group.expanded',
      style: {
        shape: 'round-rectangle',
        'background-image': 'none',
        'background-color': p.dark ? '#ffffff' : '#000000',
        'background-opacity': p.dark ? 0.03 : 0.025,
        'border-width': 1,
        'border-style': 'dashed',
        padding: '18px',
        'text-valign': 'top',
        'text-halign': 'center',
        'text-margin-y': -6,
        'font-size': 11,
        'font-weight': 600,
        'text-max-width': '240px',
        'underlay-padding': 4,
      },
    },
    { selector: 'node.group.expanded.off', style: { 'border-style': 'dashed', opacity: 1 } },
    { selector: 'node.group.expanded.hl, node.group.expanded:selected', style: { 'underlay-opacity': 0, 'border-width': 1.5 } },
    { selector: '.hidden', style: { display: 'none' } },
  );
  return blocks;
}
