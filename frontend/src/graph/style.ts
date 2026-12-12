import type cytoscape from 'cytoscape';
import { iconDataUri } from './icons';

/** Reads a CSS custom property from :root (so the map follows the active theme). */
export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || '#888888';
}

function parseColor(c: string): [number, number, number] {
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
  label: string;
  edge: string;
  offline: string;
  error: string;
  mono: string;
  sans: string;
  /** Color per visual key (e.g. "--color-category-nas"). */
  colors: Map<string, string>;
}

export function readPalette(keys: Iterable<string>): Palette {
  const colors = new Map<string, string>();
  for (const k of keys) colors.set(k, cssVar(k));
  return {
    bg: cssVar('--color-map-bg'),
    label: cssVar('--color-map-label'),
    edge: cssVar('--color-map-edge'),
    offline: cssVar('--color-node-offline'),
    error: cssVar('--color-status-error'),
    mono: cssVar('--font-family-mono'),
    sans: cssVar('--font-family-sans'),
    colors,
  };
}

type Block = cytoscape.StylesheetStyle;

/** Builds the full stylesheet. Per-color blocks are generated for the keys present in the graph. */
export function buildStyle(p: Palette, edgeKeys: Iterable<string>, icons: Iterable<string>): cytoscape.StylesheetJson {
  const blocks: Block[] = [
    {
      selector: 'node',
      style: {
        width: 40,
        height: 40,
        shape: 'ellipse',
        'background-fill': 'radial-gradient',
        'background-color': p.edge,
        'background-width': '50%',
        'background-height': '50%',
        'background-clip': 'none',
        'background-image-containment': 'over',
        'border-width': 0,
        'outline-width': 1.5,
        'outline-offset': 3,
        'outline-opacity': 0.55,
        'outline-color': p.edge,
        'underlay-padding': 7,
        'underlay-opacity': 0.16,
        'underlay-shape': 'ellipse',
        label: 'data(label)',
        color: p.label,
        'font-family': p.sans,
        'font-size': 11,
        'font-weight': 500,
        'text-valign': 'bottom',
        'text-halign': 'center',
        'text-margin-y': 8,
        'text-outline-color': p.bg,
        'text-outline-width': 2,
        'text-outline-opacity': 1,
        'min-zoomed-font-size': 8,
        'text-wrap': 'ellipsis',
        'text-max-width': '110px',
        'transition-property': 'opacity, underlay-opacity, underlay-padding',
        'transition-duration': 200,
      },
    },
    {
      selector: 'node.hub',
      style: {
        width: 64,
        height: 64,
        'font-size': 13,
        'font-weight': 700,
        'text-wrap': 'wrap',
        'text-max-width': '160px',
        'line-height': 1.35,
        'text-margin-y': 10,
        'underlay-padding': 10,
        'underlay-opacity': 0.2,
        'outline-width': 2,
        'outline-offset': 4,
      },
    },
    { selector: 'node.docker', style: { shape: 'round-rectangle', width: 56, height: 56, 'underlay-shape': 'round-rectangle' } },
    { selector: 'node.self', style: { shape: 'round-hexagon', width: 58, height: 58, 'font-weight': 600, 'font-size': 12 } },
    { selector: 'node.gateway', style: { shape: 'round-diamond', width: 54, height: 54, 'font-weight': 600 } },
    { selector: 'node.container', style: { shape: 'round-rectangle', width: 36, height: 36, 'underlay-shape': 'round-rectangle' } },
    {
      selector: 'edge',
      style: {
        width: 1.25,
        'curve-style': 'bezier',
        'line-color': p.edge,
        'line-fill': 'linear-gradient',
        opacity: 0.38,
        'target-arrow-shape': 'none',
        label: '',
        'font-family': p.mono,
        'font-size': 10,
        color: p.label,
        'text-background-color': p.bg,
        'text-background-opacity': 0.92,
        'text-background-shape': 'roundrectangle',
        'text-background-padding': '3px',
        'text-border-width': 1,
        'text-border-color': p.edge,
        'text-border-opacity': 0.6,
        'text-rotation': 'none',
        'transition-property': 'opacity, width',
        'transition-duration': 200,
      },
    },
    { selector: 'edge.trunk', style: { width: 2, 'line-style': 'dashed', 'line-dash-pattern': [6, 5], opacity: 0.55 } },
  ];

  for (const [key, c] of p.colors) {
    const sel = `[ck = "${key}"]`;
    const isContainer = key === '--color-node-container-from';
    const to = isContainer ? (p.colors.get('--color-node-container-to') ?? c) : c;
    blocks.push({
      selector: `node${sel}`,
      style: {
        'background-color': c,
        'background-gradient-stop-colors': [shade(isContainer ? to : c, 0.35), c, shade(c, -0.35)],
        'background-gradient-stop-positions': [0, 55, 100],
        'outline-color': c,
        'underlay-color': c,
      },
    });
  }
  for (const ek of edgeKeys) {
    const [a, b] = ek.split('>');
    blocks.push({
      selector: `edge[gk = "${ek}"]`,
      style: {
        'line-color': p.colors.get(b) ?? p.edge,
        'line-gradient-stop-colors': [p.colors.get(a) ?? p.edge, p.colors.get(b) ?? p.edge],
        'line-gradient-stop-positions': [0, 100],
      },
    });
  }
  for (const ic of icons) {
    blocks.push({ selector: `node[ic = "${ic}"]`, style: { 'background-image': iconDataUri(ic) } });
  }

  blocks.push(
    {
      selector: 'node.off',
      style: {
        'background-color': p.offline,
        'background-gradient-stop-colors': [shade(p.offline, 0.2), p.offline, shade(p.offline, -0.3)],
        'outline-color': p.offline,
        'outline-style': 'dashed',
        'outline-opacity': 0.9,
        'underlay-opacity': 0,
        opacity: 0.45,
      },
    },
    { selector: 'edge.off', style: { 'line-style': 'dashed', 'line-dash-pattern': [3, 4], opacity: 0.18 } },
    { selector: 'node.unhealthy', style: { 'outline-color': p.error, 'outline-opacity': 1, 'outline-width': 2 } },
    { selector: 'node.hl', style: { 'underlay-opacity': 0.34, 'underlay-padding': 11, 'z-index': 10 } },
    { selector: 'node.hub.hl', style: { 'underlay-padding': 14 } },
    { selector: 'node:selected', style: { 'underlay-opacity': 0.45, 'underlay-padding': 13, 'outline-opacity': 1, 'outline-width': 2.5 } },
    { selector: 'edge.hl', style: { opacity: 0.95, width: 1.75, label: 'data(ip)', 'z-index': 9 } },
    { selector: 'edge.trunk.hl', style: { width: 2.5 } },
    { selector: 'edge.flow', style: { 'line-style': 'dashed', 'line-dash-pattern': [7, 5] } },
    { selector: '.faded', style: { opacity: 0.12, 'text-opacity': 0.4 } },
    { selector: 'edge.faded', style: { opacity: 0.05 } },
    { selector: '.dim', style: { opacity: 0.18 } },
    { selector: '.hidden', style: { display: 'none' } },
  );
  return blocks;
}
