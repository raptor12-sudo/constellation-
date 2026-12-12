import { Network, type IconNode } from 'lucide';

const ICONS: Record<string, IconNode> = { network: Network };

/** Converts a Lucide IconNode into a white SVG data URI usable as a Cytoscape background image. */
export function iconDataUri(name: string, color = '#ffffff'): string {
  const node = ICONS[name] ?? Network;
  const body = node
    .map(([tag, attrs]) => {
      const a = Object.entries(attrs)
        .map(([k, v]) => `${k}="${String(v)}"`)
        .join(' ');
      return `<${tag} ${a}/>`;
    })
    .join('');
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}
