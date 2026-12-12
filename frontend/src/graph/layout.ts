import type cytoscape from 'cytoscape';

const KEY = 'constellation.positions.v1';

type Positions = Record<string, { x: number; y: number }>;

export function loadPositions(): Positions {
  try {
    const raw = window.localStorage.getItem(KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' ? (parsed as Positions) : {};
  } catch {
    return {};
  }
}

let saveTimer: number | undefined;

export function savePositions(cy: cytoscape.Core): void {
  window.clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => {
    const out: Positions = {};
    cy.nodes().forEach((n) => {
      const p = n.position();
      out[n.id()] = { x: Math.round(p.x), y: Math.round(p.y) };
    });
    try {
      window.localStorage.setItem(KEY, JSON.stringify(out));
    } catch {
      /* storage full or disabled */
    }
  }, 300);
}

export function clearPositions(): void {
  try {
    window.localStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
}

const reduced = (): boolean => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/** fcose options: long hub–hub edges, short hub–leaf edges, repulsion scaled to the graph size. */
export function fcoseOptions(cy: cytoscape.Core, randomize: boolean): cytoscape.LayoutOptions {
  const n = cy.nodes(':visible').length;
  return {
    name: 'fcose',
    quality: 'proof',
    randomize,
    animate: !reduced(),
    animationDuration: randomize ? 900 : 600,
    animationEasing: 'ease-out-cubic',
    fit: randomize,
    padding: 60,
    nodeDimensionsIncludeLabels: true,
    uniformNodeDimensions: false,
    packComponents: true,
    nodeRepulsion: () => 6500 + n * 60,
    idealEdgeLength: (e: cytoscape.EdgeSingular) => {
      if (e.hasClass('trunk')) return 170;
      const s = e.source();
      const t = e.target();
      if (s.hasClass('hub') && (t.hasClass('self') || t.hasClass('gateway'))) return 110;
      if (s.hasClass('hub') && t.hasClass('hub')) return 180;
      return 85;
    },
    edgeElasticity: (e: cytoscape.EdgeSingular) => (e.hasClass('trunk') ? 0.2 : 0.45),
    nestingFactor: 0.1,
    gravity: 0.3,
    gravityRange: 3.2,
    numIter: 2500,
    tile: true,
    nodeSeparation: 90,
  } as unknown as cytoscape.LayoutOptions;
}
