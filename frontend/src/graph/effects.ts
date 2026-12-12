import type cytoscape from 'cytoscape';

// The bundled typings require a position for every animation; style-only animations are valid at runtime.
type AnimOpts = Parameters<cytoscape.NodeSingular['animation']>[0];

const reduced = (): boolean => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/** Fades everything except `focus` and its closed neighbourhood. */
export function highlight(cy: cytoscape.Core, focus: cytoscape.NodeSingular | null): void {
  cy.batch(() => {
    cy.elements().removeClass('faded hl flow');
    if (!focus) return;
    let hood = focus.closedNeighborhood();
    // A compose project box lights up with its containers and their links; a container with its box.
    if (focus.isParent()) hood = hood.union(focus.descendants().closedNeighborhood());
    if (focus.isChild()) hood = hood.union(focus.parent());
    cy.elements().not(hood).addClass('faded');
    hood.addClass('hl');
    if (!reduced()) hood.edges().addClass('flow');
  });
  flow(cy);
}

let raf = 0;
let offset = 0;

/** Animates line-dash-offset on highlighted edges only, while any exist. */
function flow(cy: cytoscape.Core): void {
  cancelAnimationFrame(raf);
  const edges = cy.edges('.flow');
  if (edges.empty() || reduced()) return;
  let last = performance.now();
  const step = (now: number): void => {
    const dt = Math.min(64, now - last);
    last = now;
    offset = (offset - dt * 0.03) % 1200;
    edges.style('line-dash-offset', offset);
    raf = requestAnimationFrame(step);
  };
  raf = requestAnimationFrame(step);
}

export function stopEffects(): void {
  cancelAnimationFrame(raf);
}

/** New device: the halo grows and shrinks back, three times. */
export function pulse(node: cytoscape.NodeSingular, cycles = 3): void {
  if (reduced() || cycles <= 0 || node.removed()) return;
  const base = 6;
  node
    .animation({ style: { 'underlay-padding': base + 14, 'underlay-opacity': 0.35 }, duration: 450, easing: 'ease-out-sine' } as unknown as AnimOpts)
    .play()
    .promise()
    .then(() =>
      node.removed()
        ? undefined
        : node.animation({ style: { 'underlay-padding': base, 'underlay-opacity': 0 }, duration: 550, easing: 'ease-in-sine' } as unknown as AnimOpts).play().promise(),
    )
    .then(() => {
      if (node.removed()) return;
      node.removeStyle('underlay-padding underlay-opacity');
      pulse(node, cycles - 1);
    })
    .catch(() => undefined);
}
