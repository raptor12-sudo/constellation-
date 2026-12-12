import cytoscape from 'cytoscape';
import { iconDataUri } from './icons';

/** Phase 0 placeholder graph; replaced in phase 3. */
export function mountGraph(root: HTMLElement): void {
  const container = document.createElement('div');
  container.className = 'graph';
  root.append(container);
  cytoscape({
    container,
    elements: [
      { data: { id: 'self', label: 'self' } },
      { data: { id: 'lan', label: '10.10.20.0/24' } },
      { data: { id: 'e1', source: 'self', target: 'lan' } },
    ],
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(label)',
          color: '#CBD5E1',
          'background-color': '#2DD4BF',
          'background-image': iconDataUri('network'),
          'background-width': '52%',
          'background-height': '52%',
        },
      },
    ],
    layout: { name: 'fcose' } as cytoscape.LayoutOptions,
  });
}
