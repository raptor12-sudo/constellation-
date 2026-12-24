// Where everything goes on the map: equipment side by side, or hanging under its parent when it
// saves width, and what is plugged into it in a grid. No drawing here.
import type { MapNode, NetMap, Zone } from './links';

/** Something drawn on the map. */
export interface Box {
  id: string;
  kind: 'root' | 'net' | 'equipment' | 'leaf' | 'zone' | 'docker';
  node?: MapNode;
  zone?: Zone;
  parent: Box | null;
  kids: Box[];
  leaves: Box[];
  open: boolean;
  x: number;
  y: number;
  w: number;
  h: number;
  /** Size of the whole branch. */
  tw: number;
  th: number;
  head: number;
  row: number;
  hang: boolean;
  cols: number;
  rows: number;
}

export interface Wire {
  to: Box;
  points: [number, number][];
  /** Where to write the port. */
  label?: [number, number];
}

export type Point = [number, number];

const EW = 190;
const EH = 56;
const NET_H = 40;
const LW = 184;
const LH = 40;
const PILL = 30;
/** Column of leaves, with the room of its wire. */
const COL = LW + 30;
/** Above this many leaves, they can be folded. */
export const FOLD_ABOVE = 8;
const INFRA = new Set(['router', 'switch', 'ap']);

const isEquipment = (n: MapNode): boolean => n.kids.length > 0 || n.device.role === 'gateway' || (n.device.kind === 'host' && INFRA.has(n.device.category ?? ''));

/** The tree to draw. `order` sorts the leaves; `open` says if a foldable branch is unfolded. */
export function boxTree(map: NetMap, order: (a: MapNode, b: MapNode) => number, open: (id: string, leaves: MapNode[]) => boolean): Box {
  const make = (id: string, kind: Box['kind'], parent: Box | null): Box => ({ id, kind, parent, kids: [], leaves: [], open: true, x: 0, y: 0, w: 0, h: 0, tw: 0, th: 0, head: 0, row: 0, hang: false, cols: 0, rows: 0 });
  const fill = (b: Box, nodes: MapNode[]): Box => {
    for (const n of nodes.filter(isEquipment)) b.kids.push(device(n, b));
    const leaves = nodes.filter((n) => !isEquipment(n)).sort(order);
    b.leaves = leaves.map((n) => ({ ...make(n.device.id, 'leaf', b), node: n }));
    b.open = leaves.length <= FOLD_ABOVE || open(b.id, leaves);
    return b;
  };
  const device = (n: MapNode, parent: Box): Box => {
    const b = make(n.device.id, 'equipment', parent);
    b.node = n;
    const boxes = n.kids.filter((k) => k.link?.medium === 'docker');
    fill(b, n.kids.filter((k) => k.link?.medium !== 'docker').sort(order));
    if (boxes.length) b.kids.push(fill(make(`docker:${n.device.id}`, 'docker', b), boxes));
    for (const z of map.zones) if (z.parent === n.device.id) b.kids.push(zone(z, b));
    return b;
  };
  const zone = (z: Zone, parent: Box): Box => fill({ ...make(`zone:${z.id}`, 'zone', parent), zone: z }, z.members);

  const root = make('root', 'root', null);
  for (const n of map.roots) {
    // Only the gateway is known to lead to the Internet.
    if (n.device.role === 'gateway') {
      const net = make('internet', 'net', root);
      net.kids.push(device(n, net));
      root.kids.push(net);
    } else root.kids.push(device(n, root));
  }
  for (const z of map.zones) if (!z.parent) root.kids.push(zone(z, root));
  return root;
}

/** Places the tree; returns its wires. `narrow`: phone. `large`: many devices. */
export function layout(root: Box, narrow: boolean, large: boolean): Wire[] {
  const wires: Wire[] = [];
  const measure = (b: Box): void => {
    b.kids.forEach(measure);
    const shown = b.open ? b.leaves.length : 0;
    b.cols = !shown ? 0 : narrow ? 2 : shown > 40 ? Math.min(8, Math.ceil(shown / 10)) : shown > 8 ? 4 : shown > 4 ? 2 : 1;
    b.rows = b.cols ? Math.ceil(shown / b.cols) : 0;
    b.w = b.kind === 'root' ? 0 : EW;
    b.h = b.kind === 'root' ? 0 : b.kind === 'net' ? NET_H : EH;
    b.head = b.h + (b.leaves.length > FOLD_ABOVE ? PILL + 6 : 0);
    b.hang = narrow ? b.kind !== 'net' : large && b.kind === 'equipment' && b.kids.length > 0 && b.kids.every((k) => !k.kids.length);
    const indent = b.kind === 'root' ? 0 : 28;
    const blocks: Point[] = [...(b.cols ? [[b.cols * COL - 12, b.rows * (LH + 8) - 8] as Point] : []), ...b.kids.map((k): Point => [k.tw, k.th])];
    if (!blocks.length) [b.tw, b.th] = [b.w, b.head];
    else if (b.hang) [b.tw, b.th] = [Math.max(b.w, indent + Math.max(...blocks.map((s) => s[0]))), b.head + blocks.reduce((t, s) => t + s[1] + 22, 0)];
    else {
      b.row = blocks.reduce((t, s) => t + s[0], 0) + 30 * (blocks.length - 1);
      [b.tw, b.th] = [Math.max(b.w, b.row), b.head + (b.kind === 'root' ? 0 : 50) + Math.max(...blocks.map((s) => s[1]))];
    }
  };
  const put = (b: Box, x: number, y: number): void => {
    b.x = b.hang ? x : x + (b.tw - b.w) / 2;
    b.y = y;
    const cx = b.hang ? b.x + 14 : b.x + b.w / 2;
    const bottom = b.y + b.h;
    const wire = (to: Box, points: Point[], label?: Point): void => {
      if (b.kind !== 'root') wires.push({ to, points, label });
    };
    const grid = (gx: number, gy: number): void =>
      b.leaves.forEach((c, i) => {
        const side = gx + Math.floor(i / b.rows) * COL + 4;
        Object.assign(c, { x: side + 14, y: gy + (i % b.rows) * (LH + 8), w: LW, h: LH, tw: LW, th: LH });
        wire(c, [[cx, bottom], [cx, gy - 14], [side, gy - 14], [side, c.y + LH / 2], [c.x, c.y + LH / 2]]);
      });
    if (b.hang) {
      const left = x + (b.kind === 'root' ? 0 : 28);
      let yy = y + b.head + 22;
      if (b.cols) {
        grid(left, yy);
        yy += b.rows * (LH + 8) - 8 + 22;
      }
      for (const k of b.kids) {
        put(k, left, yy);
        const mid = k.y + k.h / 2;
        wire(k, [[cx, bottom], [cx, mid], [k.x, mid]], [k.x - 12, mid - 12]);
        yy += k.th + 22;
      }
      return;
    }
    let xx = x + (b.tw - b.row) / 2;
    const yy = y + b.head + (b.kind === 'root' ? 0 : 50);
    if (b.cols) {
      grid(xx, yy);
      xx += b.cols * COL - 12 + 30;
    }
    for (const k of b.kids) {
      put(k, xx, yy);
      const kx = k.x + k.w / 2;
      wire(k, [[cx, bottom], [cx, yy - 26], [kx, yy - 26], [kx, k.y]], [kx, yy - 13]);
      xx += k.tw + 30;
    }
  };
  measure(root);
  put(root, 0, 0);
  return wires;
}

/** Orthogonal line with rounded corners, as an SVG path. */
export function curve(points: Point[]): string {
  const p = points.filter((q, i) => !i || Math.hypot(q[0] - points[i - 1][0], q[1] - points[i - 1][1]) > 0.5);
  let d = `M${p[0]}`;
  for (let i = 1; i < p.length; i++) {
    const [a, b, c] = [p[i - 1], p[i], p[i + 1]];
    if (!c) return `${d}L${b}`;
    const la = Math.hypot(b[0] - a[0], b[1] - a[1]);
    const lc = Math.hypot(c[0] - b[0], c[1] - b[1]);
    const r = Math.min(8, la / 2, lc / 2);
    d += `L${b[0] - ((b[0] - a[0]) / la) * r},${b[1] - ((b[1] - a[1]) / la) * r}Q${b} ${b[0] + ((c[0] - b[0]) / lc) * r},${b[1] + ((c[1] - b[1]) / lc) * r}`;
  }
  return d;
}
