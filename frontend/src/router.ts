import { state, update, type Route } from './state';

const ROUTES: Route[] = ['overview', 'devices', 'containers', 'web', 'map', 'ports', 'monitoring', 'traffic', 'security', 'alerts', 'scans', 'settings', 'logs'];
/** Addresses of earlier versions keep working. */
const ALIASES: Record<string, Route> = { table: 'devices', history: 'scans' };

function parse(): void {
  const h = location.hash.replace(/^#\/?/, '');
  const r = ALIASES[h] ?? ((ROUTES as string[]).includes(h) ? (h as Route) : 'overview');
  if (r !== state.route) update({ route: r });
}

export function navigate(route: Route): void {
  const target = `#/${route}`;
  if (location.hash === target) parse();
  else location.hash = target;
}

export function startRouter(): void {
  window.addEventListener('hashchange', parse);
  parse();
}
