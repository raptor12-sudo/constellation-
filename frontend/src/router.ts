import { state, update, type Route } from './state';

const ROUTES: Route[] = ['map', 'table', 'containers', 'ports', 'web', 'alerts', 'logs'];
let settingsOpener: () => void = () => {};

export function onSettingsRoute(fn: () => void): void {
  settingsOpener = fn;
}

function parse(): void {
  const h = location.hash.replace(/^#\/?/, '');
  if (h === 'settings') {
    settingsOpener();
    return;
  }
  const r = (ROUTES as string[]).includes(h) ? (h as Route) : 'map';
  if (r !== state.route) update({ route: r });
}

export function navigate(route: Route | 'settings'): void {
  const target = `#/${route}`;
  if (location.hash === target) parse();
  else location.hash = target;
}

/** Leaves the settings route without adding a history entry. */
export function leaveSettings(): void {
  if (location.hash === '#/settings') history.replaceState(null, '', `#/${state.route}`);
}

export function startRouter(): void {
  window.addEventListener('hashchange', parse);
  parse();
}
