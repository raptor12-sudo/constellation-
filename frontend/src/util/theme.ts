const KEY = 'constellation.theme';

export type Theme = 'light' | 'dark';

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

/** Applies the saved theme (light by default) before the first paint. */
export function initTheme(): void {
  let t: Theme = 'light';
  try {
    if (window.localStorage.getItem(KEY) === 'dark') t = 'dark';
  } catch {
    /* storage disabled */
  }
  applyTheme(t);
}

export function applyTheme(t: Theme): void {
  document.documentElement.dataset.theme = t;
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', t === 'dark' ? '#0A0A0A' : '#FFFFFF');
}

export function toggleTheme(): void {
  const next: Theme = currentTheme() === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  try {
    window.localStorage.setItem(KEY, next);
  } catch {
    /* ignore */
  }
}
