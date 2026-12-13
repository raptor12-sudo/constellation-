import type { Alert } from '../types';

const KEY = 'constellation.notify.v1';

/** Browser notifications for alerts: opt-in, stays on this machine (no external channel). */
export function notifySupported(): boolean {
  return typeof window !== 'undefined' && 'Notification' in window;
}

export function notifyEnabled(): boolean {
  return notifySupported() && Notification.permission === 'granted' && localStorage.getItem(KEY) === '1';
}

export async function enableNotify(): Promise<NotificationPermission | 'unsupported'> {
  if (!notifySupported()) return 'unsupported';
  const p = Notification.permission === 'default' ? await Notification.requestPermission() : Notification.permission;
  if (p === 'granted') localStorage.setItem(KEY, '1');
  return p;
}

export function disableNotify(): void {
  localStorage.removeItem(KEY);
}

export function notifyAlert(a: Alert): void {
  if (!notifyEnabled() || a.severity === 'info') return;
  try {
    const n = new Notification(`Constellation · ${a.title}`, { body: a.detail, tag: a.key });
    n.onclick = () => {
      window.focus();
      location.hash = '#/alerts';
      n.close();
    };
  } catch {
    /* some browsers only allow notifications from a service worker */
  }
}
