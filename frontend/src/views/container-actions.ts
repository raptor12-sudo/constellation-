import { CircleArrowUp, Play, RefreshCw, RotateCw, Square } from 'lucide';
import { api, ApiError } from '../api';
import { state } from '../state';
import type { ContainerAction, Device } from '../types';
import { h, icon } from '../util/dom';
import { deviceName, isOnline, timeAgo } from '../util/format';
import { confirmDialog } from './dialog';
import { toast } from './toast';

/** Image update status badge (nothing when the check is off or the image never checked). */
export function updateBadge(d: Device, long = false): HTMLElement | null {
  const u = d.update;
  if (!u) return null;
  const when = `vérifié ${timeAgo(u.checked)}`;
  switch (u.status) {
    case 'available':
      return h('span.badge.warn', { title: `Une version plus récente de l’image est publiée (${when}).` }, icon(CircleArrowUp), long ? 'Mise à jour disponible' : 'Mise à jour');
    case 'up_to_date':
      return h('span.badge.ok', { title: `L’image est la dernière publiée sous ce tag (${when}).` }, 'À jour');
    case 'error':
      return h('span.badge.err', { title: `${u.error ?? 'Erreur'} (${when})` }, 'Registre injoignable');
    default:
      return h('span.badge.off', { title: `Image construite localement, épinglée par digest ou sans digest de registre (${when}).` }, 'Inconnu');
  }
}

const ACTIONS: Record<ContainerAction, { label: string; icon: typeof Play; confirm: (n: string) => [string, string, string, boolean] }> = {
  start: { label: 'Démarrer', icon: Play, confirm: (n) => [`Démarrer ${n} ?`, 'Le conteneur sera démarré avec sa configuration actuelle.', 'Démarrer', false] },
  stop: { label: 'Arrêter', icon: Square, confirm: (n) => [`Arrêter ${n} ?`, 'Les services de ce conteneur seront interrompus jusqu’à son redémarrage.', 'Arrêter', true] },
  restart: { label: 'Redémarrer', icon: RotateCw, confirm: (n) => [`Redémarrer ${n} ?`, 'Le conteneur sera arrêté puis relancé : ses services seront brièvement interrompus.', 'Redémarrer', false] },
  update: {
    label: 'Mettre à jour',
    icon: CircleArrowUp,
    confirm: (n) => [
      `Mettre à jour ${n} ?`,
      'La dernière image publiée sous ce tag sera téléchargée, puis le conteneur recréé avec la même configuration (volumes, ports, réseaux, variables). En cas d’échec, l’ancien conteneur est remis en place.',
      'Mettre à jour',
      true,
    ],
  },
};

async function run(d: Device, a: ContainerAction): Promise<void> {
  const [title, text, ok, danger] = ACTIONS[a].confirm(deviceName(d));
  if (!(await confirmDialog(title, text, ok, danger))) return;
  try {
    await api.containerAction(d.id, a);
    toast('ok', `${ACTIONS[a].label} : demande envoyée`, 'Le résultat s’affiche dans le journal.');
  } catch (e) {
    toast('error', 'Action impossible', e instanceof ApiError ? e.message : undefined);
  }
}

/** Start / stop / restart / update buttons (only when `DOCKER_ACTIONS` is on). */
export function containerActions(d: Device): HTMLElement[] {
  if (d.kind !== 'container' || !state.snapshot?.features?.docker_actions) return [];
  const list: ContainerAction[] = isOnline(d) ? ['stop', 'restart'] : ['start'];
  if (d.update?.status === 'available') list.push('update');
  return list.map((a) => h('button.btn', { onclick: () => void run(d, a) }, icon(ACTIONS[a].icon), ACTIONS[a].label));
}

/** "Check now" for image updates (only when `IMAGE_UPDATE_CHECK` is on). */
export function checkImagesButton(): HTMLElement | null {
  if (!state.snapshot?.features?.image_update_check) return null;
  const btn = h('button.btn.btn-sm', { title: 'Interroger les registres maintenant (seul le digest du manifeste est demandé)' }, icon(RefreshCw), 'Vérifier les mises à jour') as HTMLButtonElement;
  btn.onclick = async (): Promise<void> => {
    btn.disabled = true;
    try {
      const r = await api.checkImages();
      toast('ok', 'Vérification terminée', `${r.checked} image${r.checked > 1 ? 's' : ''} vérifiée${r.checked > 1 ? 's' : ''}.`);
    } catch (e) {
      toast('error', 'Vérification impossible', e instanceof ApiError ? e.message : undefined);
    } finally {
      btn.disabled = false;
    }
  };
  return btn;
}
