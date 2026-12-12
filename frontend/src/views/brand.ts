/** Constellation mark: three linked stars (original artwork, not derived from any other product). */
export function brandMark(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('class', 'brand-mark');
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML =
    '<rect width="32" height="32" rx="8" fill="var(--color-accent-soft)"/>' +
    '<path d="M9 21.5 15.5 10l7.5 7.5L9 21.5Z" fill="none" stroke="var(--color-accent-default)" stroke-width="1.6" stroke-linejoin="round" opacity=".55"/>' +
    '<circle cx="9" cy="21.5" r="2.6" fill="var(--color-accent-default)"/>' +
    '<circle cx="15.5" cy="10" r="3.2" fill="var(--color-accent-default)"/>' +
    '<circle cx="23" cy="17.5" r="2.2" fill="var(--color-node-docker)"/>';
  return svg;
}
