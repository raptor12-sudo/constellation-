// Minimal local declaration: @types/cytoscape-fcose pins an older @types/cytoscape
// that conflicts with the types bundled in cytoscape >= 3.31.
declare module 'cytoscape-fcose' {
  import type { Ext } from 'cytoscape';
  const fcose: Ext;
  export default fcose;
}
