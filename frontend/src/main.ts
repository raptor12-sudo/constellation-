// Phase 0 skeleton: proves the toolchain (fonts, cytoscape + fcose, lucide) bundles.
import '@fontsource-variable/inter';
import '@fontsource/jetbrains-mono/400.css';
import './styles/tokens.css';
import './styles/base.css';
import cytoscape from 'cytoscape';
import fcose from 'cytoscape-fcose';
import { mountGraph } from './graph/graph';

cytoscape.use(fcose);

const app = document.querySelector<HTMLDivElement>('#app');
if (app) mountGraph(app);
