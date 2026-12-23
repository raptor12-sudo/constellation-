// Checks of the logic that decides what the user sees first. Vite compiles the modules, so no
// test runner is needed.
import assert from 'node:assert/strict';
import { createServer } from 'vite';

const vite = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom', logLevel: 'error', optimizeDeps: { noDiscovery: true } });
try {
  const { todos } = await vite.ssrLoadModule('/src/util/todo.ts');
  const { search } = await vite.ssrLoadModule('/src/views/palette.ts');
  const { state } = await vite.ssrLoadModule('/src/state.ts');

  const device = (id, more = {}) => ({ id, kind: 'host', role: null, name: id, hostname: null, status: 'online', ports: [], meta: {}, interfaces: [], services: [], notes: { approved: true }, ...more });
  const port = (n) => ({ port: n, proto: 'tcp' });
  const snap = (devices, maintenance = {}) => ({ devices, networks: [], maintenance, features: { auth: true } });
  let id = 0;
  const alert = (kind, severity, device_id, more = {}) => ({ id: ++id, key: `${kind}:${device_id}:443`, kind, severity, device_id, title: `${kind} ${device_id}`, detail: '', status: 'open', ...more });
  const ids = (s, a) => todos(s, a).map((t) => t.id);

  // A stopped service comes before weaknesses of the same severity.
  const risky = device('pc', { ports: [445, 139, 3389, 5900, 21, 6379].map(port) });
  const down = alert('service_down', 'warning', 'pi');
  assert.equal(ids(snap([risky, device('pi')]), [down])[0], `alert-${down.id}`);
  const dead = alert('critical_down', 'critical', 'pi');
  assert.equal(ids(snap([device('pc', { ports: [port(23), port(2375)] }), device('pi')]), [dead])[0], `alert-${dead.id}`);

  // One problem, one row; the worse severity wins.
  const soon = Date.now() / 1000 + 86400 / 2;
  const web = device('nas', { services: [{ port: 443, cert: { not_after: soon, self_signed: false } }] });
  const cert = alert('cert_expiry', 'critical', 'nas');
  let rows = todos(snap([web]), [cert]);
  assert.deepEqual(rows.map((t) => [t.id, t.severity]), [['cert-soon', 'critical']]);
  // Ignored or waiting for the end of a maintenance: not to be dealt with now.
  assert.deepEqual(ids(snap([web]), [{ ...cert, status: 'acked' }]), []);
  assert.deepEqual(ids(snap([web], { nas: 1 }), [cert]), []);
  // The same finding on another device stays, and a maintenance never hides security.
  rows = todos(snap([web, { ...web, id: 'nas2', name: 'nas2' }]), [{ ...cert, status: 'acked' }]);
  assert.deepEqual(rows.map((t) => t.devices), [['nas2']]);
  const spoof = alert('gateway_spoof', 'critical', 'nas');
  assert.deepEqual(ids(snap([device('nas')], { nas: 1 }), [spoof]), [`alert-${spoof.id}`]);

  // Search: the exact match is what Enter opens.
  state.snapshot = snap([
    device('caddy-server', { interfaces: [{ ip: '10.0.0.12', mac: 'AA:BB:CC:00:00:01' }], ports: [port(443)] }),
    device('caddy', { kind: 'container', status: 'running' }),
    device('gw', { interfaces: [{ ip: '10.0.0.1', mac: 'AA:BB:CC:00:00:02' }], ports: [port(4430)] }),
  ]);
  const labels = (q) => search(q, [], () => {}).map((x) => x.label);
  assert.equal(labels('caddy')[0], 'caddy');
  assert.equal(labels('10.0.0.1')[0], 'gw');
  assert.deepEqual(labels('aa-bb-cc-00-00-02'), ['gw']);
  assert.deepEqual(labels('443'), ['caddy-server']);
  console.log('frontend checks ok');
} finally {
  await vite.close();
}
