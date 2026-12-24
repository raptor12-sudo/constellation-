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

  // Map: what hangs from what, and what may be deduced from it.
  const { buildMap } = await vite.ssrLoadModule('/src/graph/links.ts');
  const mac = (n) => `aa:00:00:00:00:${n}`;
  const host = (id, n, more = {}) => device(id, { interfaces: [{ ip: `10.0.0.${n}`, mac: mac(n), network_id: 'subnet:10.0.0.0/24' }], last_seen: 100, ...more });
  const on = (n, more = {}) => ({ meta: { l2: { uplink_mac: mac(n).toUpperCase(), uplink_port: '3', ...more } } });
  const off = { status: 'offline' };
  const net = (devices, maintenance) => buildMap({ ...snap(devices, maintenance), settings: { intervals: { fast: 60 } }, scans: { last: { docker: { started: 100 } } } }, true);
  const states = (m) => Object.fromEntries([...m.nodes].map(([k, n]) => [k, n.state]));
  const gw = host('gw', 10, { role: 'gateway' });
  const sw = (more) => host('sw', 20, { category: 'switch', ...on(10), ...more });

  // The switch is broken; what answered until then is cut, what had left before is absent.
  let m = net([gw, sw(off), host('pc', 30, { ...on(20), ...off }), host('old', 40, { ...on(20), ...off, last_seen: 50 })]);
  assert.deepEqual(states(m), { gw: 'ok', sw: 'down', pc: 'cut', old: 'absent' });
  assert.equal(m.nodes.get('pc').label, 'coupé, sw en panne');
  // Silent, but it still carries traffic, or it stopped long before: nothing behind it is cut.
  m = net([gw, sw(off), host('pc', 30, { ...on(20), ...off }), host('ok', 50, on(20))]);
  assert.equal(m.nodes.get('pc').state, 'absent');
  assert.equal(net([gw, sw(off), host('pc', 30, { ...on(20), ...off, last_seen: 9000 })]).nodes.get('pc').state, 'absent');
  // Two levels down, the origin is named; a planned stop cuts nothing.
  const chain = [host('ap', 30, { category: 'ap', ...on(20), ...off }), host('tel', 40, { ...on(30, { wireless: true }), ...off })];
  assert.equal(net([gw, sw(off), ...chain]).nodes.get('tel').label, 'coupé, sw en panne');
  assert.deepEqual(states(net([gw, sw(off), host('pc', 30, { ...on(20), ...off })], { sw: 1 })), { gw: 'ok', sw: 'absent', pc: 'absent' });

  // A device the controller no longer lists keeps its last link, marked old.
  m = net([gw, sw(off), host('pc', 30, { ...on(20, { stale: true }), ...off })]);
  assert.equal(m.nodes.get('pc').state, 'cut');
  assert.equal(m.nodes.get('pc').link.old, true);
  m = net([gw, sw(), host('gone', 30, { ...on(20, { stale: true }), ...off })]);
  assert.equal(m.nodes.get('gone').state, 'absent');
  m = net([gw, sw(off), host('old', 40, { ...on(20, { stale: true }), ...off, last_seen: 50 })]);
  assert.equal(m.nodes.get('old').state, 'absent');

  // Without a controller: one zone under the gateway, and nothing is said to be cut.
  m = net([{ ...gw, ...off }, host('pc', 30, off), host('nas', 40, { category: 'nas', ...off })]);
  assert.deepEqual(states(m), { gw: 'down', pc: 'absent', nas: 'down' });
  assert.deepEqual(m.zones.map((z) => [z.parent, z.members.length]), [['gw', 2]]);
  // A switch plugged in somewhere unknown: supposed link, so never cut by the gateway.
  m = net([{ ...gw, ...off }, host('sw', 20, { category: 'switch', ...off }), host('pc', 30, on(20))]);
  assert.equal(m.nodes.get('sw').link.certain, false);
  assert.equal(m.nodes.get('sw').state, 'down');
  // Two switches that claim each other: every device is still drawn once.
  m = net([gw, host('a', 20, on(30)), host('b', 30, on(20))]);
  const drawn = (list) => list.flatMap((n) => [n.device.id, ...drawn(n.kids)]);
  assert.deepEqual([...drawn(m.roots), ...m.zones.flatMap((z) => drawn(z.members))].sort(), ['a', 'b', 'gw']);

  // Containers hang from the machine that runs them; a remote machine nobody knows is not replaced by this one.
  const box = (id, more = {}) => device(id, { kind: 'container', status: 'running', last_seen: 100, ...more });
  m = net([gw, host('pi', 20, { role: 'self' }), host('nas', 30, off), box('web'), box('far', { meta: { docker_host: { anchor: 'nas' } }, last_seen: 50 }), box('lost', { meta: { docker_host: { anchor: 'x' } } })]);
  assert.deepEqual(['web', 'far', 'lost'].map((x) => m.nodes.get(x).link?.parent), ['pi', 'nas', undefined]);
  assert.deepEqual(m.zones.find((z) => z.id === 'docker').members.map((n) => n.device.id), ['lost']);

  // Throughput: a client's own, else its port's; the gateway's is what crosses its WAN ports.
  const full = (devices) => buildMap({ ...snap(devices), settings: { intervals: { fast: 60 } }, scans: { last: { fast: { started: 1000 } } } }, true);
  const l2 = (d, more) => ({ ...d, meta: { l2: { ...d.meta.l2, ...more } } });
  const ports = [{ port: 3, down: 500, up: 50, poe: 7 }, { port: 4, down: 9, up: 9 }];
  const tree = (read_at) => [
    l2(gw, { read_at, ports: [{ port: 1, wan: true, down: 800, up: 80 }, { port: 2, down: 1, up: 1 }] }),
    l2(sw(), { read_at, ports }),
    host('cam', 30, on(20)),
    l2(host('pc', 40, on(20, { uplink_port: '4' })), { read_at, down: 70, up: 7 }),
  ];
  m = full(tree(1000));
  assert.deepEqual(['gw', 'cam', 'pc'].map((x) => m.nodes.get(x).rate?.down), [800, 500, 70]);
  assert.equal(m.nodes.get('cam').poe, 7);
  // Old figures are dated, not shown as current; two devices on a port have none of their own.
  m = full(tree(800));
  assert.deepEqual([...m.nodes.values()].map((n) => n.rate), [undefined, undefined, undefined, undefined]);
  assert.equal(m.nodes.get('pc').readAt, 800);
  m = full([...tree(1000), host('cam2', 50, on(20))]);
  assert.equal(m.nodes.get('cam').rate, undefined);

  // A NAS was on port 4, a camera took its place: the port and its power are the camera's.
  const { pluggedInto } = await vite.ssrLoadModule('/src/views/equipment.ts');
  const gone = l2(host('nas', 60, { category: 'nas', ...on(20, { stale: true }), ...off }), { read_at: 900 });
  m = full([...tree(1000), gone]);
  assert.deepEqual([m.nodes.get('cam').poe, m.nodes.get('cam').rate?.down, m.nodes.get('nas').readAt], [7, 500, 900]);
  const plugged = (link, kids) => pluggedInto({ port: 3, link }, kids).map((n) => n.device.id);
  assert.deepEqual(plugged(true, m.nodes.get('sw').kids), ['cam']);
  const left = full([gw, sw(), gone]).nodes.get('sw').kids;
  assert.deepEqual([plugged(false, left), plugged(true, left)], [[], ['nas']]);

  // Layout: every device is placed once and nothing overlaps, on both screens and sizes.
  const { boxTree, layout } = await vite.ssrLoadModule('/src/graph/layout.ts');
  const { byState, filtersOf, isWeak } = await vite.ssrLoadModule('/src/views/netmap.ts');
  const many = Array.from({ length: 60 }, (_, i) => host(`d${i}`, 100 + i, i % 3 ? on(20) : {}));
  for (const devices of [tree(1000), [gw, sw(), ...many], [{ ...gw, role: null }, ...many], [host('solo', 30)], []]) {
    for (const [narrow, large, open] of [[false, false, true], [false, true, false], [true, false, true], [true, true, false]]) {
      const net = full(devices);
      const root = boxTree(net, byState, () => open);
      layout(root, narrow, large);
      const all = [];
      const visit = (b) => (b.kind === 'root' || all.push(b), [...(b.open ? b.leaves : []), ...b.kids].forEach(visit));
      visit(root);
      if (open) assert.deepEqual(all.filter((b) => b.node).map((b) => b.id).sort(), devices.map((d) => d.id).sort());
      for (const [i, a] of all.entries()) {
        assert.ok([a.x, a.y].every(Number.isFinite) && a.x >= 0 && a.y >= 0 && a.x + a.w <= root.tw + 20 && a.y + a.h <= root.th + 0.5, `${a.id} out of the map`);
        for (const b of all.slice(i + 1)) assert.ok(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y, `${a.id} covers ${b.id}`);
      }
    }
  }

  // Filters: only what this network has.
  assert.deepEqual(filtersOf(net([gw, host('pc', 30)])).map((f) => f.id), []);
  m = net([gw, host('ap', 20, { category: 'ap', ...on(10) }), host('tel', 30, on(20, { wireless: true, ssid: 'Maison', signal: 30, vlan: 20 })), host('pc', 40, on(10, { vlan: 1 }))]);
  assert.deepEqual(filtersOf(m).map((f) => f.id), ['ssid:Maison', 'cable', 'vlan:1', 'vlan:20', 'weak']);
  assert.equal(isWeak(m.nodes.get('pc')), false);

  const { browserName } = await vite.ssrLoadModule('/src/views/account.ts');
  assert.equal(browserName('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0'), 'Edge sur Windows');
  assert.equal(browserName('Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1 (KHTML, like Gecko) Version/19.0 Mobile Safari/604.1'), 'Safari sur iPhone');
  assert.equal(browserName(''), '');
  const { checkNewPassword } = await vite.ssrLoadModule('/src/views/login.ts');
  assert.throws(() => checkNewPassword('trop-court', 'trop-court'), /12/);
  assert.throws(() => checkNewPassword('assez-long-ici', 'assez-long-la!'), /différents/);
  checkNewPassword('assez-long-ici', 'assez-long-ici');
  console.log('frontend checks ok');
} finally {
  await vite.close();
}
