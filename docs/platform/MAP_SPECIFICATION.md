# Network map: functional and visual specification

> Superseded for the current map (2026-12-23): it is now an HTML tree without fcose nor organic and
> topology views. See "Network map as a tree" in `DECISIONS.md`.

Status marks follow the [legend](README.md#status-legend-used-everywhere): ✅ implemented and
verified, 🟡 partial, 🔜 planned, 💡 proposal awaiting approval.

Baseline: version 0.2.0. Code: `frontend/src/graph/`
(`graph.ts`, `style.ts`, `layout.ts`, `effects.ts`, `icons.ts`), `frontend/src/views/map.ts`,
`frontend/src/util/groups.ts`.

## 1. Chosen profile

The user fixed four choices on 2026-12-12. This document turns each one into rules.

| Axis | Choice | What it means on the map |
|---|---|---|
| Style | **Technical** | A schematic, not an illustration. Exact addresses in a monospace font, explicit shapes per role, no decorative gradients or glow. Each mark answers "what is it, where is it plugged in, is it up". |
| Layout | **Automatic** | Positions are computed (force-directed, fcose). The user never has to place a node, but a node they move stays where they put it. |
| Level of detail | **Balanced** | By default: names and status; addresses on demand (hover, selection, zoom). Groups (Compose projects) are collapsed; you open what you want to see. |
| Priority | **Both** | Network infrastructure (subnets, gateway, hosts) and Docker (networks, projects, containers) carry equal weight. Neither is hidden by default, and both have their own filter. |

> Assumption to confirm: "both" is read as **network + Docker**, not "readability + performance".
> If it meant the latter, §9 (budgets) already sets the performance side.

## 2. What the map shows

The map is a graph in four layers. Each layer hangs from the previous one.

| Layer | Elements | Source | Status |
|---|---|---|---|
| L0 Infrastructure | IPv4 subnets (hubs), the gateway, the Constellation host | Fast scan (nmap `-sn`, ARP table), `netinfo` | ✅ |
| L1 Devices | Every host found on a subnet | Fast and deep scans | ✅ |
| L2 Docker | Docker networks (hubs), linked to the host by a dashed **trunk** | Docker scan (bollard) | ✅ |
| L3 Services | Compose projects (groups) and their containers | Docker scan, label `com.docker.compose.project` | ✅ |

An edge means "has an interface on". It never means traffic: Constellation does not measure flows.

## 3. Visual vocabulary

### 3.1 Nodes

| Element | Shape | Size | Colour (token) | Label | Status |
|---|---|---|---|---|---|
| Subnet | Circle, tinted fill | 58 | `--color-node-subnet` | CIDR on line 1, interface name on line 2 | ✅ |
| Docker network | Rounded square, tinted fill | 52 | `--color-node-docker` | Name, then CIDR | ✅ |
| Constellation host | Rounded hexagon | 52 | `--color-node-self` | Host name | ✅ |
| Gateway | Rounded diamond | 50 | `--color-node-gateway` | Name or IP | ✅ |
| Device | Circle, ring and icon coloured by category (computer, phone, NAS, IoT, printer…) | 40 | `--color-category-*` | Name, else hostname, else IP | ✅ |
| Container | Rounded square | 36 | `--color-node-container-from` | Container name | ✅ |
| Compose project, collapsed | Rounded square, **double ring** | 48 | Container colour | `project` / `running/total conteneurs` | ✅ |
| Compose project, expanded | Light dashed box around its containers | auto | Container colour (border) | `project · running/total` at the top | ✅ |

The icon inside a node is a Lucide icon in the node colour. Its meaning is listed in the legend
(bottom left, can be collapsed).

### 3.2 States

| State | Rendering | Status |
|---|---|---|
| Online / running | Solid ring | ✅ |
| Offline / stopped | Grey dashed ring, grey icon, opacity 0.75 | ✅ |
| Unhealthy (Docker healthcheck) | Red ring, 2.5 px | ✅ |
| Project partly running | Solid ring; the label shows `2/3`; the card shows an orange "2/3 actifs" badge | ✅ |
| Selected | Indigo outline (`--color-accent-default`) with an offset, halo | ✅ |
| Hovered or selected neighbourhood | The node, its neighbours and edges stay; everything else fades to 18 % | ✅ |
| New since the last snapshot | Halo pulses three times | ✅ |
| Docker risk (privileged, socket…) | Small red corner marker on the node | 🔜 |
| Seen for the first time today | "nouveau" marker until the next day | 🔜 |

### 3.3 Edges

| Edge | Rendering | Status |
|---|---|---|
| Interface on a network | Straight 1 px line, neutral grey | ✅ |
| Host → Docker network (trunk) | 1.5 px dashed line | ✅ |
| Inactive interface | Short dashes, opacity 0.6 | ✅ |
| Highlighted | Takes the device colour, shows the **IP** in a mono label, dashes move along it | ✅ |
| Collapsed group → network | One edge per network, IPs of all members in the label; solid while one member on it is up | ✅ |

### 3.4 Typography

- Names: sans-serif, 11.5 px, white outline so they stay readable over edges. ✅
- Addresses, CIDR, MAC, ports: monospace, always, on the map and in the cards. ✅
- Long labels: cut with an ellipsis at 120 px (devices) or wrapped at 170 px (hubs). ✅
- Below 7 px on screen a label is not drawn. ✅

## 4. Level of detail ("balanced")

The default view must stay readable with 100 nodes. Detail is added by zooming or by acting on a node.

| Zoom | What is shown | Status |
|---|---|---|
| < 0.5 (overview) | Hubs, gateway, host and project labels only; device labels hidden | 🔜 (today: labels disappear only under 7 px) |
| 0.5 – 1.3 (default) | All names; IP on hover and on highlighted edges | ✅ |
| > 1.3 (close up) | Name + primary IP under each device | 🔜 |

On demand, at any zoom level:

- Hover: tooltip with the name and the primary IP. On a project: "Double-clic pour détailler". ✅
- Selection: neighbourhood highlighted, IPs on its edges, details card opened. ✅
- Compose project: collapsed by default, expanded on demand (§5). ✅

## 5. Grouping

### 5.1 Compose projects ✅

- Key: label `com.docker.compose.project`. A project with **2 or more** containers becomes one node.
  A single-container project and a standalone container stay plain nodes.
- Grouping only affects display. The database still holds one device per container.
- Expand or collapse with:
  - a double click on the node;
  - "Détailler / Regrouper sur la carte" in the card;
  - the chevron in the table.
- Expanded projects are remembered in the browser and shared by the map and the table.
- Selecting a container of a collapsed project (from the table or search) selects the project.
- Clicking a container in the project card expands the project and selects that container.

### 5.2 Planned groupings

| Grouping | Rule | Status |
|---|---|---|
| Stopped containers | Folded into their project; a project with nothing running is drawn as offline | ✅ |
| Replicas of one service (`web-1`, `web-2`) | Shown as one node with "×N" inside an expanded project | 💡 |
| Unknown devices | More than 5 unknown devices on one subnet fold into "N appareils inconnus" | 💡 |
| "Expand all / collapse all" | Two buttons in the map controls | 🔜 |

## 6. Layout ("automatic")

- Algorithm: fcose (force-directed, Cytoscape extension). ✅
  - Hub ↔ hub edges are long (160), hub ↔ device edges short (72), trunks 140, so each subnet
    or Docker network forms its own cluster.
  - Repulsion grows with the number of nodes.
  - Expanded projects are compound nodes, laid out with their content.
- First load: full layout, then the view fits the graph. ✅
- New node: placed next to an already placed neighbour (inside its box for a container), then a
  short incremental layout runs. Nodes that are already placed move little. ✅
- Positions are saved in the browser after each layout and each drag; reloading the page keeps the map. ✅
- "Relancer la disposition" (`r`) forgets the positions and recomputes everything. ✅
- Pin a node so the layout never moves it again (lock icon in its card). 🔜

### 6.1 Topology view (Omada-inspired) ✅

A button in the map controls switches between the **organic** view (above) and the **topology**
view, remembered in the browser:

- Breadthfirst tree rooted at an **Internet** node, then the gateway (link labelled `WAN`), then
  the subnets.
- With an Omada controller (`OMADA_*`), each device hangs from its real uplink: switch port
  (`port 4`) or access point (SSID and signal, dotted link). Switches and APs hang from their
  own uplink.
- Without a controller: Internet → gateway → subnet → devices, and Docker under the host.
- Right-angle links; the port or SSID is written at the device end so siblings never overlap.
- Compose projects stay collapsed; positions are not saved (the tree is recomputed).
- The device card shows a **Connexion** section: role, model, Wi-Fi or cable, uplink and port,
  signal bars, RSSI, VLAN, client count, site.

## 7. Interactions

| Action | Effect | Status |
|---|---|---|
| Hover a node | Tooltip, neighbourhood highlighted | ✅ |
| Click a node | Selects it, opens its card | ✅ |
| Click a hub | Highlights the network and its members | ✅ |
| Double click a project | Expands or collapses it | ✅ |
| Drag a node | Moves it; the position is saved | ✅ |
| Click the background | Clears the selection | ✅ |
| Wheel / pinch | Zoom (0.15 to 3) | ✅ |
| `/` | Focus the search field | ✅ |
| `f` | Fit the view | ✅ |
| `r` | Recompute the layout | ✅ |
| `Esc` | Close the card, clear the search | ✅ |
| Right click | Context menu: deep scan, expand, copy IP | 🔜 |

## 8. Filters, search and card

- Type filter (Tout / Hôtes / Conteneurs), "show offline", one network: hidden nodes leave the graph. ✅
- Search (name, hostname, IP, MAC, vendor, image, OS, project): non-matching nodes are dimmed,
  not hidden, so the context stays visible. ✅ A collapsed project matches if one of its containers matches. ✅
- Details card:
  - **Host**: interfaces, open ports, system, history, "Scan approfondi" and "Oublier" actions. ✅
  - **Container**: the same, plus image, platform, health, project (link to the project card),
    published ports, Docker analysis (user, limits, mounts, risks). ✅
  - **Project**: status, networks, published ports, images, risks merged with a count, list of
    containers (clickable), Expand / Collapse button. ✅

## 9. Live updates and budgets

- The map follows the SSE snapshot. A changed node is updated in place; the layout only runs
  when nodes appear. ✅
- The graph library (~500 kB) is loaded after the first paint. ✅
- Budgets (to verify on a Raspberry Pi 5, not measured yet):

| Measure | Target |
|---|---|
| Nodes drawn smoothly | 300 |
| Incremental update | < 50 ms |
| Full layout, 300 nodes | < 1.5 s |

## 10. Accessibility and mobile

- The canvas is not keyboard-navigable; the **Tableau** view is the accessible equivalent (same
  filters, same groups, chevron with `aria-expanded`). ✅
- `prefers-reduced-motion` disables pulses, moving dashes and layout animation. ✅
- Mobile (< 768 px): the card opens as a bottom sheet and the legend starts collapsed. ✅
- Light and dark themes; the map rereads the colours when the theme changes. ✅

## 11. Open questions

1. Should the 💡 replica grouping ("web ×3") be built inside expanded projects?
2. Should unknown devices be folded per subnet (§5.2)?
3. Which of the 🔜 items comes first: semantic zoom (§4), risk marker (§3.2), node pinning (§6),
   or the context menu (§7)?
