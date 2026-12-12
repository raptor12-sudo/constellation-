# SPEC — Constellation : tableau de bord de découverte réseau auto-hébergé

> Fichier destiné à **Claude Code**. Lis-le en entier avant d'écrire la moindre ligne.
> Travaille **phase par phase** (section 12) et ne passe à la phase suivante que lorsque
> les critères d'acceptation de la phase en cours sont remplis. À la fin de chaque phase,
> résume ce qui a été fait et ce qui reste, puis attends mon feu vert.
>
> Langue : interface en **français**, code, identifiants et commentaires en **anglais**.

---

## 1. Objectif

Constellation scanne un **hôte Docker** et un ou plusieurs **sous-réseaux locaux**.
Il affiche tout ce qu'il trouve dans une interface web interactive, propre et belle, qui se met à jour seule.

Il doit détecter, pour chaque équipement :
- les **conteneurs** et les **hôtes** physiques ou virtuels ;
- les **adresses IP** et **MAC**, avec **plusieurs IP et MAC par conteneur**, et **chaque interface réseau traitée séparément** ;
- les **ports ouverts** (service, produit, version) ;
- les **noms de réseau** (sous-réseau CIDR ou réseau Docker) ;
- l'**OS de base** (empreinte nmap pour les hôtes ; image, OS et architecture pour les conteneurs) ;
- le fabricant (OUI de la MAC), le nom d'hôte et le statut en ligne ou hors ligne.

L'écran principal comprend une **carte réseau vivante**, une **vue tableau** et un **panneau de journal**.
Tout doit fonctionner aussi bien sur ordinateur que sur mobile.

**Contraintes structurantes :**
- **Légèreté.** Le backend est en **Rust** et distribué en **un seul binaire** qui embarque le frontend. L'image Docker doit faire **moins de 60 Mo** et la RAM au repos doit rester **sous 30 Mo**. La cible est un **Raspberry Pi 5 (arm64)** et un PC x86_64.
- **Esthétique.** La carte doit être nettement plus belle qu'un graphe « force layout » par défaut (voir section 9). Le design est conçu d'abord dans **OpenPencil** (section 10), puis implémenté fidèlement.
- **Auto-hébergé, sans dépendance cloud**, et déployable avec un seul `docker compose up -d`.

**Hors périmètre (v1) :** capture ou analyse de trafic (pcap, NetFlow), multi-utilisateur avec rôles, IPv6 complet (on affiche simplement l'IPv6 si Docker la fournit), SNMP et LLDP.

---

## 2. Stack technique (versions vérifiées le 12/12/2026)

Avant d'utiliser une API, **vérifie la documentation actuelle** sur docs.rs, crates.io ou npm. N'invente pas de signature de mémoire. Si une version a bougé, prends la dernière version stable compatible et note-le dans `DECISIONS.md`.

### Backend (Rust, édition 2024, toolchain stable)
| Crate | Version | Rôle |
|---|---|---|
| `tokio` | 1.54 | runtime async (features `rt-multi-thread`, `macros`, `process`, `time`, `sync`, `signal`) |
| `axum` | 0.8 | HTTP, routes, SSE (`axum::response::sse`) |
| `tower-http` | 0.7 | compression, trace, CORS (dev uniquement), timeout |
| `bollard` | 0.22 | API Docker par socket Unix |
| `rusqlite` | 0.44 | SQLite (feature `bundled`), accès via `tokio::task::spawn_blocking` ou un thread dédié |
| `quick-xml` | 0.42 | parsing de la sortie XML de nmap (`-oX -`) |
| `rust-embed` | 8 | embarquer `frontend/dist` dans le binaire |
| `serde` / `serde_json` | 1.0 | sérialisation |
| `ipnet` | 2.12 | CIDR, appartenance d'une IP à un sous-réseau |
| `tracing` + `tracing-subscriber` | 0.1 / 0.3 | logs structurés |
| `hmac` + `sha2` + `subtle` + `base64` + `rand` | dernières | jetons de session signés, comparaison à temps constant |
| `argon2` | 0.6 | (optionnel) hash du mot de passe si `AUTH_PASSWORD_HASH` est fourni |
| `thiserror` / `anyhow` | dernières | erreurs |

**À éviter** (poids ou complexité inutiles) : ORM, `sqlx`, `tokio-cron-scheduler` (de simples `tokio::time` suffisent), `jsonwebtoken` (un jeton HMAC maison de 40 lignes suffit et évite le choix de backend crypto), ainsi que tout framework frontend lourd.

### Outils système (dans l'image)
- **nmap**, pour la découverte ARP/ICMP, les ports, l'empreinte OS et `-sV`. On l'appelle comme un sous-processus avec `-oX -` et on parse le XML. On n'écrit pas de scanner ARP maison en v1.
- `iproute2` (`ip -j addr`, `ip -j route`) pour détecter les interfaces, les sous-réseaux et la passerelle par défaut.

### Frontend (léger, sans React)
| Paquet npm | Version | Rôle |
|---|---|---|
| `vite` | 8 | build |
| `typescript` | dernière | typage |
| `cytoscape` | 3.35 | rendu du graphe |
| `cytoscape-fcose` | 2.2 | layout force-directed de qualité |
| `lucide` | 1.x | icônes (les `IconNode` sont convertis en SVG data-URI pour les nœuds Cytoscape) |
| `@fontsource-variable/inter`, `@fontsource/jetbrains-mono` | 5.x | polices auto-hébergées, aucun appel à Google Fonts |

Pour Cytoscape, j'ai vérifié dans les sources de la 3.35.1 que ces propriétés de style existent : `underlay-color/-padding/-opacity/-shape/-fill`, `outline-width/-color/-offset/-opacity/-style`, `background-fill` (`solid | linear-gradient | radial-gradient`), `background-gradient-stop-colors/-positions/-direction`, `line-fill`, `line-gradient-stop-colors/-positions`, `text-outline-*`, `text-background-*`, `min-zoomed-font-size` et `ghost`. Utilise-les.

---

## 3. Architecture

```
┌──────────────────────── binaire `constellation` (Rust) ────────────────────────┐
│  axum HTTP :8080                                                               │
│   ├─ /api/*            REST JSON (auth optionnelle)                            │
│   ├─ /api/events       SSE : state | log | scan                                │
│   └─ /*                frontend embarqué (rust-embed), fallback SPA            │
│                                                                                │
│  Scheduler (tokio) ── déclenche ──► ScanRunner ──► scanners/*                  │
│                                       │   ├─ fast   : nmap -sn (ARP/ICMP)      │
│                                       │   ├─ deep   : nmap ports + OS + -sV    │
│                                       │   ├─ docker : bollard (inspect)        │
│                                       │   └─ demo   : données simulées         │
│                                       ▼                                        │
│                               ingest (store.rs) ──► SQLite (/data)             │
│                                       │                                        │
│                               EventBus (tokio::broadcast) ──► SSE clients      │
└────────────────────────────────────────────────────────────────────────────────┘
```

Arborescence attendue :
```
constellation/
├── SPEC.md  DECISIONS.md  README.md  CLAUDE.md
├── design/                    # fichiers OpenPencil + tokens exportés
│   ├── constellation.(op|fig)
│   ├── tokens.json
│   └── exports/*.png          # captures de référence des maquettes
├── backend/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs  config.rs  error.rs
│       ├── api/{mod,auth,state,scans,settings,logs,events}.rs
│       ├── scan/{mod,runner,scheduler,nmap,nmap_xml,docker,netinfo,demo}.rs
│       ├── store/{mod,schema,ingest,query}.rs
│       ├── auth.rs  events.rs  classify.rs
│       └── tests/fixtures/*.xml   # vraies sorties nmap anonymisées
├── frontend/
│   ├── index.html  vite.config.ts  package.json  tsconfig.json
│   └── src/
│       ├── main.ts  api.ts  sse.ts  state.ts  router.ts
│       ├── graph/{graph.ts,style.ts,icons.ts,layout.ts,effects.ts}
│       ├── views/{table.ts,logs.ts,details.ts,settings.ts,login.ts}
│       └── styles/{tokens.css,base.css,layout.css,components.css}
├── Dockerfile  docker-compose.yml  .dockerignore
└── .github/workflows/ci.yml   # build multi-arch amd64 + arm64
```

**Les scanners ne touchent jamais la base.** Ils renvoient des structures normalisées (`FastResult`, `DeepResult`, `DockerResult`), et seul `store::ingest` les persiste. C'est ce qui permet au mode démo et aux tests de réutiliser exactement le même pipeline.

---

## 4. Modèle de données (SQLite, mode WAL)

```sql
CREATE TABLE devices (
  id            TEXT PRIMARY KEY,   -- 'self' | 'mac:aa:bb:..' | 'ip:10.0.0.5' | 'ctr:<container_name>'
  kind          TEXT NOT NULL,      -- 'host' | 'container'
  role          TEXT,               -- 'self' (machine qui scanne / hôte Docker) | 'gateway' | NULL
  category      TEXT,               -- classify.rs : router, ap, nas, printer, phone, computer, iot, server, camera, tv, unknown
  name          TEXT,               -- meilleur nom affichable
  hostname      TEXT,
  vendor        TEXT,
  os            TEXT,  os_family TEXT,  os_accuracy INTEGER,
  image         TEXT,               -- conteneurs
  status        TEXT NOT NULL,      -- 'online'|'offline' (hôtes) ; 'running'|'exited'|'paused'|'restarting'|'created' (conteneurs)
  ports         TEXT NOT NULL DEFAULT '[]',  -- JSON [{port,proto,service,product,version}] (scan deep)
  meta          TEXT NOT NULL DEFAULT '{}',  -- JSON : docker info, compose project/service, published ports, health, labels…
  first_seen    INTEGER NOT NULL, last_seen INTEGER NOT NULL, deep_scanned INTEGER
);
CREATE TABLE interfaces (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  ip TEXT, ipv6 TEXT, mac TEXT, vendor TEXT,
  iface      TEXT,                  -- nom d'interface (eth0, wlan0) ou nom du réseau Docker
  gateway    TEXT,
  status     TEXT NOT NULL,         -- 'online' | 'offline'
  last_seen  INTEGER NOT NULL,
  UNIQUE(device_id, network_id, ip)
);
CREATE TABLE networks (
  id TEXT PRIMARY KEY,              -- 'subnet:10.10.20.0/24' | 'docker:proxy'
  kind TEXT NOT NULL,               -- 'subnet' | 'docker'
  name TEXT, cidr TEXT, driver TEXT, gateway TEXT,
  meta TEXT NOT NULL DEFAULT '{}', last_seen INTEGER NOT NULL
);
CREATE TABLE scans (id INTEGER PRIMARY KEY, type TEXT, trigger TEXT, status TEXT,
  started INTEGER, finished INTEGER, summary TEXT, error TEXT);
CREATE TABLE logs (id INTEGER PRIMARY KEY, ts INTEGER, level TEXT, source TEXT, message TEXT);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

Ajoute des migrations versionnées avec `PRAGMA user_version`. Garde au maximum 5 000 lignes dans `logs` et 500 dans `scans`.

### Règles d'identité et de fusion (critiques)
1. **Hôte avec MAC** : l'identifiant est `mac:<mac>`. Si un appareil `ip:<ip>` existe déjà avec la même IP, il faut le **fusionner** : récupérer son `os`, ses `ports` et `first_seen`, puis le supprimer.
2. **Hôte sans MAC** (sous-réseau routé, l'ARP ne traverse pas le routeur) : l'identifiant est `ip:<ip>`.
3. **Conteneur** : l'identifiant est `ctr:<nom>`, et **pas** l'ID Docker, pour garder l'historique quand on recrée avec `compose down/up`.
4. **La machine qui scanne** a l'identifiant `self`. Elle porte les interfaces LAN (lues avec `ip -j addr`) et, si le socket Docker est accessible, `meta.docker` (lu avec `docker info`). C'est le **pont** entre le LAN et les réseaux Docker sur la carte.
5. **Une ligne `interfaces` par (appareil, réseau, IP)**. Un conteneur branché sur 3 réseaux a donc 3 interfaces, chacune avec son IP et sa MAC.
6. **Déduplication** : si nmap trouve une IP ou une MAC qui appartient à une interface de conteneur connue (sous-réseau Docker inclus dans `SCAN_SUBNETS`), on l'ignore côté hôtes. Le scan Docker fait foi pour les conteneurs.
7. **Scan fast** : les interfaces des sous-réseaux scannés qui n'ont pas été vues passent `offline`. Celles d'un même appareil et d'un même réseau dont l'IP n'a pas été vue alors que l'appareil a été vu sous une autre IP sont supprimées (changement de bail DHCP). Les interfaces `offline` depuis plus de `STALE_DAYS` jours (7 par défaut) sont purgées, et les hôtes sans interface aussi.
8. **Scan Docker** : il fait foi. À chaque passage, on remplace toutes les interfaces de chaque conteneur, et on supprime les conteneurs et réseaux Docker qui ont disparu.
9. **Passerelle** : l'IP de `ip -j route show default` donne `role='gateway'` à l'appareil qui la porte.
10. Le statut d'un hôte vaut `online` si au moins une de ses interfaces est `online`.

### `classify.rs` : catégorie d'appareil (pour l'icône et la teinte)
Heuristique ordonnée, à couvrir par des tests unitaires :
- d'abord le rôle (`gateway` → `router`) ;
- ensuite les ports : 9100, 631 ou 515 → `printer` ; 554 → `camera` ; 8009 ou 1900 avec un fabricant TV → `tv` ; 5000/5001 avec Synology ou QNAP → `nas` ; 22 + 80 + 443 avec un OS Linux → `server` ;
- ensuite le fabricant (OUI) : Ubiquiti, TP-Link, Omada, MikroTik → `ap`/`router` ; Raspberry Pi → `server` ; Espressif, Tuya, Shelly → `iot` ; Apple, Samsung, Xiaomi, Huawei → `phone` (sauf si l'OS dit macOS) ;
- enfin l'OS : Windows → `computer`, Android ou iOS → `phone`.
- Par défaut : `unknown`.

---

## 5. Scanners

### 5.1 Détection réseau (`netinfo.rs`)
- `ip -j -4 addr show` donne la liste des interfaces `UP`. On exclut par préfixe (`EXCLUDE_IFACES`, par défaut `lo,docker,br-,veth,virbr,tailscale,wt,wg,zt`).
- Les sous-réseaux sont auto-détectés si `SCAN_SUBNETS` est vide. Un réseau plus large que `/MIN_AUTO_PREFIX` (22 par défaut) est **réduit au /24 qui contient l'IP de l'hôte**, avec un avertissement dans le journal.
- `ip -j route show default` donne la passerelle.
- Le conteneur tourne en `network_mode: host`, donc il voit les interfaces de l'hôte.

### 5.2 Scan fast : découverte (intervalle par défaut 5 min)
```
nmap -sn -T4 --max-retries 1 -oX - <subnet1> <subnet2> …
```
En root avec `NET_RAW`, nmap fait de l'ARP sur le LAN local et remonte la MAC et le fabricant. Sur les sous-réseaux routés, il bascule sur ICMP et TCP, sans MAC. La résolution DNS inverse est faite par nmap pour obtenir le `hostname`.

### 5.3 Scan deep : ports, services et OS (intervalle par défaut 60 min)
```
nmap -sS -sV --version-light -O --osscan-guess --top-ports $DEEPSCAN_TOP_PORTS \
     -T4 --max-retries 2 --host-timeout 120s -oX - <ips…>
```
- Les cibles sont les IP `online` des hôtes, plus celles des conteneurs si `DEEPSCAN_CONTAINERS=true`.
- On scanne par **lots de 16 IP**. Chaque lot est ingéré dès qu'il est terminé, pour que l'interface se remplisse progressivement.
- Si le processus n'est pas root, on passe en `-sT` sans `-O`, et on le note dans le journal.
- `DEEPSCAN_ARGS` permet de surcharger les arguments.
- Le parsing XML lit `host/status@state`, `address@addrtype=ipv4|mac` (+`@vendor`), `hostnames/hostname@name`, `ports/port` (seulement `state=open`, + `service@name/product/version`), `os/osmatch[0]@name/@accuracy` et `osclass@osfamily`. Prévois au moins **3 fixtures XML réelles** avec leurs tests : un scan `-sn` sur LAN, un scan deep root, et un scan non-root.

### 5.4 Scan Docker (intervalle par défaut 60 s, plus les événements)
Avec bollard :
- `info()` → nom de l'hôte, OS, noyau, nombre de CPU, mémoire, version du serveur.
- `list_networks()` → nom, driver, sous-réseau IPAM, passerelle, `internal`.
- `list_containers(all=true)` puis **`inspect_container`** pour chacun, pour récupérer `NetworkSettings.Networks.{name}.{IPAddress, MacAddress, Gateway, GlobalIPv6Address, Aliases}`, les `Ports` publiés, `State.{Status, Health}`, `Config.{Image, Labels}` (projet et service compose) et `HostConfig.NetworkMode`.
- `inspect_image` (mis en cache par ID d'image) → `Os`, `Architecture`, et le label `org.opencontainers.image.base.name` s'il existe.
- Conteneur en `network_mode=host` : une interface sur le réseau `docker:host`, avec l'IP principale de `self`.
- Conteneur sans aucun réseau : aucune interface. Sur la carte, il est relié directement à `self`.
- **Bonus** : s'abonner à `events()` (types container et network) pour relancer un scan Docker **avec un debounce de 2 s**. La carte réagit alors en direct à un `docker compose up`.
- Si le socket est absent, on écrit un journal `warn` une seule fois et le scan Docker est désactivé.

### 5.5 Runner et scheduler
- Les types de scan sont `fast`, `deep`, `docker` et `all` (qui enchaîne fast, puis docker, puis deep).
- Un **seul processus nmap à la fois** (mutex partagé). Un scan déjà en cours d'un type donné renvoie `409` côté API.
- Chaque scan crée une ligne `scans`, écrit des journaux de début, de fin et de résumé (« 3 nouveaux, 2 hors ligne, 41 ports »), et publie des événements `scan` et `state`.
- Au démarrage : scan fast et scan Docker immédiats, puis deep 60 s plus tard.
- Les intervalles et l'activation de chaque type sont modifiables **à chaud** via `PUT /api/settings`, sans redémarrage (`tokio::sync::Notify` pour réveiller la boucle).
- Un intervalle à 0 désactive le scan planifié. Le scan manuel reste toujours possible.
- **Arrêt propre** sur SIGTERM : on tue nmap s'il tourne et on ferme SQLite proprement.

### 5.6 Mode démo (`DEMO=true`)
Il génère un réseau réaliste, sans nmap ni Docker : un sous-réseau `10.10.20.0/24` avec une passerelle OPNsense, un switch Omada, un point d'accès, un NAS Synology, une imprimante, 3 téléphones, 2 PC, un Raspberry Pi et 2 ESP32. Côté Docker, il crée les réseaux `bridge`, `proxy` et `monitoring` avec environ 8 conteneurs (caddy, adguard, portainer, grafana, prometheus, node-exporter, homeassistant, omada-controller), dont **certains sont sur 2 ou 3 réseaux**.

À chaque scan simulé : quelques appareils changent d'état, un nouvel appareil apparaît de temps en temps, et le scan deep remplit les ports et les OS. Ce mode sert aux tests, aux captures d'écran et au développement du frontend.

---

## 6. API REST

Format JSON, préfixe `/api`. Toutes les routes exigent l'authentification si elle est activée, **sauf** `health`, `auth/config` et `auth/login`.

| Méthode | Route | Description |
|---|---|---|
| GET | `/api/health` | `{status, version, demo}` |
| GET | `/api/auth/config` | `{enabled}` |
| POST | `/api/auth/login` | `{username,password}` → `{token, expires_at}` |
| GET | `/api/auth/me` | `{username}` ou 401 |
| GET | `/api/state` | instantané complet : `{version, devices[] (avec interfaces[] imbriquées), networks[], stats, scans:{running[], last:{fast,deep,docker}}, settings}` |
| GET | `/api/devices/:id` | détail d'un appareil |
| DELETE | `/api/devices/:id` | oublier un appareil |
| POST | `/api/scans` | `{type: fast|deep|docker|all, targets?: [ip]}` → 202 `{scan_id}` ; 409 si déjà en cours |
| GET | `/api/scans?limit=50` | historique des scans |
| GET | `/api/logs?after_id=&limit=200&level=` | journal |
| GET / PUT | `/api/settings` | `{subnets[], intervals:{fast,deep,docker}, enabled:{…}, deep_top_ports, deep_containers}`. Validation : CIDR valide, **préfixe ≥ /16**, au maximum 16 sous-réseaux |
| GET | `/api/export?format=json|csv` | export de l'inventaire, une ligne par interface |
| GET | `/api/events?token=` | **SSE**, événements `state` (`{version}`), `log` (ligne), `scan` (`{id,type,status}`), plus un `ping` toutes les 15 s |

Le jeton passe en query string uniquement pour la SSE, car `EventSource` ne permet pas d'envoyer d'en-têtes. Partout ailleurs, on utilise `Authorization: Bearer`.

Le frontend recharge `/api/state` après un événement `state`, avec un **debounce de 400 ms**. Pas de diff côté serveur en v1 : l'état complet fait moins de 200 Ko pour 300 appareils, et la compression gzip ou br est activée.

---

## 7. Authentification (simple, optionnelle)

- Elle est **activée si et seulement si** `AUTH_PASSWORD` ou `AUTH_PASSWORD_HASH` (argon2) est défini. `AUTH_USERNAME` vaut `admin` par défaut.
- Le jeton a la forme `base64url(json{u,exp})` + `"."` + `base64url(HMAC-SHA256(secret, payload))`, avec une durée de vie `AUTH_TTL_SECONDS` (86 400 s par défaut).
- Le secret vient de `AUTH_SECRET`. S'il n'est pas défini, il est généré une fois et stocké dans `/data/.secret` (permissions 0600), pour que les sessions survivent aux redémarrages.
- Les comparaisons se font à temps constant (`subtle`).
- Limitation anti-brute-force : 5 échecs par IP et par minute, puis `429` pendant 60 s, et 500 ms de délai à chaque échec.
- Le frontend stocke le jeton dans `localStorage` (enveloppé dans un try/catch). Un 401 ramène à l'écran de connexion.
- Le README doit avertir que **sans mot de passe, l'interface est ouverte à tout le LAN**, puisque le conteneur est en `network_mode: host`. Le binaire écrit un log `warn` au démarrage si l'authentification est désactivée.

---

## 8. Frontend : fonctionnel

### Disposition sur ordinateur (≥ 1024 px)
```
┌ Header : logo · pastilles de stats · [Scanner ▾] · ⚙ · ⎋ ──────────────────────┐
├ Barre : [Carte | Tableau]   recherche   filtres (Hôtes · Conteneurs · Hors ligne)┤
│                                                         ┌── Panneau détails ──┐│
│              CARTE (Cytoscape)                          │ icône, nom, statut  ││
│   légende flottante en bas à gauche                     │ interfaces (IP/MAC) ││
│   contrôles flottants : ajuster, relancer layout, zoom  │ ports, OS, meta     ││
│                                                         │ [Scan deep] [Oublier]│
│                                                         └─────────────────────┘│
├ Journal (repliable, ~180 px, redimensionnable) ───────────────────────────────────┤
└──────────────────────────────────────────────────────────────────────────────────┘
```

### Disposition sur mobile (< 768 px)
- Header compact avec le logo, l'indicateur de scan en cours et le bouton de scan.
- **Barre d'onglets en bas** : Carte · Tableau · Journal · Réglages.
- Les détails s'ouvrent dans une **bottom sheet** que l'on fait glisser (demi-hauteur, puis plein écran).
- Les cibles tactiles font au moins 44 px. La carte se manipule au pincement et au glisser. Pas de survol sur mobile : un tap sélectionne et met le voisinage en évidence.
- Respecter `env(safe-area-inset-*)`.

### Vue tableau
- **Une ligne par interface**, colonnes : statut, nom, type, IP, MAC, fabricant ou image, réseau, ports (nombre + infobulle), OS, vu il y a.
- Tri sur toutes les colonnes (tri naturel des IP), recherche plein texte et filtres par type, statut et réseau.
- Un clic sur une ligne ouvre les détails de l'appareil et le centre sur la carte.
- Export CSV.
- Sur mobile, les lignes deviennent des cartes empilées.

### Journal
Flux en direct par SSE, avec un niveau en couleur (info, warn, error), la source (fast, deep, docker, auth, system), un filtre par niveau, un défilement automatique qui se met en pause quand on remonte, et un bouton « Effacer l'affichage ».

### Scans et réglages
- Bouton **Scanner** avec un menu : Découverte rapide, Docker, Approfondi, Tout. Un spinner et une barre de progression fine s'affichent sous le header pendant le scan.
- Depuis les détails d'un appareil : bouton « Scan approfondi de cet appareil » (`targets=[ip]`).
- Modale (ou onglet sur mobile) **Réglages** : liste des sous-réseaux à éditer (ajout ou suppression, validation CIDR en direct), intervalle de chaque scan en minutes avec interrupteur d'activation, top ports, option « scanner aussi les conteneurs ».
- Notifications toast pour : nouvel appareil détecté, scan terminé, erreurs.

---

## 9. Frontend : direction artistique de la carte (priorité haute)

Le but est d'obtenir un rendu **« constellation »** : élégant, lisible et vivant. Ce n'est pas un graphe de démo.

**Fond et ambiance (thème sombre par défaut, thème clair en option)**
- Fond `#0A0E1A`, avec deux grands dégradés radiaux très diffus (indigo en haut à gauche, sarcelle en bas à droite, opacité environ 0,08).
- Une **grille de points** subtile en CSS (`radial-gradient` répété, pas de 24 px, opacité 0,05), qui suit le pan et le zoom de Cytoscape via les événements `viewport`.
- Panneaux en « verre dépoli » : `backdrop-filter: blur(16px)`, fond `rgba(17,22,38,.72)`, bordure 1 px `rgba(255,255,255,.06)`, rayon 14 px, ombre douce.

**Palette sémantique (tokens issus d'OpenPencil, section 10)**
| Élément | Couleur | Forme du nœud |
|---|---|---|
| Sous-réseau (hub) | sarcelle `#2DD4BF` | cercle 64 px, anneau `outline` + halo `underlay` |
| Réseau Docker (hub) | bleu ciel `#38BDF8` | `round-rectangle` 56 px |
| `self` / hôte Docker | émeraude `#34D399` | `round-hexagon` 58 px |
| Passerelle | ambre `#FBBF24` | `round-diamond` 54 px |
| Hôte | une teinte par catégorie (indigo, violet, rose, cyan…) | cercle 40 px |
| Conteneur | violet ou fuchsia `#A78BFA → #E879F9` | `round-rectangle` 36 px |

**Nœuds**
- `background-fill: radial-gradient`, de la couleur claire au centre à la couleur sombre en bordure, avec une **icône Lucide blanche** au centre (`background-image` en SVG data-URI, `background-width: 52%`). L'icône dépend de la catégorie : router, wifi, hard-drive, printer, smartphone, monitor, cpu, server, camera, tv, container, network.
- **Halo** : `underlay-color` égal à la couleur du nœud, `underlay-padding` entre 6 et 10, `underlay-opacity` 0,18. Le halo est renforcé au survol ou à la sélection.
- **Statut** : en ligne, anneau `outline` fin de la couleur du nœud ; **hors ligne**, nœud désaturé (gris `#475569`), opacité 0,45 et anneau en pointillés (`outline-style: dashed` ou `border-style: dashed`).
- Conteneur arrêté : même traitement que hors ligne. Conteneur `unhealthy` : anneau rouge.
- **Étiquettes** sous le nœud, en Inter 11 px, couleur `#CBD5E1`, `text-outline` de la couleur du fond (2 px), `min-zoomed-font-size: 8`. Les hubs ont une étiquette plus grande, en gras, avec le CIDR en JetBrains Mono en dessous.

**Arêtes**
- Courbes fines (1,25 px) : `curve-style: bezier` (ou `unbundled-bezier` léger), `line-fill: linear-gradient` de la couleur du hub vers celle du nœud, opacité 0,35.
- Arêtes self → réseaux Docker : en pointillés, plus épaisses (2 px).
- L'**IP s'affiche sur l'arête** uniquement au survol ou à la sélection (`text-background` arrondi, police mono 10 px).
- **Effet de flux** : sur les arêtes du voisinage sélectionné, animer `line-dash-offset` avec `requestAnimationFrame`, uniquement sur les éléments en surbrillance, et seulement si `prefers-reduced-motion` n'est pas activé.

**Interactions**
- Survol ou sélection : le reste du graphe s'estompe (classe `faded`, opacité 0,12, transitions de 200 ms) et les voisins restent nets.
- Un **nouvel appareil** fait une **pulsation** (le halo grossit puis revient, 3 cycles) et déclenche un toast.
- Le layout `fcose` (`quality: 'proof'`) utilise des `idealEdgeLength` différents selon le type d'arête (hub–hub long, hub–feuille court) et une `nodeRepulsion` adaptée au nombre de nœuds. Au premier rendu : `randomize: true` + `animate`. Lors des mises à jour : on n'ajoute ou ne retire que ce qui a changé, et on relance un layout **incrémental** (`randomize: false`) seulement si des nœuds ont été ajoutés. Les positions sont mémorisées dans `localStorage`.
- Si un hub a plus de 40 feuilles, prévoir l'option de regrouper les feuilles hors ligne dans un nœud « +N hors ligne » qui se déplie au clic.
- **Légende** flottante et **mini-stats** (en ligne / total, conteneurs actifs, ports ouverts).
- Raccourcis clavier : `/` pour la recherche, `f` pour ajuster la vue, `r` pour relancer le layout, `Échap` pour désélectionner.

**Qualité visuelle exigée** : pas de chevauchement d'étiquettes au zoom par défaut sur le jeu de démo, un rendu net sur écran Retina, 60 fps au pan et au zoom avec 300 nœuds sur un Raspberry Pi 5 et Chromium.

---

## 10. Design d'abord dans OpenPencil (phase 1)

On utilise **OpenPencil**, l'outil de design vectoriel open source piloté par MCP, pour concevoir les maquettes **avant** le code du frontend.

**Avant de commencer :** lance `/mcp` et vérifie qu'un serveur MCP OpenPencil est connecté. S'il ne l'est pas, **arrête-toi et demande-moi** comment le connecter. Il existe deux projets qui portent ce nom :
- `open-pencil`, documenté sur openpencil.dev : `npm i -g @open-pencil/mcp`, puis `claude mcp add --scope user open-pencil -- openpencil-mcp`. Il nécessite l'application de bureau ouverte pour éditer en direct.
- `ZSeven-W/openpencil`, qui utilise des fichiers `.op` et un serveur MCP intégré installable en un clic depuis l'application.

Ne suppose pas lequel j'utilise : lis la liste des outils exposés par le serveur connecté et adapte-toi. N'installe rien sans mon accord.

**À produire dans `design/` :**
1. Une **page de tokens** : couleurs (thèmes sombre et clair), typographie (Inter, JetBrains Mono, échelle de tailles), rayons, espacements (base 4 px), ombres, flous, couleurs par catégorie d'appareil. Export dans `design/tokens.json`, puis génération de `frontend/src/styles/tokens.css` (variables CSS) **à partir de ce fichier**, sans recopier les valeurs à la main.
2. Des **maquettes desktop (1440×900)** : carte avec un nœud sélectionné et le panneau de détails ouvert ; vue tableau ; journal déplié ; modale de réglages ; écran de connexion.
3. Des **maquettes mobiles (390×844)** : onglet carte avec la bottom sheet à demi-hauteur ; tableau en cartes ; journal ; réglages.
4. Une **planche « nœuds et arêtes »** avec chaque type de nœud dans chaque état (en ligne, hors ligne, sélectionné, survolé, nouveau, unhealthy), les arêtes normales, Docker, en surbrillance et avec étiquette d'IP, ainsi que la légende.
5. Des exports PNG de chaque écran dans `design/exports/`. Ce sont les **références visuelles** pour vérifier l'implémentation.

Montre-moi les maquettes (captures) et **attends ma validation** avant de passer à la phase 3. Ensuite, toute divergence entre le code et la maquette doit être soit corrigée, soit justifiée dans `DECISIONS.md`.

---

## 11. Docker et déploiement

### Dockerfile (multi-stage, multi-arch amd64 et arm64)
1. **Étape `web`** : `node:22-alpine`, puis `npm ci && npm run build` vers `frontend/dist`.
2. **Étape `build`** : `rust:1-alpine` (musl) avec `musl-dev`, `cargo build --release` en profil `lto = "fat"`, `codegen-units = 1`, `strip = true`, `opt-level = "z"` (mesure aussi `3`, garde le meilleur compromis entre taille et vitesse et note-le dans `DECISIONS.md`). `rust-embed` inclut `frontend/dist`. Mets les dépendances en cache (cargo-chef ou équivalent).
3. **Étape `runtime`** : `alpine:3`, avec `apk add --no-cache nmap nmap-scripts iproute2 ca-certificates tini`. On n'installe **ni** Python **ni** Node. `ENTRYPOINT ["/sbin/tini","--","/usr/local/bin/constellation"]`. `HEALTHCHECK` sur `/api/health`.

L'utilisateur reste root dans le conteneur, car nmap a besoin des raw sockets pour ARP, `-sS` et `-O`. On compense par des capacités limitées (`cap_drop: ALL` puis `cap_add: NET_RAW, NET_ADMIN`), un `read_only: true` avec un volume `/data` et `no-new-privileges`. Documente aussi une variante non-root avec `setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap` et le mode `-sT` dégradé.

### docker-compose.yml
```yaml
services:
  constellation:
    image: ghcr.io/<moi>/constellation:latest
    build: .
    container_name: constellation
    network_mode: host
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_RAW, NET_ADMIN]
    security_opt: [no-new-privileges:true]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - constellation-data:/data
    environment:
      PORT: "8080"
      AUTH_USERNAME: admin
      AUTH_PASSWORD: ${CONSTELLATION_PASSWORD:?définir un mot de passe}
      SCAN_SUBNETS: ""            # vide = auto-détection ; ex. "10.10.20.0/24,10.10.40.0/24"
      FASTSCAN_INTERVAL: "300"
      DOCKERSCAN_INTERVAL: "60"
      DEEPSCAN_INTERVAL: "3600"
      TZ: Africa/Dakar
volumes:
  constellation-data:
```
Le socket Docker est monté en **lecture seule** : on n'appelle que des API d'inspection et d'événements. Le README doit expliquer qu'un accès au socket, même en `:ro`, reste un accès très privilégié, et proposer en alternative **docker-socket-proxy** (`CONTAINERS=1 NETWORKS=1 IMAGES=1 INFO=1 EVENTS=1`) via `DOCKER_HOST=tcp://…`.

### Variables d'environnement (toutes documentées dans le README)
`PORT`, `BIND_ADDR` (`0.0.0.0` par défaut), `DATA_DIR` (`/data`), `AUTH_USERNAME`, `AUTH_PASSWORD`, `AUTH_PASSWORD_HASH`, `AUTH_SECRET`, `AUTH_TTL_SECONDS`, `SCAN_SUBNETS`, `EXCLUDE_IFACES`, `MIN_AUTO_PREFIX`, `FASTSCAN_INTERVAL`, `DOCKERSCAN_INTERVAL`, `DEEPSCAN_INTERVAL`, `DEEPSCAN_TOP_PORTS` (200), `DEEPSCAN_CONTAINERS` (true), `DEEPSCAN_ARGS`, `DOCKER_HOST`, `STALE_DAYS` (7), `DEMO` (false), `LOG_LEVEL` (info).

Les variables d'environnement fournissent les **valeurs initiales**. Ensuite, les réglages enregistrés en base via l'interface ont priorité. Un bouton « Réinitialiser aux valeurs d'environnement » permet de revenir en arrière.

---

## 12. Plan de travail par phases

| Phase | Contenu | Critères d'acceptation |
|---|---|---|
| **0. Cadrage** | Lire cette spec, créer l'arborescence, `CLAUDE.md` (conventions, commandes), `DECISIONS.md`, vérifier les versions des crates et paquets npm | Arborescence créée, `cargo check` et `npm run build` passent sur un squelette |
| **1. Design** | Maquettes OpenPencil (section 10), `tokens.json` → `tokens.css` | Captures montrées, **validation de ma part** |
| **2. Backend cœur** | config, SQLite et migrations, `nmap_xml` + fixtures, netinfo, ingest avec les règles de fusion, mode démo, API REST, SSE, auth | `cargo test` vert (parsing XML, fusion MAC/IP, DHCP, dédup conteneurs, auth, classify) ; `DEMO=true` répond correctement sur `/api/state` |
| **3. Frontend** | Implémentation fidèle aux maquettes : carte, tableau, journal, détails, réglages, connexion, responsive | Comparaison visuelle avec `design/exports` en mode démo ; Lighthouse mobile ≥ 90 (performance et accessibilité) ; aucune erreur console |
| **4. Scans réels** | nmap fast et deep, bollard, événements Docker, scheduler à chaud, scans manuels et ciblés | Sur un vrai LAN et un vrai hôte Docker : un conteneur sur 2 réseaux donne 2 interfaces distinctes ; un appareil débranché passe hors ligne au scan suivant |
| **5. Packaging** | Dockerfile, compose, CI multi-arch, README FR complet (installation, sécurité, dépannage, captures) | Image < 60 Mo, RAM au repos < 30 Mo (`docker stats`), démarrage < 1 s, fonctionne sur arm64 |
| **6. Finitions** | Thème clair, regroupement des hors-ligne, raccourcis clavier, export, accessibilité (contraste AA, navigation clavier du tableau, `aria-live` pour les toasts) | Revue finale, checklist section 13 cochée |

---

## 13. Définition de « terminé »

- [ ] `docker compose up -d` donne une interface accessible sur `http://<hôte>:8080`, un premier scan en moins de 60 s et une carte peuplée.
- [ ] Les conteneurs, les hôtes, les IP, les MAC (plusieurs par conteneur, une interface par réseau), les ports, les noms de réseau et l'OS sont visibles dans la carte, le tableau et les détails.
- [ ] Mise à jour automatique (scheduler) et en direct (SSE), avec scan manuel global ou ciblé.
- [ ] Plusieurs sous-réseaux configurables depuis l'interface, sans redémarrage.
- [ ] Authentification activable par mot de passe, avec avertissement si elle est désactivée.
- [ ] Rendu conforme aux maquettes OpenPencil sur ordinateur **et** sur mobile.
- [ ] Tests unitaires et d'intégration verts (le mode démo sert de base au test d'intégration HTTP).
- [ ] Aucun secret dans le dépôt, et `cargo clippy -- -D warnings` + `cargo fmt --check` propres.
- [ ] README en français avec captures d'écran (mode démo) et une section « Sécurité » honnête.

## 14. Règles pour Claude Code

- Petits commits atomiques avec des messages clairs. Pas de push sans mon accord.
- Pas de `unwrap()` ni d'`expect()` dans le code applicatif hors initialisation : on utilise `thiserror` et `anyhow`.
- Aucun appel réseau sortant au runtime (pas de CDN, pas de télémétrie).
- Un sous-processus nmap reçoit **des arguments sous forme de tableau**, jamais une chaîne passée à un shell. Les CIDR et les IP sont validés avec `ipnet` et `std::net` avant d'être passés à nmap, pour éviter toute injection.
- Si une information manque ou si un choix structurant se présente, demande-moi plutôt que de deviner, et note la décision dans `DECISIONS.md`.
