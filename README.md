# 🌌 Constellation — la carte vivante de votre réseau

**Constellation** est un tableau de bord **auto-hébergé** qui découvre tout ce qui vit sur votre
réseau local (ordinateurs, téléphones, imprimantes, objets connectés, NAS, conteneurs Docker) et
le dessine sur une **carte interactive mise à jour en direct**.

Un seul petit programme (≈ 5 Mo), une base SQLite, aucune dépendance au cloud : il tourne
tranquillement sur un **Raspberry Pi**.

> 📖 Envie de comprendre ce qui se passe sur le réseau, étape par étape ?
> Lisez [**Constellation, expliqué simplement**](docs/FONCTIONNALITES.md).

> 🚧 **Projet en cours de développement** (version `0.1.0`). La découverte réseau, la carte, le
> tableau, le journal, les réglages et les mises à jour fonctionnent. Le scanner Docker réel et
> l'image Docker arrivent dans les prochaines versions.

---

## 🚀 Ce que fait Constellation

- 🔎 **Découvre les appareils** de vos sous-réseaux (ping + ARP), sans configuration.
- 🧠 **Les identifie** et récupère pour chacun :
  - l'adresse **IP** et l'adresse **MAC** ;
  - le **fabricant** (déduit de la MAC) ;
  - le **nom d'hôte** (DNS inverse) ;
  - les **ports ouverts**, les **services** et leurs **versions** ;
  - le **système d'exploitation** probable ;
  - toutes ses **interfaces** si l'appareil est présent sur plusieurs réseaux.
- 🏷️ **Les classe** automatiquement : passerelle, NAS, imprimante, caméra, TV, serveur,
  téléphone, objet connecté…
- 🐳 **Docker** : conteneurs, réseaux Docker et adresses internes (via le socket Docker), avec
  une analyse de sécurité ; les conteneurs d'un même projet compose sont regroupés en un nœud.
- 📶 **Omada** *(facultatif)* : avec un contrôleur TP-Link Omada, chaque appareil sait sur quel
  switch et quel port il est branché, ou sur quel point d'accès, SSID et avec quel signal.
- 🗺️ **Les dessine** sur une carte en arbre (passerelle → switchs et ports → points d'accès →
  clients), où une panne et ce qu'elle coupe se voient d'un coup d'œil, et dans un **tableau**
  triable, filtrable et exportable en CSV ou JSON. Ce dont le branchement est inconnu est rangé
  à part, jamais deviné.
- ⚡ **Vit en direct** : nouvelle machine, appareil qui disparaît, scan qui progresse… tout
  arrive dans le navigateur sans recharger la page.
- 🏠 **Reste chez vous** : le programme ne fait aucun appel vers Internet, aucune télémétrie,
  aucune police chargée depuis un CDN. Seule la mise à jour automatique (un script séparé,
  désactivable) contacte GitHub.

---

## 🖼️ Captures

### 🖥️ Ordinateur

| Carte (thème clair) | Carte (thème sombre) |
|---|---|
| ![Carte, thème clair](design/exports/desktop-carte.png) | ![Carte, thème sombre](design/exports/desktop-carte-sombre.png) |

| Fiche d'un appareil | Inventaire |
|---|---|
| ![Fiche d'un appareil](design/exports/desktop-details.png) | ![Tableau des appareils](design/exports/desktop-tableau.png) |

| Lancer un scan | Journal |
|---|---|
| ![Menu Scanner](design/exports/desktop-scan.png) | ![Journal en direct](design/exports/desktop-journal.png) |

| Réglages |
|---|
| ![Réglages](design/exports/desktop-reglages.png) |

### 📱 Mobile

| Carte | Tableau | Fiche | Journal |
|---|---|---|---|
| ![Carte mobile](design/exports/mobile-carte.png) | ![Tableau mobile](design/exports/mobile-tableau.png) | ![Fiche mobile](design/exports/mobile-details.png) | ![Journal mobile](design/exports/mobile-journal.png) |

> Les captures sont faites en **mode démo** (`DEMO=true`) : un réseau simulé, conteneurs compris.

---

## 🍓 Installation sur Raspberry Pi

**Il vous faut** : un Raspberry Pi 3, 4 ou 5 sous **Raspberry Pi OS 64 bits**, branché au réseau,
et un terminal (écran-clavier ou SSH).

**1. Télécharger la dernière version**

```bash
curl -fsSLO https://github.com/raptor12-sudo/constellation-/releases/latest/download/constellation-pi-arm64.tar.gz
```

**2. Décompresser et installer**

```bash
tar xzf constellation-pi-arm64.tar.gz && cd constellation-pi-arm64 && sudo ./install.sh
```

**3. Ouvrir l'interface**

Le script se termine par un message du genre :

```
Constellation est lancé : http://192.168.1.50:8080
Identifiant : admin
Mot de passe : Xk3v9QmT2pLw8RzA4nYe
```

👉 **Notez le mot de passe** : il n'est affiché qu'une fois (il reste dans
`/etc/constellation.env`). Les premiers appareils apparaissent en quelques secondes, le scan
approfondi démarre une minute plus tard.

**Ce que fait `install.sh`** :

- installe `nmap` et `iproute2` s'ils manquent ;
- copie le programme dans `/usr/local/bin/constellation`, ainsi que la commande `constellation-update` ;
- crée le dossier de données `/var/lib/constellation` (accès root uniquement) ;
- génère `/etc/constellation.env` avec un **mot de passe aléatoire** ;
- installe et démarre le service **systemd** `constellation` (sandboxé, mémoire limitée à 256 Mo).

> 🐳 **Image Docker** : prévue pour une prochaine version (phase 5 du cahier des charges).
> En attendant, on installe avec le paquet ci-dessus (arm64), ou avec
> `constellation-linux-amd64.tar.gz` pour un PC Linux x86_64.

---

## 🔄 Mise à jour

Elle est **automatique** : chaque nuit vers 3 h 30, un minuteur systemd vérifie la dernière
release GitHub. S'il y a une nouvelle version, il télécharge le paquet, vérifie son empreinte
**SHA-256**, remplace le programme et redémarre le service. Si la nouvelle version ne répond
pas dans les 30 secondes, **l'ancienne est remise en place**. Réglages et historique sont
conservés.

Pour la lancer tout de suite :

```bash
sudo constellation-update
```

`--force` réinstalle même si vous êtes à jour. Pour arrêter la mise à jour automatique, mettez
`AUTO_UPDATE=false` dans `/etc/constellation.env`. Pour voir quand elle passera et ce qu'elle a
fait :

```bash
systemctl list-timers constellation-update.timer
```

```bash
journalctl -u constellation-update
```

Un Pi installé avant la 0.2.0 reçoit le minuteur à sa première mise à jour manuelle.

Avant de remplacer le programme, la mise à jour arrête le service et copie la base dans
`/var/lib/constellation/backups/previous.db`. Si la nouvelle version ne répond pas, l'ancien
programme et cette copie sont remis ensemble.

`sudo constellation-update --rollback` remet la version précédente.

> ⚠️ **Perte de données possible.** Si le format de la base a changé avec la mise à jour, l'ancienne
> version ne sait plus la lire : `--rollback` restaure alors la copie faite avant la mise à jour, et
> tout ce qui a été enregistré depuis n'y figure pas. La base récente est gardée dans `backups/`
> (`before-rollback-<date>-<n>.db`, les 2 dernières), sans être fusionnée. Une confirmation est demandée
> dans un terminal ; sans terminal, la commande continue sans attendre. Si le format n'a pas changé,
> la base actuelle est conservée et rien n'est perdu. S'il ne peut pas être lu (service tué en
> pleine écriture), l'ancienne version est d'abord essayée avec la base actuelle.

Après un retour en arrière, la mise à jour de nuit réinstalle la dernière version : mettez
`AUTO_UPDATE=false` pour rester sur l'ancienne.

La première mise à jour depuis la 0.15.0 ou une version antérieure est faite par l'ancien script,
sans copie de la base. Faites-la avant, à la main :

```bash
sudo systemctl stop constellation
sudo cp -a /var/lib/constellation /var/lib/constellation.avant-maj
sudo systemctl start constellation
```

**Depuis l'interface** (0.14.0 et suivantes) : Réglages → Mise à jour. On y recherche une
nouvelle version (github.com n'est contacté qu'à ce moment-là), on lit ses nouveautés, on
l'installe ou on revient à la précédente, et on active ou coupe la mise à jour de nuit. Le
serveur lance `constellation-update` dans une unité systemd séparée, qui survit à son
redémarrage. Cela demande un mot de passe (`AUTH_PASSWORD`) et le service systemd de
l'installeur ; en mode démo ou dans Docker, la page indique la commande à utiliser.

---

## 🐳 Docker

Une image pour **amd64** et **arm64** (Raspberry Pi 4 et 5) est publiée à chaque version :
`ghcr.io/raptor12-sudo/constellation`, avec les étiquettes `latest`, `0.15` et `0.15.0`. Elle
repose sur Alpine et contient nmap, tcpdump et le programme ; ni Python ni Node.

**1. Récupérer `docker-compose.yml`** (dans ce dépôt) dans un dossier, puis lancer :

```bash
CONSTELLATION_PASSWORD='un mot de passe' docker compose up -d
```

L'interface est sur `http://<machine>:8080` (utilisateur `admin`). Les données vont dans le
volume `constellation-data`. Les variables se changent dans la section `environment:` du
fichier ; vous pouvez aussi mettre `CONSTELLATION_PASSWORD=…` dans un fichier `.env` à côté.

**Mettre à jour** :

```bash
docker compose pull && docker compose up -d
```

La page Réglages → Mise à jour indique quand une version sort (bouton ou option
« Vérifier les nouvelles versions »), mais dans Docker c'est cette commande qui l'installe.

**Pourquoi ces réglages** :

- `network_mode: host` : la découverte ARP, mDNS / SSDP et la capture du trafic doivent voir le
  réseau local. Sur un réseau bridge, Constellation ne verrait que le réseau de Docker.
- Le conteneur tourne en root, car nmap a besoin des *raw sockets* (ARP, `-sS`, `-O`), mais avec
  deux capacités seulement (`NET_RAW`, `NET_ADMIN`), un système de fichiers en lecture seule
  (`read_only`, `/tmp` en mémoire) et `no-new-privileges`.
- **Le socket Docker** donne un accès très privilégié à la machine, même monté en `:ro` : ce
  `:ro` empêche de modifier le fichier, pas d'appeler l'API. Pour limiter Constellation à la
  lecture, passez par un *socket proxy*
  ([docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy)) :

```yaml
  socket-proxy:
    image: tecnativa/docker-socket-proxy
    environment: { CONTAINERS: 1, NETWORKS: 1, IMAGES: 1, INFO: 1, EVENTS: 1 }
    volumes: [/var/run/docker.sock:/var/run/docker.sock:ro]
    ports: ["127.0.0.1:2375:2375"]
```

  puis, dans Constellation, retirez le volume du socket et ajoutez
  `DOCKER_HOST: tcp://127.0.0.1:2375`.

**Sans root** (variante non testée) : une image dérivée donne les capacités au binaire
(`setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap`, idem pour `/usr/bin/tcpdump`), et le
service tourne avec `user: "1000:1000"`, `NMAP_PRIVILEGED: "1"`, un volume `/data` qui
appartient à cet utilisateur, et **sans** `no-new-privileges`, qui empêcherait justement ces
capacités de s'appliquer. Sans capacités, nmap passe en mode dégradé : scan TCP connect (`-sT`),
sans ARP ni détection d'OS.

**Construire l'image soi-même** (par exemple directement sur le Pi, compter une quinzaine de
minutes) :

```bash
docker compose build
```

---

## 🛠️ Commandes utiles

| Je veux… | Commande |
|---|---|
| voir si le service tourne | `systemctl status constellation` |
| suivre les logs en direct | `journalctl -u constellation -f` |
| redémarrer après un changement de config | `sudo systemctl restart constellation` |
| modifier la configuration | `sudo nano /etc/constellation.env` |
| désinstaller (en gardant les données) | `sudo ./uninstall.sh` |
| tout désinstaller | `sudo ./uninstall.sh --purge` |

---

## ⚙️ Variables d'environnement

Elles se placent dans `/etc/constellation.env` sur le Pi. Les intervalles et les sous-réseaux se
changent aussi **depuis l'interface** (roue dentée), sans redémarrer.

**Serveur**

- `PORT` : port de l'interface web *(défaut : `8080`)*
- `BIND_ADDR` : adresse d'écoute, IPv4 ou IPv6 sans crochets ; le contrôle de santé la suit *(défaut : `0.0.0.0`)*
- `DATA_DIR` : dossier de la base SQLite *(défaut : `/data` ; `/var/lib/constellation` sur le Pi)*
- `LOG_LEVEL` : verbosité des logs, par exemple `info` ou `debug`
- `DEMO` : `true` pour afficher un réseau simulé sans rien scanner *(défaut : `false`)*

**Authentification**

- `AUTH_USERNAME` : identifiant *(défaut : `admin`)*
- `AUTH_PASSWORD` : mot de passe en clair *(vide = authentification désactivée)*
- `AUTH_PASSWORD_HASH` : alternative, l'empreinte **argon2** du mot de passe
- `AUTH_SECRET` : clé de signature des jetons *(générée et rangée dans `DATA_DIR/.secret` si vide)*
- `AUTH_TTL_SECONDS` : durée de validité d'une session *(défaut : `86400`, soit 24 h)*

**Réseaux scannés**

- `SCAN_SUBNETS` : sous-réseaux à surveiller, par exemple `192.168.1.0/24,192.168.10.0/24`
  *(vide = détection automatique)*
- `EXCLUDE_IFACES` : préfixes d'interfaces ignorées
  *(défaut : `lo,docker,br-,veth,virbr,tailscale,wt,wg,zt`)*
- `MIN_AUTO_PREFIX` : un réseau détecté plus large que ce préfixe est réduit *(défaut : `22`, soit 1 024 adresses au plus)*

**Planification** (en secondes ; `0` = désactivé, sinon au moins 30 s)

- `FASTSCAN_INTERVAL` : découverte rapide *(défaut : `300`)*
- `DEEPSCAN_INTERVAL` : scan approfondi *(défaut : `3600`)*
- `DOCKERSCAN_INTERVAL` : scan Docker *(défaut : `60`)*

**Scan approfondi et Docker**

- `DEEPSCAN_TOP_PORTS` : nombre de ports testés par appareil *(défaut : `200`)*
- `DEEPSCAN_ARGS` : arguments nmap personnalisés (les options qui écrivent des fichiers et les
  scripts NSE sont refusées)
- `DEEPSCAN_CONTAINERS` : scanner aussi les conteneurs *(défaut : `true`)*
- `DOCKER_HOST` : socket Docker à utiliser *(défaut : `unix:///var/run/docker.sock`)*
- `DOCKER_HOST_NAME`, `DOCKER_HOST_PUBLIC_HOSTNAME` : nom affiché de cet hôte Docker et adresse
  utilisée dans les liens vers ses ports publiés *(défaut : nom donné par Docker, IP de la machine)*

**Plusieurs hôtes Docker** *(mêmes variables que dockpeek)* : chaque hôte distant n'a besoin que
de l'API Docker exposée en TCP, de préférence derrière un *socket proxy* en lecture seule
(`CONTAINERS=1`, `NETWORKS=1`, `IMAGES=1`, `INFO=1`, `PING=1`, `VERSION=1`).

- `DOCKER_HOST_N_URL` : adresse de l'hôte n° N (1 à 32), par exemple `tcp://192.168.1.100:2375`
- `DOCKER_HOST_N_NAME` : nom affiché *(défaut : nom donné par Docker)*
- `DOCKER_HOST_N_PUBLIC_HOSTNAME` : nom ou IP utilisé dans les liens *(défaut : l'adresse de l'URL)*

Si seuls des `DOCKER_HOST_N_URL` sont définis, le socket local n'est pas lu en plus. Les
conteneurs d'un hôte distant sont rattachés sur la carte à l'appareil qui a son adresse ; ils ne
sont pas analysés par nmap (leurs réseaux internes ne sont pas sur votre LAN).

**Ports en écoute** : à chaque scan rapide, Constellation lit les ports ouverts de sa machine
dans `/proc/net` et le programme de chacun (vue Tableau → Ports). En conteneur, il faut
`network_mode: host` pour voir les ports de l'hôte, et `pid: host` pour le nom des programmes ;
sans cela les ports s'affichent sans programme.

**Mises à jour d'images et actions** *(désactivées par défaut ; aussi réglables dans
Réglages → Fonctionnalités, ce qui prime sur ces variables)*

- `IMAGE_UPDATE_CHECK` : après chaque scan Docker, comparer l'image de chaque conteneur à son
  registre (Docker Hub, ghcr.io, lscr.io…) *(défaut : `false`)*. Seule une requête `HEAD` du
  manifeste est envoyée, au plus toutes les 6 h par image ; c'est le seul appel sortant de
  Constellation. Bouton « Vérifier les mises à jour » dans la vue Conteneurs.
- `DOCKER_ACTIONS` : boutons Démarrer, Arrêter, Redémarrer et Mettre à jour (téléchargement de
  l'image puis recréation du conteneur avec la même configuration ; l'ancien est remis en place
  en cas d'échec) *(défaut : `false`)*. Chaque action demande une confirmation et s'inscrit au
  journal. Les variables d'environnement du conteneur passent de l'ancien au nouveau en mémoire,
  sans être enregistrées ni affichées. Constellation refuse d'agir sur son propre conteneur. Le
  socket doit être accessible en écriture ; avec un socket proxy : `POST=1`, `IMAGES=1`.
- `TRAFFIC_CAPTURE` : capture passive du trafic avec tcpdump, affichée dans la section Trafic
  *(défaut : `false`)*. Seuls les en-têtes (IPv4, TCP/UDP) sont lus, avec une longueur de capture
  de 96 octets ; les statistiques restent en mémoire et disparaissent au redémarrage. tcpdump
  doit être installé (`apt install tcpdump`, fait par l'installeur). Sur un réseau commuté, la
  machine ne voit que son trafic, la diffusion et le multicast, sauf port miroir (SPAN) ou
  installation sur le routeur.
- `TRAFFIC_IFACE` : interface écoutée *(défaut : celle qui mène à la passerelle, sinon `any`)*
- `UPDATE_CHECK` : chercher une nouvelle version de Constellation une fois par jour sur
  github.com *(défaut : `false` ; le bouton de Réglages → Mise à jour marche sans)*
- `UPDATE_REPO` : dépôt GitHub des versions *(défaut : `raptor12-sudo/constellation-`)*
- `STALE_DAYS` : nombre de jours avant d'oublier un appareil disparu *(défaut : `7`)*
- `LAN_DISCOVERY` : interroger mDNS (Bonjour) et SSDP (UPnP) après chaque scan rapide, sur les
  interfaces des sous-réseaux autorisés uniquement *(défaut : `true`)*. Les réponses arrivent en
  UDP vers un port éphémère : un pare-feu local qui bloque l'UDP entrant les ignore. Dans un
  conteneur, il faut `network_mode: host` (le multicast ne traverse pas le réseau bridge).

**Contrôleur Omada** *(facultatif ; logiciel 5.1 ou plus, OC200, OC300)*

Créez dans le contrôleur un compte en **lecture seule** (rôle *Viewer*) réservé à Constellation.

- `OMADA_URL` : adresse du contrôleur, par exemple `https://192.168.1.10:8043`
- `OMADA_USERNAME`, `OMADA_PASSWORD` : le compte en lecture seule
- `OMADA_INSECURE_TLS` : accepter le certificat auto-signé du contrôleur *(défaut : `true`)*

Sans contrôleur, la carte reste utile : les appareils sont rangés par sous-réseau et par type, sans
deviner leur branchement.

**Mise à jour**

- `AUTO_UPDATE` : mise à jour automatique chaque nuit *(défaut : `true`)*
- `UPDATE_REPO` : dépôt GitHub des releases *(défaut : `raptor12-sudo/constellation-`)*

### 🏷️ Libellés des conteneurs

Ajoutez ces libellés à vos conteneurs pour régler leur affichage (vue **Tableau → Conteneurs**
et fiche du conteneur). Les noms `dockpeek.*` sont acceptés aussi, pour reprendre vos fichiers
compose tels quels.

```yaml
labels:
  - "constellation.link=https://grafana.maison.lan"   # le nom du conteneur devient un lien
  - "constellation.https=3001,8443"                    # ports à ouvrir en https
  - "constellation.ports=8080,9090"                    # ports à afficher en plus des ports publiés
  - "constellation.tags=supervision,prod"              # étiquettes (cliquables pour filtrer)
  - "constellation.port-range-grouping=false"          # ne pas regrouper les plages de ports
```

Les routes Traefik (`traefik.http.routers.*.rule` avec `Host(...)` et `PathPrefix(...)`) sont
lues automatiquement et affichées comme liens, en https si le routeur a du TLS ou l'entrée
`websecure`. Les autres libellés ne sont jamais lus ni enregistrés.

---

### 🔔 Notifications (ntfy, Gotify, webhook)

Réglages → Notifications envoie les alertes hors de l'interface. Rien ne part tant qu'aucun
canal n'est activé, et le mode démo n'envoie jamais rien.

- **ntfy** : serveur (`https://ntfy.sh` ou le vôtre), sujet, jeton facultatif. Sur ntfy.sh,
  quiconque connaît le sujet peut le lire : choisissez un nom difficile à deviner.
- **Gotify** : adresse du serveur et jeton d'une application.
- **Webhook** : un `POST` JSON vers l'adresse de votre choix, avec un jeton Bearer facultatif :

```json
{ "source": "constellation", "event": "alert", "severity": "critical",
  "title": "Critique : …", "message": "…", "text": "…", "content": "…",
  "link": "http://pi.local:8080", "alerts": [ { "id": 12, "kind": "risky_port", … } ] }
```

`event` vaut `alert`, `resolved`, `summary` (plusieurs alertes dans le même message) ou `test`.
`text` et `content` reprennent le titre et le message pour les services de discussion.

On choisit le niveau envoyé (critiques, attention et critiques, toutes) et, au besoin, un
message quand l'alerte se résout. Les alertes ouvertes à moins de 3 secondes d'intervalle
partent dans un seul message. Le bouton **Tester** envoie un message avec le formulaire tel
qu'il est, avant même d'enregistrer. Un envoi raté est noté au journal. Les jetons sont
enregistrés dans la base et ne sont jamais renvoyés par l'API.

---

**Maintenance** (page Alertes) : pendant 1, 4 ou 24 heures, les alertes d'un appareil ne sont plus
envoyées, ni dans le navigateur. Les alertes de sécurité (appareil inconnu, port sensible, conflit
d'IP, passerelle) partent toujours. À la fin, une alerte encore active est envoyée. Le début et la
fin sont dans le journal.

## 🔐 Authentification

Dès que `AUTH_PASSWORD` (ou `AUTH_PASSWORD_HASH`) est défini, toute l'API est protégée. Sans mot
de passe, l'interface affiche un bandeau d'avertissement permanent.

- On se connecte avec identifiant et mot de passe, et on reçoit un **jeton signé (HMAC-SHA256)** ;
- le jeton voyage dans l'en-tête `Authorization: Bearer <jeton>` ;
- **anti-force brute** : après 5 échecs en une minute, l'adresse IP est bloquée 60 s, et chaque
  échec ajoute un délai de 500 ms ;
- chaque connexion, réussie ou non, est écrite dans le journal.

**Points d'entrée publics** :

- `GET  /api/health` : état du service et version
- `GET  /api/auth/config` : l'authentification est-elle activée ?
- `POST /api/auth/login` : `{ "username", "password" }` → `{ "token", "expires_at" }`

> ⚠️ **N'exposez jamais Constellation directement sur Internet** : il connaît l'inventaire
> complet de votre réseau. Passez par un VPN (WireGuard, Tailscale, NetBird…) ou un reverse proxy
> HTTPS. Et ne scannez que des réseaux qui vous appartiennent.

---

## ⚙️ Comment ça marche

```
             ┌─────────────── Constellation (un seul binaire Rust) ───────────────┐
 navigateur  │                                                                    │
 ◄── SSE ────┤  API axum ◄── bus d'événements ◄── store::ingest ◄── scanners ─────┼──► nmap
 ──► REST ──►│     │                                   │                          │   (ping, ARP,
             │  interface web embarquée            SQLite                         │    ports, OS)
             └────────────────────────────────────────────────────────────────────┘
```

- 🦀 **Backend Rust** (tokio + axum). L'interface web est **compilée dans le binaire** : il n'y a
  rien d'autre à déployer.
- 📡 **Découverte rapide** : `nmap -sn` (ping + ARP) sur chaque sous-réseau, pour savoir qui est
  en ligne et avec quelle MAC.
- 🔬 **Scan approfondi** : `nmap -sS -sV -O` (ou `-sT -sV` sans les droits root), par lots de
  16 appareils, pour les ports, services, versions et le système.
- 🧱 **Les scanners ne touchent jamais la base** : ils renvoient un résultat, et seul
  `store::ingest` l'enregistre dans SQLite puis publie l'événement.
- 🛡️ **nmap est lancé avec un tableau d'arguments**, jamais via un shell, et chaque IP ou CIDR
  est validé avant de lui être transmis.
- ⏱️ **Planificateur** : un minuteur par type de scan, modifiable à chaud depuis les réglages.
- 🔴 **Temps réel** : un flux **SSE** (`/api/events`) pousse les changements d'état, les lignes
  du journal et la progression des scans.
- 🎨 **Frontend** : TypeScript sans framework, Vite, carte en HTML et SVG, icônes
  Lucide, polices auto-hébergées. Thème clair par défaut, thème sombre en un clic.

---

## 📂 Structure du projet

```
constellation/
├── backend/                 # Rust (edition 2024), un seul binaire
│   ├── src/
│   │   ├── api/             # routes axum : auth, state, scans, logs, settings, events
│   │   ├── scan/            # nmap, parseur XML, planificateur, mode démo, Docker
│   │   ├── store/           # schéma SQLite, ingestion, requêtes
│   │   ├── auth.rs          # jetons HMAC, argon2, anti-force brute
│   │   ├── classify.rs      # devine le type d'appareil
│   │   └── config.rs        # variables d'environnement
│   └── tests/               # tests d'intégration + fixtures XML nmap
├── frontend/                # Vite + TypeScript, sans framework
│   └── src/
│       ├── graph/           # modèle de liens de la carte, icônes
│       ├── views/           # barre du haut, tableau, fiche, journal, réglages…
│       ├── styles/          # tokens.css (généré), composants, mise en page
│       └── util/            # DOM, formats, thème
├── deploy/pi/               # install.sh, update.sh, uninstall.sh, service systemd
├── design/                  # tokens.json (source des couleurs) et captures
├── docs/                    # guide utilisateur détaillé
└── .github/workflows/       # CI et publication automatique
```

---

## 🧪 Développement

**Mode démo** (aucun scan réel, ni nmap ni Docker nécessaires) :

```bash
cd frontend && npm ci && npm run build
```

```bash
cd backend && DEMO=true DATA_DIR=./demo-data cargo run
```

Puis ouvrez http://localhost:8080.

**Interface avec rechargement à chaud** (le serveur Vite redirige `/api` vers le port 8080) :

```bash
cd frontend && npm run dev
```

→ http://localhost:5173

**Vérifications avant un commit** :

```bash
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

```bash
cd frontend && npm run typecheck
```

**Compiler pour le Raspberry Pi** depuis un PC (binaire statique arm64) :

```bash
cargo zigbuild --release --target aarch64-unknown-linux-musl
```

---

## 🚀 CI/CD et publication

Deux workflows GitHub Actions :

- **`ci.yml`**, sur chaque pull request et appelé par `release.yml` pour les pushs sur `main` :
  build du frontend, `cargo fmt`, `clippy`, les tests et l'image Docker.
- **`release.yml`**, à chaque push sur `main` : lance d'abord les vérifications de `ci.yml` (rien
  n'est publié si l'une d'elles échoue), puis lit la `version` de `backend/Cargo.toml`. Si la
  release `v<version>` n'existe pas encore, il compile l'interface, puis les binaires **arm64**
  et **x86_64** (statiques, musl), crée le tag et publie la release avec :
  - `constellation-pi-arm64.tar.gz`
  - `constellation-linux-amd64.tar.gz`
  - `SHA256SUMS`

👉 **Publier une version** : changer `version` dans `backend/Cargo.toml`, committer, pousser.
Les Pi la récupèrent ensuite avec `sudo constellation-update`.

---

## 📡 API

Toutes les routes sont sous `/api` et répondent en JSON. En dehors des routes publiques, elles
demandent l'en-tête `Authorization: Bearer <jeton>`.

- `GET    /api/state` : tout l'état (réseaux, appareils, interfaces, ports, derniers scans)
- `GET    /api/devices/{id}` : un appareil en détail
- `DELETE /api/devices/{id}` : oublier un appareil
- `PUT    /api/devices/{id}/notes` : notes, responsable, étiquettes, machine critique, validation
- `GET    /api/devices/{id}/events?limit=` : historique de l'appareil
- `POST   /api/devices/{id}/wake` : réveil (Wake-on-LAN)
- `GET    /api/devices/{id}/logs?tail=&follow=` : journaux d'un conteneur en direct (flux SSE,
  événements `line`, `error`, `end` ; rien n'est enregistré)
- `POST   /api/devices/approve` : valider tous les nouveaux appareils
- `POST   /api/devices/{id}/action` : `{ "action": "start" | "stop" | "restart" | "update" }`
  sur un conteneur (`DOCKER_ACTIONS=true` ; réponse 202, le résultat va au journal)
- `POST   /api/images/check` : vérifier maintenant les mises à jour d'images (`IMAGE_UPDATE_CHECK=true`)
- `POST   /api/scans` : lancer un scan, `{ "type": "fast" | "deep" | "docker" | "all", "targets"?: [...] }`
- `GET    /api/alerts?all=` : alertes en cours (`all=true` : avec l'historique)
- `POST   /api/alerts/{id}/ack` : ignorer une alerte (elle reste listée, et revient si elle s'aggrave) ;
  `?severity=` : gravité affichée, refus `409` si l'alerte est devenue plus grave
- `POST   /api/alerts/{id}/restore` : rétablir une alerte ignorée
- `PUT    /api/devices/{id}/maintenance` : `{ "hours": 1 | 4 | 24 }`, coupe l'envoi des alertes de cet
  appareil, sauf celles de sécurité ; `DELETE` : reprendre la surveillance
- `PUT    /api/networks/{id}/policy` : réseau critique, serveurs DHCP autorisés
- `GET    /api/scans` : historique des scans
- `GET    /api/monitoring?hours=` : disponibilité et latence par hôte (1 à 168 h)
- `GET    /api/traffic` : statistiques de la capture (protocoles, services, machines, flux,
  derniers paquets) ; `POST /api/traffic/reset` : les remettre à zéro
- `GET    /api/notifications`, `PUT /api/notifications` : canaux de notification (jetons masqués :
  `token_set` ; à l'envoi, `token` absent ou `null` garde le jeton, `""` l'efface)
- `POST   /api/notifications/test` : `{ "channel": "ntfy" | "gotify" | "webhook", "config": {…} }`
- `GET    /api/system/update` : version installée, dernière version connue, notes, tâche en cours
- `POST   /api/system/update/check` : chercher une nouvelle version sur github.com
- `POST   /api/system/update/apply` : `{ "kind": "update" | "rollback" }` (202, ou 409 avec la raison)
- `PUT    /api/system/update/auto` : `{ "enabled": true | false }`, mise à jour de nuit
- `GET    /api/logs?after_id=&limit=&level=` : le journal
- `GET    /api/settings`, `PUT /api/settings`, `POST /api/settings/reset` : les réglages
- `GET    /api/export?format=json|csv|ssh&user=` : export de l'inventaire (CSV pour GLPI / NetBox, `~/.ssh/config`)
- `GET    /api/events` : flux SSE (`state`, `log`, `scan`, `alert`, et `ping` toutes les 15 s). Il
  accepte `?token=`, car `EventSource` ne sait pas envoyer d'en-tête.

### Exemples

**Vérifier que le service répond**

```bash
curl http://localhost:8080/api/health
```

```json
{ "demo": false, "status": "ok", "version": "0.1.0" }
```

**Se connecter et garder le jeton**

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"votre-mot-de-passe"}' | jq -r .token)
```

**Lancer une découverte rapide**

```bash
curl -X POST http://localhost:8080/api/scans \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type":"fast"}'
```

**Scanner en profondeur deux appareils précis**

```bash
curl -X POST http://localhost:8080/api/scans \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type":"deep","targets":["192.168.1.20","192.168.1.42"]}'
```

**Exporter l'inventaire en CSV**

```bash
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/export?format=csv" -o inventaire.csv
```

**Suivre les événements en direct**

```bash
curl -N "http://localhost:8080/api/events?token=$TOKEN"
```

---

## 🌍 Adresses utiles

| Quoi | Adresse |
|---|---|
| Interface (Pi) | `http://<ip-du-pi>:8080` |
| Interface (dev, Vite) | http://localhost:5173 |
| Santé du service | `http://<ip-du-pi>:8080/api/health` |
| Dernière version | https://github.com/raptor12-sudo/constellation-/releases/latest |

---

## ✅ Fonctionnalités

- [x] Découverte rapide des appareils (ping + ARP) sur plusieurs sous-réseaux
- [x] Détection automatique des sous-réseaux locaux
- [x] Scan approfondi : ports, services, versions, système d'exploitation
- [x] Classification automatique (passerelle, NAS, imprimante, caméra, TV…)
- [x] Appareils à plusieurs interfaces
- [x] Carte en arbre, lisible sans zoom : en panne, coupé, absent, nouveau ; branches repliables
- [x] Tableau triable, filtrable, exportable en CSV / JSON
- [x] Fiche détaillée de chaque appareil
- [x] Temps réel par SSE, notification des nouveaux appareils
- [x] Journal en direct avec niveaux
- [x] Réglages et planification modifiables à chaud
- [x] Authentification avec protection anti-force brute
- [x] Thèmes clair et sombre, version mobile
- [x] Paquet Raspberry Pi, service systemd, mise à jour en une commande
- [x] Releases automatiques arm64 et x86_64 avec empreintes SHA-256
- [x] Scanner Docker réel (conteneurs, réseaux, IP par réseau) et analyse de sécurité
- [x] Conteneurs regroupés par projet compose, détaillables à la demande
- [x] Branchements par switch et port (passerelle → switchs → points d'accès → clients)
- [x] Connecteur Omada : port du switch, point d'accès, SSID, signal, VLAN
- [x] Mise à jour automatique chaque nuit avec retour arrière
- [x] Notes, responsable, étiquettes, machines critiques
- [x] Historique par appareil (apparitions, changements d'IP, ports ouverts ou fermés)
- [x] Nouveaux appareils à valider, réveil Wake-on-LAN, raccourcis (interface web, SSH)
- [x] Export `~/.ssh/config`
- [x] Centre d'alertes : machine critique injoignable, service arrêté, port sensible, appareil inconnu sur réseau critique, conflit d'IP, usurpation ARP de la passerelle
- [x] Notifications du navigateur
- [x] Alertes envoyées vers ntfy, Gotify ou un webhook (Réglages → Notifications)
- [x] Détection des MAC privées et des équipements Proxy-ARP
- [x] Couleurs de la carte selon les alertes réelles (avertissement, critique, sécurité)
- [x] Certificats TLS : émetteur, noms (SAN), compte à rebours J-30 / J-7 / J-1 avec alertes
- [x] Inventaire des interfaces web (titre de la page, serveur, empreinte du favicon)
- [x] Annonces mDNS (Bonjour) et SSDP (UPnP) : modèle, fabricant, services, catégorie et nom déduits
- [x] Vue Conteneurs : accès en un clic aux ports publiés, routes Traefik, lien vers le registre de l'image
- [x] Journaux des conteneurs en direct (filtre, pause, téléchargement)
- [x] Libellés `constellation.*` (compatibles `dockpeek.*`) : lien, https, ports, étiquettes, plages de ports
- [x] Plusieurs hôtes Docker (`DOCKER_HOST_N_URL`, socket proxy), rattachés à leur machine sur la carte
- [x] Mises à jour d'images disponibles (option `IMAGE_UPDATE_CHECK`, digest du manifeste seulement)
- [x] Actions sur les conteneurs : démarrer, arrêter, redémarrer, mettre à jour (option `DOCKER_ACTIONS`)
- [x] Inventaire des ports (écoute locale avec le programme, publiés, internes, scan), conflits, ports libres
- [x] Dix sections : vue d'ensemble, appareils, carte, scanner de ports, supervision, trafic,
  sécurité, alertes, historique des scans, réglages
- [x] Supervision : disponibilité et latence (RTT nmap) par hôte, sur 1 h, 24 h ou 7 jours
- [x] Capture du trafic avec tcpdump (option `TRAFFIC_CAPTURE`) : flux, protocoles, paquets
- [x] Constats de sécurité avec recommandations
- [ ] Gestion de plusieurs utilisateurs et rôles
- [ ] Événements Docker en temps réel
- [x] Image Docker (amd64, arm64) et `docker compose`
- [ ] Regroupement des appareils hors ligne sur la carte
- [ ] Passe d'accessibilité complète

---

## 📌 Astuces de dev

- `DEMO=true` suffit pour travailler sur l'interface : pas besoin de nmap ni d'un vrai réseau.
- Les couleurs viennent de `design/tokens.json` ; `tokens.css` est **généré** au build, ne le
  modifiez pas à la main.
- La carte ne connaît que des liens (`frontend/src/graph/links.ts`) : une autre source qu'Omada
  s'ajoute comme une fonction de `SOURCES`.
- Raccourcis clavier : `/` ou `Ctrl K` pour chercher, flèches pour parcourir la carte, `Échap` pour fermer.
- Sans les droits root, nmap ne voit ni les MAC ni le système : le service tourne en root
  (c'est ce que fait le paquet Pi).

---

## 👨‍💻 Auteur

Développé par [**raptor12-sudo**](https://github.com/raptor12-sudo).

---

## 📝 Licence

Licence à préciser.

---

## 📚 Documentation

- 📖 [`docs/FONCTIONNALITES.md`](docs/FONCTIONNALITES.md) : le guide complet, expliqué simplement
- 🏗️ [`docs/platform/`](docs/platform/README.md) : la spécification de la future plateforme de gestion réseau (audit, exigences, modèle de domaine, API, sécurité, feuille de route)
- 📐 [`SPEC.md`](SPEC.md) : le cahier des charges
- 🧭 [`DECISIONS.md`](DECISIONS.md) : les choix techniques et leurs raisons
- 🤖 [`CLAUDE.md`](CLAUDE.md) : conventions et commandes du projet

---

## 🤝 Contribuer

Les idées, les retours et les pull requests sont les bienvenus !

1. Forkez le dépôt et créez une branche.
2. Gardez `cargo fmt`, `cargo clippy -D warnings`, `cargo test` et `npm run typecheck` au vert.
3. Textes de l'interface en **français**, code et commentaires en **anglais**.
4. Ouvrez une pull request en expliquant le *pourquoi* du changement.
