# Constellation : fonctionnalités et fonctionnement réseau

Ce document décrit **ce que fait Constellation** et **comment chaque fonctionnalité fonctionne
techniquement côté réseau** : quels paquets partent, vers qui, avec quels outils, et ce qu'on
en déduit. État : version 0.1.0 (phase 3 terminée, scan Docker prévu en phase 4).

---

## Vue d'ensemble

```
                    ┌──────────────────────── Raspberry Pi ─────────────────────────┐
  Navigateur  ◀────▶│  constellation (binaire Rust unique, interface web incluse)  │
  HTTP :8080        │    ├─ API REST + flux SSE (axum)                              │
                    │    ├─ planificateur de scans                                  │
                    │    ├─ base SQLite (/var/lib/constellation)                    │
                    │    └─ lance des sous-processus :                              │
                    │         ip -j addr / ip -j route   (lecture locale)           │
                    │         nmap ...                   (paquets sur le LAN)       │
                    │         socket Docker              (local, phase 4)           │
                    └──────────────────────────────┬────────────────────────────────┘
                                                   │ ARP, ICMP, TCP
                                                   ▼
                                    Réseau local (ex. 192.168.1.0/24)
```

- **Un seul programme** : le serveur web, les scanners et la base de données tournent dans le même
  binaire (environ 5 Mo, moins de 30 Mo de RAM au repos).
- **Aucun appel sortant vers Internet** au fonctionnement : pas de CDN, pas de télémétrie, polices
  embarquées. Le seul trafic émis vise votre réseau local (scans) et répond à votre navigateur.
  Exception volontaire : la commande `constellation-update`, lancée à la main, contacte GitHub.

---

## 1. Détection automatique du réseau

**Ce que ça fait** : au démarrage et avant chaque scan, Constellation trouve tout seul les
sous-réseaux à analyser, l'adresse de la passerelle et sa propre identité.

**Fonctionnement technique**

| Étape | Commande / source | Ce qu'on en tire |
|---|---|---|
| Interfaces | `ip -j addr show` (sortie JSON d'iproute2) | IP, masque, MAC et état de chaque carte réseau |
| Passerelle | `ip -j route show default` | IP du routeur par défaut, marqué `passerelle` |
| Nom de la machine | `/proc/sys/kernel/hostname` | nom affiché pour « Cet hôte » |

- Les interfaces virtuelles sont **ignorées** : `lo`, `docker*`, `br-*`, `veth*`, `virbr*`,
  `tailscale*`, `wt*` (NetBird), `wg*` (WireGuard), `zt*` (ZeroTier). Variable `EXCLUDE_IFACES`.
- Les réseaux trop larges sont **ramenés à un /24** autour de l'IP de la machine, avec un
  avertissement dans le journal (seuil `MIN_AUTO_PREFIX`, /22 par défaut). Cela évite de scanner
  65 536 adresses par erreur sur un réseau en /16.
- Aucun paquet n'est envoyé à cette étape : tout est lu localement dans le noyau.
- On peut remplacer la détection par une liste fixe (`SCAN_SUBNETS` ou écran Réglages).

---

## 2. Découverte rapide (scan « fast »)

**Ce que ça fait** : savoir **qui est allumé** sur le réseau, avec IP, MAC et fabricant.
Toutes les 5 minutes par défaut. Durée typique : 2 à 10 s pour un /24.

**Commande exacte**

```
nmap -sn -T4 --max-retries 1 -oX - 192.168.1.0/24
```

- `-sn` : découverte d'hôtes seulement, **aucun scan de ports**.
- `-T4` : délais courts, adaptés à un LAN rapide.
- `--max-retries 1` : une seule relance par sonde.
- `-oX -` : résultat en XML sur la sortie standard, analysé par Constellation.

**Paquets envoyés** (nmap choisit selon la situation)

| Cas | Sondes | Pourquoi |
|---|---|---|
| Sous-réseau **local**, en root (cas du service sur le Pi) | **Requête ARP** « qui a 192.168.1.X ? » vers chaque adresse | ARP est la méthode la plus fiable : un appareil ne peut pas ignorer l'ARP s'il veut parler sur le réseau, même avec un pare-feu qui bloque le ping. |
| Sous-réseau **routé** (derrière un routeur), en root | ICMP echo, TCP SYN vers 443, TCP ACK vers 80, ICMP timestamp | L'ARP ne traverse pas les routeurs, donc on combine plusieurs sondes IP. |
| Sans privilèges root | Connexion TCP vers 80 et 443 | Les sockets bruts (ARP, ICMP) exigent root. |

**Ce qu'on déduit**

- **Adresse MAC** : lue dans la **réponse ARP**. Elle n'est donc visible **que sur le même segment
  réseau (couche 2)**. Pour un réseau routé, seule l'IP est connue.
- **Fabricant** : les 3 premiers octets de la MAC (OUI) comparés à la base IEEE embarquée dans
  nmap (ex. `B8:27:EB` → Raspberry Pi Foundation).
- **Nom d'hôte** : résolution DNS inverse (PTR) faite par nmap via le DNS du système.
- Volume : environ **256 petites trames ARP** (moins de 20 ko) pour un /24.

**Règles appliquées après le scan**

- Un appareil **avec MAC** est identifié par sa MAC : s'il change d'IP (nouveau bail DHCP), c'est
  le même appareil, et l'ancienne IP est retirée.
- Un appareil **sans MAC** (réseau routé) est identifié par son IP.
- Un appareil non revu passe **hors ligne**. Après `STALE_DAYS` jours hors ligne (7 par défaut),
  il est **oublié**.
- Les IP qui appartiennent à des conteneurs Docker connus sont ignorées ici : c'est le scan
  Docker qui fait foi pour eux.

---

## 3. Scan approfondi (scan « deep »)

**Ce que ça fait** : pour chaque appareil en ligne, trouver les **ports ouverts**, les
**services** (SSH, HTTP…), leur **version** et deviner le **système d'exploitation**.
Toutes les 60 minutes par défaut, ou à la demande pour un seul appareil.

**Commande exacte (en root, cas du Pi)**

```
nmap -sS -sV --version-light -O --osscan-guess --top-ports 200 \
     -T4 --max-retries 2 --host-timeout 120s -oX - <16 IP max>
```

| Option | Rôle réseau |
|---|---|
| `-sS` | **Scan SYN « semi-ouvert »** : envoie un SYN ; SYN/ACK en retour = port **ouvert** (nmap répond RST sans finir la connexion) ; RST = **fermé** ; rien = **filtré** (pare-feu). Discret et rapide. |
| `--top-ports 200` | Les 200 ports TCP les plus fréquents (statistiques nmap). Réglable de 1 à 1000. |
| `-sV --version-light` | Sur chaque port ouvert, ouvre une vraie connexion et envoie quelques sondes légères pour lire la **bannière** (ex. `OpenSSH 9.2`, `nginx 1.24`). |
| `-O --osscan-guess` | **Empreinte de la pile TCP/IP** : nmap envoie une série de paquets TCP, UDP et ICMP particuliers et compare les réponses (TTL, taille de fenêtre, options TCP…) à sa base. Il faut au moins un port ouvert et un fermé pour un bon résultat. Donne l'OS et un **pourcentage de confiance**. |
| `--host-timeout 120s` | Un appareil qui ne répond pas ne bloque pas le scan plus de 2 minutes. |

- Les cibles sont traitées **par lots de 16 IP** : la progression s'affiche en direct (« 3/16 ») et
  les résultats arrivent au fil de l'eau.
- **Sans root**, le scan passe en `-sT` (connexion TCP complète) **sans** détection d'OS.
- Volume : environ 200 sondes par appareil plus la détection d'OS, soit quelques centaines de ko
  pour un réseau domestique. Une **box ou un pare-feu** peut journaliser ce scan : c'est normal.
- Option « scanner aussi les conteneurs » : les IP des conteneurs Docker sont incluses.
- `DEEPSCAN_ARGS` permet de fournir vos propres options nmap. Les options qui lisent ou écrivent
  des fichiers (`-oN`, `-iL`, `--script`…) sont **refusées** au démarrage.

**Catégorie de l'appareil** (icône et couleur), déduite dans cet ordre :

1. le **rôle** (passerelle → routeur) ;
2. les **ports** : 9100, 631 ou 515 → imprimante ; 554 (RTSP) → caméra ; 5000/5001 + Synology ou
   QNAP → NAS ; 22 + 80 + 443 + Linux → serveur ; 8009/1900 + fabricant TV → télévision ;
3. le **fabricant** (OUI) : Ubiquiti, TP-Link, MikroTik → point d'accès ; Espressif, Shelly, Tuya
   → objet connecté ; Apple, Samsung, Xiaomi → téléphone ; Raspberry Pi → serveur ;
4. l'**OS** : Windows → ordinateur, Android ou iOS → téléphone ;
5. sinon : inconnu.

---

## 4. Scan Docker *(phase 4, pas encore actif)*

**Ce que ça fera** : lister les **conteneurs**, leurs **réseaux Docker**, et pour chaque réseau
l'**IP** et la **MAC** du conteneur, l'image, l'état (actif, arrêté, en erreur), les ports
publiés et le projet Compose.

**Fonctionnement prévu**

- Dialogue avec le démon Docker par son **socket Unix local** `/var/run/docker.sock` (API Engine,
  bibliothèque `bollard`). **Aucun trafic réseau** : tout reste dans la machine.
- Toutes les 60 s, plus les **événements Docker en direct** (démarrage, arrêt, connexion à un réseau).
- Un conteneur branché sur 3 réseaux a 3 interfaces, chacune avec son IP et sa MAC.
- Les conteneurs en mode `host` partagent l'IP du Pi : ils sont reliés à « Cet hôte » sur la carte.
- Le Pi est le **pont** entre le LAN et les réseaux Docker : les liens en pointillés partent de lui.

Aujourd'hui, ce scan apparaît « ignoré » dans le journal, et le mode démo simule des conteneurs.

---

## 5. Carte du réseau

**Ce que ça fait** : une vue graphique vivante de tout le réseau.

- **Nœuds** : sous-réseaux (cercles), réseaux Docker (carrés), cet hôte (hexagone), passerelle
  (losange), appareils (cercles colorés par type), conteneurs (petits carrés).
- **Liens** : un lien par interface réseau (appareil ↔ réseau). Au survol, **l'IP s'affiche sur le
  lien** et le voisinage est mis en évidence, avec une animation de flux.
- Appareils **hors ligne** : grisés, en pointillés. Conteneur en erreur : anneau rouge.
- **Nouvel appareil** : il clignote trois fois et une notification s'affiche.
- Disposition automatique (algorithme de forces `fcose`). Les positions sont mémorisées dans le
  navigateur. Raccourcis : `/` recherche, `f` ajuster, `r` relancer la disposition, `Échap`.

---

## 6. Inventaire (tableau)

- **Une ligne par interface** : statut, nom, type, IP, MAC, fabricant ou image, réseau, nombre de
  ports, OS, « vu il y a ».
- Tri sur toutes les colonnes, avec **tri naturel des IP** (10.0.0.2 avant 10.0.0.10).
- Recherche plein texte (nom, IP, MAC, fabricant, OS…) et filtres (type, hors ligne, réseau).
- **Export CSV**. Les cellules commençant par `=`, `+`, `-` ou `@` sont neutralisées pour éviter
  l'injection de formules dans Excel.

---

## 7. Détails d'un appareil

- Toutes ses interfaces (IP, MAC, fabricant, réseau, passerelle, dernière vue), ses ports avec
  service et version, son OS (avec pourcentage), son historique (première vue, dernière vue,
  dernière analyse).
- **« Scan approfondi de cet appareil »** : lance le scan de la section 3 sur sa seule IP.
- **« Oublier »** : supprime l'appareil et son historique (il revient s'il est revu).

---

## 8. Mises à jour en direct (SSE)

- Le navigateur ouvre une connexion **Server-Sent Events** (`GET /api/events`) : une requête HTTP
  qui reste ouverte, sur laquelle le serveur pousse les événements.
- Événements : `state` (la base a changé), `log` (nouvelle ligne de journal), `scan` (progression).
- À chaque `state`, l'interface recharge l'état complet (`/api/state`) après 400 ms de calme, puis
  n'ajoute ou ne retire sur la carte **que ce qui a changé**.
- Un `ping` toutes les 15 s garde la connexion ouverte à travers les proxys. En cas de coupure, le
  navigateur se reconnecte tout seul.
- Le trafic est compressé (gzip ou brotli) sauf le flux SSE.

---

## 9. Journal

- Toutes les actions en direct : début et fin de scan avec résumé, nouveaux appareils, erreurs,
  connexions refusées.
- Niveaux colorés (info, avertissement, erreur), source (fast, deep, docker, auth, system),
  filtre par niveau, défilement automatique qui se met en pause quand on remonte.
- Les 5 000 dernières lignes sont conservées en base.

---

## 10. Planification et réglages

- Trois scans indépendants avec leur intervalle : découverte 5 min, approfondi 60 min, Docker 60 s.
  Chacun peut être désactivé. Au moins 30 s, au plus 7 jours.
- Un même type de scan ne tourne jamais deux fois en parallèle (sinon réponse 409).
- L'écran **Réglages** modifie à chaud, **sans redémarrage** : sous-réseaux (16 maximum, /16 au
  plus large, validés en direct), intervalles, nombre de ports, conteneurs.
- « Réinitialiser » revient aux valeurs de `/etc/constellation.env`.

---

## 11. Sécurité

| Mesure | Détail technique |
|---|---|
| Mot de passe | Activé par l'installeur (mot de passe aléatoire). Comparaison à temps constant, ou hachage **Argon2** via `AUTH_PASSWORD_HASH`. |
| Jeton de session | Jeton signé **HMAC-SHA256** (valable 24 h), envoyé en en-tête `Authorization: Bearer`. Clé dans `/var/lib/constellation/.secret` (droits 600). |
| Anti-force brute | 5 échecs par minute et par IP, puis 60 s de blocage, et 500 ms de délai à chaque échec. |
| Injection nmap | nmap reçoit ses arguments **sous forme de tableau**, jamais via un shell. Chaque CIDR et chaque IP est validé (`ipnet`, `std::net`) avant d'être transmis. |
| Service systemd | Tourne en root (nmap en a besoin pour ARP, SYN et la détection d'OS), mais isolé : système en lecture seule, `/home` invisible, écriture uniquement dans `/var/lib/constellation`, 256 Mo de RAM maximum. |
| Réseau | Écoute sur `0.0.0.0:8080` en **HTTP clair** : à n'exposer que sur le LAN ou derrière un reverse proxy HTTPS (Caddy, Nginx) ou un VPN. **Jamais directement sur Internet.** |

---

## 12. Mise à jour (Raspberry Pi)

```bash
sudo constellation-update
```

1. Demande la version installée au service local (`GET http://127.0.0.1:8080/api/health`).
2. Demande la dernière version à l'API GitHub (`api.github.com/repos/raptor12-sudo/constellation-/releases/latest`), en HTTPS.
3. Si elle est plus récente : télécharge l'archive arm64 et le fichier `SHA256SUMS`, **vérifie
   l'empreinte SHA-256**, remplace le binaire et redémarre le service.
4. La configuration (`/etc/constellation.env`) et les données (`/var/lib/constellation`) sont conservées.

Côté GitHub, quand la version de `backend/Cargo.toml` n'a pas encore de release, le workflow
**Release** compile le frontend puis les binaires statiques arm64 (Raspberry Pi) et x86_64, crée le
tag `vX.Y.Z` et publie la release.

---

## Récapitulatif du trafic réseau généré

| Fonction | Protocoles | Destination | Fréquence par défaut |
|---|---|---|---|
| Détection réseau | aucun (lecture locale) | — | avant chaque scan |
| Découverte rapide | ARP (ou ICMP/TCP si routé) | toutes les IP des sous-réseaux | 5 min |
| Scan approfondi | TCP SYN, sondes de version, empreinte OS (TCP/UDP/ICMP) | appareils en ligne | 60 min |
| Scan Docker | aucun (socket Unix local) | démon Docker | 60 s (phase 4) |
| Interface web | HTTP + SSE | votre navigateur | à l'usage |
| Mise à jour | HTTPS | github.com, api.github.com | à la demande |
