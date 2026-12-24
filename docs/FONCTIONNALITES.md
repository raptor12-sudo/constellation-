# Constellation, expliqué simplement

> **À qui s'adresse ce document ?** À vous, si vous voulez comprendre ce que fait Constellation
> sur votre réseau, sans forcément être expert. Chaque partie commence par une explication en
> langage courant, puis propose une section **« Sous le capot »** pour ceux qui veulent les détails
> techniques. Vous pouvez sauter ces sections sans rien perdre d'essentiel.
>
> *Version décrite : 0.1.0. Le scan Docker arrive dans la prochaine version.*

---

## Sommaire

1. [Constellation en deux minutes](#1-constellation-en-deux-minutes)
2. [Comment Constellation trouve votre réseau](#2-comment-constellation-trouve-votre-réseau)
3. [La découverte rapide : qui est là ?](#3-la-découverte-rapide--qui-est-là-)
4. [Le scan approfondi : que fait chaque appareil ?](#4-le-scan-approfondi--que-fait-chaque-appareil-)
5. [Comment un appareil reçoit son icône](#5-comment-un-appareil-reçoit-son-icône)
6. [Docker : voir vos conteneurs](#6-docker--voir-vos-conteneurs-bientôt)
7. [La carte](#7-la-carte)
8. [Le tableau](#8-le-tableau)
9. [La fiche d'un appareil](#9-la-fiche-dun-appareil)
10. [Le direct : pourquoi tout bouge tout seul](#10-le-direct--pourquoi-tout-bouge-tout-seul)
11. [Le journal](#11-le-journal)
12. [Les réglages et la planification](#12-les-réglages-et-la-planification)
13. [La sécurité](#13-la-sécurité)
14. [Les mises à jour](#14-les-mises-à-jour)
15. [Ce que Constellation envoie sur votre réseau, en un coup d'œil](#15-ce-que-constellation-envoie-sur-votre-réseau-en-un-coup-dœil)
16. [Questions fréquentes](#16-questions-fréquentes)
17. [Petit glossaire](#17-petit-glossaire)

---

## 1. Constellation en deux minutes

Imaginez que votre réseau domestique est un immeuble. Votre box est la porte d'entrée, et chaque
appareil (téléphone, ordinateur, imprimante, ampoule connectée, Raspberry Pi…) occupe un
appartement avec un numéro : son **adresse IP**.

Constellation est le **gardien de l'immeuble**. Il passe régulièrement dans les couloirs pour noter :

- **qui habite là** (quels appareils sont allumés) ;
- **qui ils sont** (marque, nom, type d'appareil) ;
- **quelles portes sont ouvertes** (quels services ils proposent : site web, partage de fichiers…) ;
- **qui vient d'emménager ou est parti** (nouveaux appareils, appareils éteints).

Il range tout ça dans un registre (une petite base de données) et vous le montre sous forme de
**carte** et de **tableau**, mis à jour en direct dans votre navigateur.

**Ce qu'il fait concrètement, et à quel rythme :**

| Tâche | Image | Fréquence par défaut | Durée typique |
|---|---|---|---|
| Découverte rapide | Le gardien frappe à toutes les portes pour voir qui répond | toutes les 5 minutes | quelques secondes |
| Scan approfondi | Il regarde de plus près chaque appartement occupé | toutes les heures | 1 à 5 minutes |
| Scan Docker *(bientôt)* | Il fait le tour des « appartements virtuels » du Raspberry Pi | toutes les minutes | instantané |

**Ce qu'il ne fait pas :**

- Il **ne parle jamais à Internet** pendant son travail : pas de serveur extérieur, pas de
  statistiques envoyées, pas de publicité. Tout reste chez vous.
- Il **n'attaque rien** : il observe, il ne tente pas de se connecter avec des mots de passe et
  ne cherche pas de failles.
- Il **ne lit pas votre trafic** : il ne voit pas ce que vos appareils échangent (sites visités,
  messages…), seulement leur présence et les services qu'ils annoncent.

<details>
<summary>Sous le capot : l'architecture</summary>

```
                    ┌──────────────────────── Raspberry Pi ─────────────────────────┐
  Navigateur  ◀────▶│  constellation (un seul programme, interface web incluse)    │
  HTTP :8080        │    ├─ serveur web + API + flux en direct (SSE)               │
                    │    ├─ planificateur de scans                                  │
                    │    ├─ base SQLite (/var/lib/constellation)                    │
                    │    └─ lance d'autres outils :                                 │
                    │         ip      → lit la configuration réseau du Pi           │
                    │         nmap    → envoie les sondes sur le réseau             │
                    │         Docker  → interroge le moteur Docker local (bientôt)  │
                    └──────────────────────────────┬────────────────────────────────┘
                                                   │ ARP, ICMP, TCP
                                                   ▼
                                    Votre réseau local (ex. 192.168.1.0/24)
```

- Écrit en **Rust**, un seul fichier exécutable d'environ 5 Mo, moins de 30 Mo de mémoire.
- L'interface web (HTML, CSS, JavaScript, polices) est **intégrée dans le programme** : rien n'est
  chargé depuis Internet.
- Le seul moment où Constellation contacte Internet, c'est quand **vous** lancez la commande de
  mise à jour (voir la [section 14](#14-les-mises-à-jour)).

</details>

---

## 2. Comment Constellation trouve votre réseau

### En bref

Vous n'avez **rien à configurer**. Au démarrage, Constellation regarde à quel réseau le
Raspberry Pi est branché, en déduit la plage d'adresses à surveiller (par exemple
`192.168.1.0` à `192.168.1.255`) et repère votre box.

### Comment ça marche

C'est un peu comme lire l'adresse écrite sur votre propre boîte aux lettres : le Pi sait déjà
dans quel réseau il se trouve, il suffit de lui demander. Il en tire trois informations :

1. **Ses cartes réseau** (Ethernet, Wi-Fi) et l'adresse de chacune.
2. **La taille du réseau**. Par exemple, `192.168.1.0/24` veut dire « les 256 adresses de
   192.168.1.0 à 192.168.1.255 ».
3. **La passerelle**, c'est-à-dire votre box ou votre routeur : la porte vers Internet. Elle
   apparaît sur la carte avec une icône en losange.

**Aucun paquet ne part sur le réseau à cette étape** : tout est lu dans le système du Pi.

### Bon à savoir

- Les cartes réseau **virtuelles** sont ignorées, pour ne pas scanner des réseaux qui n'en sont pas
  vraiment : Docker, VPN (WireGuard, Tailscale, NetBird, ZeroTier), etc.
- **Garde-fou** : si un réseau est très grand (plus de 1 024 adresses), Constellation ne scanne que
  les 256 adresses autour du Pi, et vous le signale dans le journal. Cela évite de lancer par erreur
  un scan de 65 000 adresses qui durerait des heures.
- Vous pouvez à tout moment choisir vous-même les réseaux à surveiller dans **Réglages**.

<details>
<summary>Sous le capot</summary>

| Étape | Source | Résultat |
|---|---|---|
| Interfaces | `ip -j addr show` (sortie JSON d'iproute2) | IP, masque, MAC, état de chaque interface |
| Passerelle | `ip -j route show default` | IP du routeur par défaut |
| Nom du Pi | `/proc/sys/kernel/hostname` | nom affiché pour « Cet hôte » |

- Interfaces exclues par défaut : `lo, docker, br-, veth, virbr, tailscale, wt, wg, zt`
  (variable `EXCLUDE_IFACES`).
- Seuil de réduction : `MIN_AUTO_PREFIX=22`. Un réseau plus large que /22 est ramené au /24 qui
  contient l'IP du Pi.
- Liste fixe possible avec `SCAN_SUBNETS=192.168.1.0/24,192.168.10.0/24`.

</details>

---

## 3. La découverte rapide : qui est là ?

### En bref

Toutes les **5 minutes**, Constellation demande à chaque adresse du réseau « tu es là ? ».
Ceux qui répondent sont marqués **en ligne**, avec leur adresse, leur **adresse MAC** et le nom
de leur **fabricant**. Cela prend quelques secondes et ne dérange personne.

### Comment ça marche, avec une image

Sur un réseau local, les appareils se trouvent grâce à un mécanisme appelé **ARP**. C'est
exactement comme quelqu'un qui crie dans un couloir :

> « **Qui a l'adresse 192.168.1.42 ?** Répondez-moi ! »

L'appareil qui a cette adresse répond :

> « C'est moi, et voici mon **numéro de série réseau** : `B8:27:EB:12:34:56`. »

Ce « numéro de série », c'est l'**adresse MAC** : un identifiant unique gravé dans la carte réseau.
Constellation pose la question aux 256 adresses, une par une, très vite, et note toutes les réponses.

**Pourquoi c'est fiable ?** Un appareil ne peut pas ignorer cette question s'il veut fonctionner
sur le réseau. Même un ordinateur avec un pare-feu qui refuse les « ping » répond à l'ARP. C'est
ce qui rend la découverte si complète.

**Et le fabricant ?** Les 6 premiers caractères de l'adresse MAC identifient le fabricant, comme
le préfixe d'un numéro de téléphone indique le pays. `B8:27:EB`, c'est la fondation Raspberry Pi ;
`00:11:32`, c'est Synology. Constellation compare avec une liste officielle intégrée à nmap.

### Ce que Constellation fait ensuite

- **Un appareil qui change d'adresse reste le même appareil.** Votre téléphone obtient parfois une
  nouvelle IP de la box (on parle de « bail DHCP »). Comme Constellation le reconnaît à son adresse
  MAC, il met simplement l'IP à jour au lieu de créer un doublon.
- **Un appareil qui ne répond plus** passe en **hors ligne** (« absent », « en panne » ou « coupé » sur la carte, voir plus bas).
  S'il revient, il redevient en ligne et garde tout son historique.
- **Au bout de 7 jours d'absence**, il est oublié automatiquement, pour ne pas encombrer la carte
  avec de vieux appareils.

### Bon à savoir

- **Volume** : environ 256 petits messages pour un réseau classique, soit moins de 20 ko. Votre
  connexion ne le sent pas.
- **Limite** : l'ARP ne traverse pas les routeurs. Pour un réseau **derrière un autre routeur**
  (un VLAN, le réseau d'un ami relié par VPN…), Constellation utilise d'autres questions (ping,
  tentatives de connexion). Il voit alors les adresses IP, mais **pas les adresses MAC** ni les
  fabricants.
- **Téléphones récents** : iPhone et Android utilisent souvent une **adresse MAC aléatoire** par
  réseau Wi-Fi, pour la vie privée. Le fabricant affiché peut alors être vide ou étrange, et un
  téléphone peut réapparaître comme « nouveau » s'il change d'adresse MAC.

<details>
<summary>Sous le capot</summary>

Commande exacte :

```
nmap -sn -T4 --max-retries 1 -oX - 192.168.1.0/24
```

| Option | Signification |
|---|---|
| `-sn` | découverte d'hôtes uniquement, **aucun scan de ports** |
| `-T4` | délais courts, adaptés à un réseau local |
| `--max-retries 1` | une seule relance par sonde |
| `-oX -` | résultat en XML sur la sortie standard, lu par Constellation |

Sondes envoyées selon le cas :

| Situation | Sondes |
|---|---|
| Réseau local, en root (cas du service sur le Pi) | requête **ARP** vers chaque adresse |
| Réseau routé, en root | ICMP echo, TCP SYN vers 443, TCP ACK vers 80, ICMP timestamp |
| Sans root | tentative de connexion TCP vers 80 et 443 |

- Nom d'hôte : résolution DNS inverse (enregistrement PTR) faite par nmap.
- Identité en base : `mac:<mac>` si la MAC est connue, sinon `ip:<ip>`. Un appareil `ip:` est
  fusionné dans l'appareil `mac:` correspondant dès que sa MAC apparaît (OS, ports et date de
  première vue conservés).
- Purge : interfaces hors ligne depuis plus de `STALE_DAYS` jours (7 par défaut).

</details>

---

## 4. Le scan approfondi : que fait chaque appareil ?

### En bref

Une fois par **heure**, Constellation regarde de plus près chaque appareil en ligne pour savoir :

- **quelles « portes » sont ouvertes** (les *ports*) : par exemple la porte 22 (accès à distance
  SSH), 80 (site web), 445 (partage de fichiers Windows), 9100 (imprimante) ;
- **quel logiciel répond derrière** : « OpenSSH 9.2 », « nginx 1.24 »… ;
- **quel système d'exploitation** l'appareil utilise : Linux, Windows, iOS, Android, avec un
  pourcentage de confiance.

Vous pouvez aussi le lancer **pour un seul appareil**, depuis sa fiche.

### Comment ça marche, avec des images

**Les ports, ce sont les portes d'un appartement.** Un appareil a 65 535 portes numérotées ; la
plupart sont fermées, quelques-unes sont ouvertes parce qu'un service y attend des visiteurs.
Constellation teste les **200 portes les plus utilisées au monde**, ce qui couvre l'essentiel en
peu de temps.

**Pour tester une porte, il frappe et écoute** :

- quelqu'un dit « entrez » → la porte est **ouverte** ;
- on entend « fermé » → la porte est **fermée** ;
- aucun bruit → la porte est **filtrée** (un pare-feu bloque).

Et il **repart sans entrer** : il ne termine jamais la conversation. C'est rapide et discret, et
le service derrière la porte n'est pas dérangé.

**Pour connaître le logiciel**, il entrouvre ensuite les portes ouvertes et écoute comment on lui
répond : beaucoup de services se présentent d'eux-mêmes (« Bonjour, je suis OpenSSH 9.2 »).

**Pour deviner le système d'exploitation**, il utilise une technique étonnante : chaque système
(Windows, Linux, iOS…) a sa propre **façon de répondre** aux messages réseau, comme un **accent**
quand on parle. En envoyant quelques messages un peu particuliers et en écoutant l'accent des
réponses, Constellation reconnaît le système avec un certain degré de certitude (par exemple
« Linux 6.x, 95 % »).

### Bon à savoir

- **Durée** : de 1 à 5 minutes pour un réseau domestique. Les appareils sont traités par groupes
  de 16, et la barre de progression avance en direct (« 3/16 »).
- **Un appareil qui ne répond pas** ne bloque pas les autres : au bout de 2 minutes, on passe au
  suivant.
- **Votre box ou un antivirus peut le remarquer** et l'indiquer comme « scan de ports ». C'est
  normal : c'est exactement ce que fait Constellation, de façon légère et uniquement sur votre réseau.
- **Plus de ports = plus long.** Vous pouvez régler le nombre de portes testées (de 1 à 1 000)
  dans **Réglages**.
- **La détection du système n'est pas infaillible**, surtout pour les objets connectés et les
  appareils derrière un pare-feu. Le pourcentage affiché vous indique le niveau de confiance.

<details>
<summary>Sous le capot</summary>

Commande exacte (en root, cas du service sur le Pi) :

```
nmap -sS -sV --version-light -O --osscan-guess --top-ports 200 \
     -T4 --max-retries 2 --host-timeout 120s -oX - <jusqu'à 16 IP>
```

| Option | Rôle réseau |
|---|---|
| `-sS` | **scan SYN « semi-ouvert »** : SYN envoyé ; SYN/ACK reçu = ouvert (nmap répond RST sans finir la poignée de main) ; RST reçu = fermé ; pas de réponse = filtré |
| `--top-ports 200` | les 200 ports TCP les plus fréquents selon les statistiques de nmap |
| `-sV --version-light` | sondes de version légères (intensité 2) sur les ports ouverts, lecture des bannières |
| `-O --osscan-guess` | empreinte de la pile TCP/IP (TTL, fenêtre, options TCP, réponses à des paquets TCP/UDP/ICMP atypiques). Fiable avec au moins un port ouvert et un port fermé |
| `--host-timeout 120s` | un hôte silencieux est abandonné au bout de 2 minutes |

- **Sans root**, le scan passe en `-sT` (connexion TCP complète) et **sans** détection d'OS.
- Cibles : toutes les IPv4 en ligne (hors conteneurs en mode `host`), plus les IP des conteneurs
  si l'option « scanner aussi les conteneurs » est active.
- Volume : environ 200 sondes par appareil plus la détection d'OS, quelques centaines de ko au total.
- `DEEPSCAN_ARGS` permet de fournir vos propres options nmap. Les options qui lisent ou écrivent
  des fichiers ou lancent des scripts (`-o*`, `-i*`, `--script`, `--resume`, `--datadir`…) sont
  **refusées** au démarrage.

</details>

---

## 5. Comment un appareil reçoit son icône

### En bref

Constellation devine le **type** de chaque appareil (imprimante, téléphone, NAS, caméra…) pour
lui donner la bonne icône et la bonne couleur. Il ne sait pas tout, il **déduit**, comme un
détective, à partir d'indices.

### Les indices, dans l'ordre

1. **Son rôle** : l'appareil qui sert de porte vers Internet est la **passerelle** (votre box).
2. **Ses portes ouvertes** :
   - 9100, 631 ou 515 → c'est une **imprimante** (ce sont les portes de l'impression réseau) ;
   - 554 → une **caméra** (le protocole de vidéo en direct RTSP) ;
   - 5000/5001 chez un fabricant Synology ou QNAP → un **NAS** ;
   - 8009 ou 1900 chez un fabricant de TV → une **télévision** (Chromecast, partage multimédia) ;
   - 22 + 80 + 443 sur un système Linux → un **serveur**.
3. **Son fabricant** :
   - Ubiquiti, TP-Link, MikroTik → **point d'accès** Wi-Fi ou routeur ;
   - Espressif, Shelly, Tuya → **objet connecté** (prises, capteurs, ampoules) ;
   - Apple, Samsung, Xiaomi, Huawei → **téléphone** (sauf si le système dit macOS) ;
   - Raspberry Pi → **serveur**.
4. **Son système** : Windows → **ordinateur** ; Android ou iOS → **téléphone**.
5. **Aucun indice** → **inconnu** (icône point d'interrogation).

> **Exemple** : un appareil de marque « Brother Industries » qui a la porte 9100 ouverte devient
> une **imprimante**, même si son système n'a pas été reconnu.

---

## 6. Docker : voir vos conteneurs *(bientôt)*

### En bref

Si votre Raspberry Pi fait tourner des applications dans **Docker** (Home Assistant, Pi-hole,
Nextcloud…), Constellation les affichera sur la carte comme des **petits appareils**, reliés à
leurs réseaux internes. Cette partie arrive dans la **prochaine version** ; en attendant, le
journal indique « scan Docker ignoré ».

### Comment ça marchera

Docker crée sur le Pi des **réseaux virtuels**, invisibles depuis le reste de la maison. Chaque
conteneur y a sa propre adresse IP, comme un appartement virtuel à l'intérieur du Pi.

Constellation **demandera directement à Docker** la liste de ses conteneurs, de ses réseaux et
des adresses de chacun. **Aucun message ne passera sur votre réseau** : tout se fait à
l'intérieur du Pi.

Sur la carte, les conteneurs sont rattachés à la machine qui les fait tourner.

<details>
<summary>Sous le capot (prévu)</summary>

- Connexion au moteur Docker par le **socket Unix** `/var/run/docker.sock` (API Engine, via la
  bibliothèque `bollard`).
- Interrogation toutes les 60 s, plus écoute des **événements** Docker en direct (démarrage, arrêt,
  connexion à un réseau).
- Un conteneur branché sur 3 réseaux a 3 interfaces, chacune avec son IP et sa MAC.
- Les conteneurs en mode `host` partagent l'IP du Pi et sont reliés à « Cet hôte ».
- Identité : `ctr:<nom>` (et non l'identifiant Docker), pour garder l'historique quand un conteneur
  est recréé (`docker compose down` puis `up`).

</details>

---

## 7. La carte

### Ce que vous voyez

En haut, les chiffres clés : appareils en ligne, latence de la passerelle, appareils hors ligne et
nouveaux à approuver. Un chiffre sans mesure réelle n'est pas affiché.

Dessous, la carte part de la **passerelle** et descend : switchs, ports, points d'accès, appareils.
Chaque appareil est une petite carte avec son nom et son adresse, lisible sans zoomer.

| Forme | État | Ce que cela veut dire |
|---|---|---|
| Rond vert | en ligne | il répond |
| Carré rouge | en panne | un équipement fixe (switch, point d'accès, serveur, NAS…) ou critique ne répond plus, ou un conteneur est en erreur |
| Carré rouge en pointillés | coupé | il répondait jusqu'à la panne de l'équipement auquel il est branché |
| Tiret gris | absent | il ne répond pas, sans signe de panne : un téléphone parti, un PC éteint, une maintenance |
| Triangle orange | nouveau | à approuver |

Un trait **plein** est un lien connu, un trait **en pointillés** un lien supposé. « Coupé » n'est
jamais déduit d'un lien supposé.

- **Avec un contrôleur Omada**, chaque appareil est rangé sous son switch (avec le port) ou son
  point d'accès (avec le réseau Wi-Fi et le signal).
- **Sans contrôleur**, les branchements sont inconnus : les appareils sont rangés dans la zone de
  leur sous-réseau, par type. La carte montre toujours qui est là, en panne ou nouveau.
- **Docker** s'affiche avec l'interrupteur au-dessus de la carte ; les conteneurs sont rattachés à la
  machine qui les fait tourner.

Omada ne liste que les appareils connectés. Quand un appareil disparaît, Constellation garde donc son
**dernier branchement connu** et le signale comme tel. Il est « coupé » si son point d'accès ou son
switch s'est arrêté en même temps que lui, « absent » s'il est simplement parti.

### Ce que vous pouvez faire

- **Cliquer** sur un appareil : son résumé s'affiche à droite, avec un bouton vers la **fiche
  complète**. Sur un écran étroit, la fiche s'ouvre directement.
- **Replier** une branche. Au-delà de 40 appareils, celles qui n'ont aucun problème le sont déjà,
  y compris la zone des branchements inconnus.
- **Traiter** les points listés à droite, ou parcourir le tableau sous la carte.

**Raccourcis clavier** : `/` ou `Ctrl K` pour chercher, les flèches pour aller d'un appareil à
l'autre (gauche et droite replient et déplient), `Entrée` pour choisir, `Échap` pour fermer.

---

## 8. Le tableau

### En bref

Le tableau, c'est **l'inventaire** de votre réseau, façon tableur : **une ligne par connexion
réseau**. Un appareil branché à la fois en Ethernet et en Wi-Fi apparaît donc sur deux lignes,
une par adresse.

### Ce que vous pouvez faire

- **Trier** par n'importe quelle colonne. Les adresses IP sont triées **dans l'ordre naturel** :
  `192.168.1.2` vient avant `192.168.1.10`, contrairement à un tri alphabétique.
- **Chercher** n'importe quoi : un nom, une IP, une adresse MAC, un fabricant, un système…
- **Filtrer** : appareils ou conteneurs, avec ou sans les hors-ligne, par réseau.
- **Cliquer sur une ligne** : la carte s'ouvre, centrée sur l'appareil, avec sa fiche.
- **Exporter en CSV**, pour Excel, LibreOffice ou Google Sheets.

> **Détail de sécurité** : dans l'export, une cellule qui commencerait par `=`, `+`, `-` ou `@`
> est neutralisée. Un nom d'appareil piégé ne peut donc pas déclencher une formule dans votre tableur.

---

## 9. La fiche d'un appareil

Quand vous cliquez sur un appareil, sa fiche rassemble tout ce que Constellation sait de lui :

- **Ses connexions** : adresse IP, adresse MAC, fabricant, réseau, passerelle, et quand il a été
  vu pour la dernière fois.
- **Ses portes ouvertes** : le numéro, le service et sa version (par exemple « 22/tcp · ssh ·
  OpenSSH »).
- **Son système** : avec le pourcentage de confiance.
- **Son historique** : première apparition, dernière apparition, dernière analyse approfondie.

Deux boutons :

- **« Scan approfondi de cet appareil »** : lance tout de suite l'analyse de la
  [section 4](#4-le-scan-approfondi--que-fait-chaque-appareil-), pour lui seul. Pratique quand
  vous venez de brancher quelque chose.
- **« Oublier »** : efface l'appareil et son historique. S'il est encore là, il réapparaîtra au
  prochain passage, comme un nouveau venu.

---

## 10. Le direct : pourquoi tout bouge tout seul

### En bref

Vous n'avez **jamais besoin de rafraîchir la page**. Dès qu'un scan trouve quelque chose, la
carte, le tableau et le journal se mettent à jour d'eux-mêmes.

### Comment ça marche

Habituellement, un navigateur pose une question au serveur et attend la réponse. Ici, le
navigateur ouvre **une ligne qui reste ouverte**, un peu comme un **talkie-walkie** : c'est le
serveur qui parle dès qu'il a du nouveau.

Trois types de messages passent sur cette ligne :

- « **quelque chose a changé** » : l'interface récupère alors l'état à jour ;
- « **nouvelle ligne de journal** » : elle s'ajoute au journal ;
- « **un scan avance** » : la barre de progression bouge.

Si la connexion coupe (Wi-Fi qui saute, Pi qui redémarre), le navigateur **se reconnecte tout
seul** : le petit point vert en haut indique « en direct ».

<details>
<summary>Sous le capot</summary>

- Technologie : **Server-Sent Events** (SSE), requête `GET /api/events` maintenue ouverte.
- Événements : `state` (version de la base), `log`, `scan` (progression), et `ping` toutes les
  15 s pour garder la connexion ouverte à travers les proxys.
- Sur `state`, l'interface attend 400 ms de calme puis recharge `/api/state` (regroupe les
  rafales de changements).
- Les réponses HTTP sont compressées (gzip ou brotli), sauf le flux SSE.

</details>

---

## 11. Le journal

Le journal raconte **tout ce que fait Constellation**, en direct :

```
21:49:14  info    fast     Scan découverte rapide démarré
21:49:15  info    fast     Nouvel appareil : ipad-maison (192.168.1.74)
21:49:15  info    fast     Scan découverte rapide terminé : 16 en ligne, 1 nouveau, 0 hors ligne
21:50:02  avert.  auth     Échec de connexion depuis 192.168.1.30
```

- **Niveaux en couleur** : information, avertissement, erreur.
- **Source** : `fast` (découverte), `deep` (approfondi), `docker`, `auth` (connexions), `system`.
- **Filtre** pour ne voir que les avertissements et les erreurs.
- Le défilement suit les nouvelles lignes, mais **se met en pause** si vous remontez lire quelque
  chose ; un bouton permet de reprendre.
- **« Effacer l'affichage »** vide l'écran sans rien supprimer du registre.
- Les 5 000 dernières lignes sont conservées.

Sur ordinateur, le journal est replié en bas de l'écran et montre la dernière ligne ; un clic le
déplie. Il a aussi sa propre page, dans l'onglet **Journal**.

---

## 12. Les réglages et la planification

Dans **Réglages** (la roue dentée), vous pouvez changer, **sans redémarrer** :

| Réglage | Par défaut | À quoi ça sert |
|---|---|---|
| Réseaux à surveiller | détection automatique | ajouter un VLAN, se limiter à un réseau précis (16 au maximum) |
| Découverte rapide | toutes les 5 min | plus souvent = vous voyez plus vite qui arrive ou part |
| Scan approfondi | toutes les 60 min | plus souvent = infos plus fraîches, mais plus de trafic |
| Scan Docker | toutes les 1 min | *(actif dans la prochaine version)* |
| Nombre de portes testées | 200 | jusqu'à 1 000 pour être plus exhaustif |
| Scanner aussi les conteneurs | oui | inclut les conteneurs Docker dans le scan approfondi |

Chaque scan peut être **désactivé** avec son interrupteur. Les adresses de réseau sont **vérifiées
pendant la saisie** : une erreur de frappe est signalée en rouge avant d'enregistrer.

**« Réinitialiser »** revient aux valeurs du fichier de configuration du Pi
(`/etc/constellation.env`).

Le bouton **Scanner** en haut à droite lance un scan à la main : découverte rapide, Docker,
approfondi, ou les trois à la suite. Un même type de scan ne peut pas tourner deux fois en même temps.

---

## 13. La sécurité

Constellation détient l'inventaire complet de votre réseau : c'est une information sensible.
Voici comment elle est protégée, et ce qui reste de votre responsabilité.

### Ce qui est fait pour vous

- **Un mot de passe est activé dès l'installation**. Il est généré au hasard et affiché une seule
  fois. Vous pouvez le changer dans `/etc/constellation.env`.
- **Les tentatives répétées sont freinées** : après 5 erreurs en une minute, l'adresse est bloquée
  60 secondes, et chaque erreur ajoute une demi-seconde d'attente. Deviner le mot de passe devient
  impraticable.
- **Votre session dure 24 heures**, puis il faut se reconnecter.
- **Le programme est enfermé** : il ne peut écrire que dans son propre dossier
  (`/var/lib/constellation`), ne voit pas les dossiers personnels et ne peut pas modifier le
  système.
- **Les adresses saisies sont contrôlées** avant d'être transmises à l'outil de scan, ce qui empêche
  quiconque de détourner Constellation pour exécuter des commandes sur le Pi.

### Ce qui dépend de vous

- **Ne rendez jamais Constellation accessible depuis Internet** (pas de redirection de port sur
  votre box). La connexion se fait en HTTP simple, **non chiffré** : c'est acceptable chez vous,
  pas sur Internet.
- Pour y accéder de l'extérieur, passez par un **VPN** (WireGuard, Tailscale, NetBird…) ou un
  **reverse proxy HTTPS** (Caddy, Nginx).
- **Ne scannez que des réseaux qui vous appartiennent** ou pour lesquels vous avez l'autorisation.
  Scanner le réseau de quelqu'un d'autre peut être illégal.

<details>
<summary>Sous le capot</summary>

| Mesure | Détail |
|---|---|
| Mot de passe | comparaison à temps constant (via empreintes SHA-256), ou hachage **Argon2** fourni par `AUTH_PASSWORD_HASH` |
| Jeton | signé **HMAC-SHA256**, durée `AUTH_TTL_SECONDS` (86 400 s), envoyé en en-tête `Authorization: Bearer`. Clé dans `/var/lib/constellation/.secret`, droits 600 |
| Anti-force brute | 5 échecs/min par IP, puis blocage 60 s, plus 500 ms de délai par échec |
| nmap | arguments passés **sous forme de tableau**, jamais via un shell ; CIDR et IP validés avec `ipnet` et `std::net` |
| systemd | root (requis par nmap pour ARP, SYN et la détection d'OS), mais `ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, écriture limitée à `/var/lib/constellation`, `MemoryMax=256M` |
| Écoute | `0.0.0.0:8080` (variables `BIND_ADDR`, `PORT`) |

</details>

---

## 14. Les mises à jour

### En bref

Une seule commande sur le Raspberry Pi :

```bash
sudo constellation-update
```

Elle vérifie s'il existe une nouvelle version sur GitHub et, si oui, l'installe et redémarre le
service. **Vos réglages et votre historique sont conservés.**

### Ce qui se passe, étape par étape

1. Elle demande au Constellation installé : « quelle est ta version ? »
2. Elle demande à GitHub : « quelle est la dernière version publiée ? »
3. Si c'est la même, elle s'arrête : « Déjà à jour ».
4. Sinon, elle télécharge la nouvelle version **et vérifie son empreinte** (une sorte de sceau
   numérique). Si le fichier a été abîmé ou modifié pendant le téléchargement, l'installation est
   **refusée**.
5. Elle remplace le programme et le redémarre. L'interface est disponible quelques secondes plus tard.

### D'où viennent les nouvelles versions ?

Le code est sur **GitHub** (`raptor12-sudo/constellation-`). Quand une nouvelle version est prête,
GitHub **fabrique automatiquement** le programme pour Raspberry Pi et le publie dans la page
*Releases*. Votre Pi n'a plus qu'à aller le chercher.

<details>
<summary>Sous le capot</summary>

- Version locale : `GET http://127.0.0.1:8080/api/health`.
- Dernière version : `GET https://api.github.com/repos/raptor12-sudo/constellation-/releases/latest`.
- Téléchargement : `constellation-pi-arm64.tar.gz` et `SHA256SUMS`, puis `sha256sum -c`.
- `--force` réinstalle même si la version est identique.
- Côté GitHub : le workflow **Release** s'exécute à chaque envoi sur `main`. Si la version de
  `backend/Cargo.toml` n'a pas encore de release, il compile le frontend puis les binaires statiques
  arm64 et x86_64, crée le tag `vX.Y.Z` et publie la release.

</details>

---

## 15. Ce que Constellation envoie sur votre réseau, en un coup d'œil

| Fonction | Ce qui circule | Vers qui | Quand | Volume |
|---|---|---|---|---|
| Détection du réseau | rien (lecture interne au Pi) | — | avant chaque scan | 0 |
| Découverte rapide | questions ARP « qui a cette adresse ? » | toutes les adresses du réseau | toutes les 5 min | ~20 ko |
| Scan approfondi | « coups à la porte » sur 200 ports + empreinte système | appareils en ligne | toutes les heures | quelques centaines de ko |
| Scan Docker *(bientôt)* | rien (dialogue interne au Pi) | moteur Docker | toutes les minutes | 0 |
| Interface web | pages et mises à jour en direct | votre navigateur | quand vous l'ouvrez | faible |
| Mise à jour | téléchargement HTTPS | GitHub | quand vous la lancez | ~2,5 Mo |

---

## 16. Questions fréquentes

**Est-ce que ça ralentit mon réseau ?**
Non. La découverte rapide représente moins de 20 ko toutes les 5 minutes, et le scan approfondi
quelques centaines de ko par heure. Une seule vidéo en streaming consomme des milliers de fois plus.

**Pourquoi un appareil apparaît sans fabricant ?**
Soit il est sur un réseau derrière un routeur (pas d'adresse MAC visible), soit c'est un
téléphone qui utilise une **adresse MAC aléatoire** pour protéger la vie privée.

**Pourquoi mon téléphone apparaît « hors ligne » alors qu'il est allumé ?**
Les téléphones en veille coupent souvent leur Wi-Fi pour économiser la batterie. Ils
réapparaissent dès qu'on les réveille.

**Mon antivirus ou ma box m'alerte d'un « scan de ports » : est-ce grave ?**
Non : c'est le scan approfondi de Constellation. Vous pouvez réduire sa fréquence ou le nombre de
ports dans **Réglages**, ou le désactiver.

**Pourquoi Constellation tourne en administrateur (root) ?**
Parce que les techniques les plus fiables (questions ARP, scan semi-ouvert, reconnaissance du
système) demandent d'envoyer des messages réseau « bruts », ce que Linux réserve à
l'administrateur. Le programme est enfermé pour limiter ce qu'il peut faire
(voir la [section 13](#13-la-sécurité)).

**J'ai perdu le mot de passe.**
Il est écrit dans `/etc/constellation.env` sur le Pi (ligne `AUTH_PASSWORD=`). Vous pouvez le
changer, puis lancer `sudo systemctl restart constellation`.

**Comment voir ce que fait le service en coulisses ?**

```bash
journalctl -u constellation -f
```

**Je veux essayer sans scanner mon vrai réseau.**
Mettez `DEMO=true` dans `/etc/constellation.env` puis redémarrez le service : Constellation
affiche un réseau simulé, avec appareils et conteneurs.

---

## 17. Petit glossaire

| Mot | Explication simple |
|---|---|
| **Adresse IP** | le « numéro d'appartement » d'un appareil sur le réseau, par exemple `192.168.1.42` |
| **Adresse MAC** | le « numéro de série » de la carte réseau, unique et fixé par le fabricant, par exemple `B8:27:EB:12:34:56` |
| **Sous-réseau** / **CIDR** | une plage d'adresses. `192.168.1.0/24` = les 256 adresses de 192.168.1.0 à .255 |
| **Passerelle** | l'appareil qui relie votre réseau à Internet (votre box) |
| **ARP** | la façon dont les appareils se trouvent sur un réseau local : « qui a cette adresse ? » |
| **DHCP** / **bail** | le service de la box qui distribue les adresses IP ; un « bail » est une adresse prêtée pour un temps |
| **Port** | une « porte » numérotée sur un appareil, derrière laquelle un service attend (22 = SSH, 80 = web…) |
| **Service** | un logiciel qui attend des visiteurs derrière un port (serveur web, partage de fichiers…) |
| **OUI** | les 6 premiers caractères d'une adresse MAC, qui identifient le fabricant |
| **nmap** | l'outil libre de référence pour explorer un réseau, utilisé par Constellation |
| **Conteneur Docker** | une application isolée qui tourne sur le Pi avec son propre petit réseau virtuel |
| **SSE** | la « ligne ouverte » par laquelle le serveur envoie les nouveautés au navigateur |
| **VLAN** | un réseau séparé sur le même matériel (par exemple un réseau invités ou objets connectés) |
| **Reverse proxy** | un serveur placé devant Constellation pour ajouter le chiffrement HTTPS |
