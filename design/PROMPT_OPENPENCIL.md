# Prompt — Phase 1 : maquettes Constellation dans OpenPencil

> À coller dans une session Claude Code (ou l'assistant IA d'OpenPencil) **sur ta machine**,
> avec l'application OpenPencil ouverte et son serveur MCP connecté.

---

Tu es designer produit senior. Tu travailles **uniquement avec les outils MCP OpenPencil**
connectés à cette session. Commence par lister les outils exposés par le serveur OpenPencil
et adapte-toi à ce qu'il propose : pages ou frames, styles ou variables, export PNG,
format `.op` ou `.fig`. N'installe rien. Si une capacité manque (par exemple l'export PNG),
dis-le-moi au lieu de la contourner.

## Le produit

**Constellation** est un tableau de bord web auto-hébergé, en français, qui découvre un réseau
local et un hôte Docker. Il affiche les hôtes, les conteneurs, leurs IP et MAC (plusieurs
interfaces par conteneur), les ports ouverts, les réseaux et l'OS. L'écran principal est une
**carte réseau vivante** de style « constellation », complétée par une vue tableau et un journal
en direct. Il tourne sur Raspberry Pi 5 et sur PC, et s'utilise sur ordinateur comme sur mobile.

Ambiance : un observatoire de nuit, sobre et précis. Ce n'est ni un graphe de démo, ni un
tableau de bord « gaming » saturé de néons. Thème sombre par défaut, thème clair en option.

## Fichier à créer

Un fichier OpenPencil nommé `constellation` (`.op` ou `.fig` selon l'outil), avec les pages
suivantes, dans cet ordre.

### Page 1 — Tokens
Définis-les en variables ou en styles si l'outil le permet, sinon sous forme de nuancier annoté.

**Couleurs, thème sombre (valeurs imposées) :**
- fond `#0A0E1A` ; deux halos radiaux très diffus : indigo en haut à gauche et sarcelle en bas
  à droite, opacité d'environ 0,08 ;
- grille de points : points blancs, pas de 24 px, opacité 0,05 ;
- panneau « verre dépoli » : `rgba(17,22,38,0.72)`, flou de 16 px, bordure 1 px
  `rgba(255,255,255,0.06)`, rayon 14 px, ombre douce ;
- texte principal `#E2E8F0`, texte secondaire `#CBD5E1`, texte atténué `#94A3B8`, hors ligne `#475569` ;
- sémantique : sous-réseau `#2DD4BF` (sarcelle), réseau Docker `#38BDF8` (ciel), self / hôte Docker
  `#34D399` (émeraude), passerelle `#FBBF24` (ambre), conteneur, dégradé `#A78BFA → #E879F9` ;
- états : succès, avertissement, erreur (rouge pour `unhealthy`), info ;
- **une teinte par catégorie d'hôte**, à choisir dans une famille cohérente (indigo, violet,
  rose, cyan, lime…) et lisible sur le fond : `router`, `ap`, `nas`, `printer`, `phone`,
  `computer`, `iot`, `server`, `camera`, `tv`, `unknown`.

**Couleurs, thème clair :** propose l'équivalent de chaque token, avec un contraste AA.

**Typographie :** Inter (interface) et JetBrains Mono (IP, MAC, CIDR, ports). Échelle de tailles
11 / 12 / 13 / 14 / 16 / 20 / 24 / 32, avec graisses et interlignages.

**Rayons :** 6, 10, 14 et pilule. **Espacements :** base 4 px (4, 8, 12, 16, 20, 24, 32, 48).
**Ombres et flous :** 2 ou 3 niveaux.

### Page 2 — Nœuds et arêtes (planche de référence de la carte)
Pour **chaque type de nœud**, montre **chaque état** : en ligne, hors ligne, sélectionné, survolé,
nouveau (pulsation, dessinée en 3 images) et `unhealthy` (conteneurs uniquement).

| Type | Forme | Taille | Couleur |
|---|---|---|---|
| Sous-réseau (hub) | cercle, anneau extérieur et halo | 64 px | sarcelle |
| Réseau Docker (hub) | rectangle arrondi | 56 px | ciel |
| self / hôte Docker | hexagone arrondi | 58 px | émeraude |
| Passerelle | losange arrondi | 54 px | ambre |
| Hôte | cercle | 40 px | teinte de sa catégorie |
| Conteneur | rectangle arrondi | 36 px | violet → fuchsia |

Règles de rendu (elles seront implémentées avec Cytoscape) :
- remplissage en **dégradé radial** : clair au centre, sombre au bord ;
- **icône Lucide blanche** au centre, à 52 % de la taille du nœud. Icônes : router, wifi,
  hard-drive, printer, smartphone, monitor, cpu, server, camera, tv, container, network ;
- **halo** de la couleur du nœud, débordant de 6 à 10 px à une opacité de 0,18, renforcé au
  survol et à la sélection ;
- en ligne : anneau fin de la couleur du nœud. **Hors ligne** : nœud gris `#475569`, opacité
  0,45, anneau en pointillés. Conteneur arrêté : même traitement que hors ligne.
  Conteneur `unhealthy` : anneau rouge ;
- étiquette **sous** le nœud, en Inter 11 px `#CBD5E1` avec un contour de 2 px de la couleur du
  fond. Hubs : nom plus grand en gras, avec le CIDR dessous en JetBrains Mono.

Arêtes :
- normale : courbe fine de 1,25 px, en dégradé de la couleur du hub vers celle du nœud, opacité 0,35 ;
- self → réseau Docker : pointillés, 2 px ;
- en surbrillance (voisinage sélectionné) : opacité pleine, avec un « flux » suggéré par des tirets ;
- avec **étiquette d'IP** (survol ou sélection uniquement) : pilule arrondie, JetBrains Mono 10 px ;
- le reste du graphe **estompé** à 12 % quand un nœud est sélectionné.

Ajoute la **légende** flottante telle qu'elle apparaîtra sur la carte.

### Page 3 — Desktop (1440 × 900)
1. **Carte**, avec un nœud sélectionné (le NAS) et le **panneau de détails** ouvert à droite.
2. **Vue tableau.**
3. **Journal déplié.**
4. **Modale Réglages.**
5. **Écran de connexion.**

Disposition commune :
```
┌ Header : logo · pastilles de stats · [Scanner ▾] · ⚙ · ⎋ ─────────────────────────┐
├ Barre : [Carte | Tableau]   recherche   filtres (Hôtes · Conteneurs · Hors ligne)   ┤
│                                                         ┌── Panneau détails ──┐   │
│              CARTE                                       │ icône, nom, statut  │   │
│   légende flottante en bas à gauche                      │ interfaces (IP/MAC) │   │
│   contrôles flottants : ajuster, relancer layout, zoom   │ ports, OS, méta     │   │
│                                                          │ [Scan approfondi] [Oublier]│
│                                                          └─────────────────────┘   │
├ Journal (repliable, ~180 px, redimensionnable) ─────────────────────────────────────┤
└─────────────────────────────────────────────────────────────────────────────────────┘
```
- **Header** : logo « Constellation » (propose un petit pictogramme d'étoiles reliées) ;
  pastilles de stats « 13/14 en ligne », « 8 conteneurs actifs », « 42 ports ouverts » ;
  bouton **Scanner ▾** avec un menu (Découverte rapide, Docker, Approfondi, Tout) ; une **barre
  de progression fine** sous le header quand un scan tourne.
- **Panneau de détails** (verre dépoli) : icône et nom, badge de statut, catégorie, fabricant ;
  une carte par **interface** (réseau, IP, MAC, interface), la liste des **ports** (port/proto,
  service, produit), l'OS avec sa précision, « vu il y a… », et les boutons
  « Scan approfondi de cet appareil » et « Oublier ».
- **Tableau** : une ligne par interface, avec les colonnes statut, nom, type, IP, MAC,
  fabricant/image, réseau, ports (nombre, avec infobulle), OS, vu il y a. Montre le tri actif,
  la recherche, les filtres et le bouton « Exporter CSV ».
- **Journal** : chaque ligne affiche l'heure, un niveau en couleur (info, warn, error), la source
  (fast, deep, docker, auth, system) et le message. Ajoute le filtre par niveau, le bouton
  « Effacer l'affichage » et l'indicateur « défilement automatique en pause ».
- **Réglages** : liste éditable des sous-réseaux (ajout, suppression, avec une erreur de
  validation CIDR visible sur une ligne, et la mention « vide = auto-détection : 10.10.20.0/24 ») ;
  un intervalle en minutes avec interrupteur pour chaque scan (Découverte rapide 5, Docker 1,
  Approfondi 60) ; top ports (200) ; l'option « Scanner aussi les conteneurs » ; les boutons
  « Réinitialiser aux valeurs d'environnement », « Annuler » et « Enregistrer ».
- **Connexion** : carte centrée sur le fond étoilé, avec les champs utilisateur et mot de passe,
  un message d'erreur « Identifiants incorrects » et un état « Trop de tentatives, réessayez dans 60 s ».
- Ajoute un **toast** « Nouvel appareil détecté : cam-entree (10.10.20.73) » sur l'écran Carte.

### Page 4 — Mobile (390 × 844)
1. **Carte**, avec la **bottom sheet** des détails à mi-hauteur (poignée visible).
2. **Tableau** : les lignes deviennent des **cartes empilées**.
3. **Journal.**
4. **Réglages.**

Header compact (logo, indicateur de scan, bouton de scan) et **barre d'onglets en bas**
(Carte · Tableau · Journal · Réglages). Cibles tactiles d'au moins 44 px. Respecte les zones
sûres (encoche, barre d'accueil).

## Données réalistes à utiliser (mode démo)

Sous-réseau **10.10.20.0/24** (passerelle 10.10.20.1) et réseaux Docker **bridge**
(172.17.0.0/16), **proxy** (172.20.0.0/16) et **monitoring** (172.21.0.0/16, interne).

| Nom | IP | MAC | Fabricant | Catégorie | OS | Ports |
|---|---|---|---|---|---|---|
| constellation-pi (self) | 10.10.20.5 | d8:3a:dd:00:00:05 | Raspberry Pi | self | Debian 12, Docker 29.1.2 | — |
| opnsense | 10.10.20.1 | 00:0d:b9:5a:10:01 | Deciso B.V. | passerelle | FreeBSD 13.2 – 14.0 (96 %) | 22, 53, 80, 443 |
| sw-omada-core | 10.10.20.2 | 50:3d:d1:20:00:02 | TP-Link | ap | Linux 4.4 | 22, 443 |
| eap-salon | 10.10.20.3 | 50:3d:d1:20:00:03 | TP-Link | ap | Linux 3.10 | 22, 443 |
| nas | 10.10.20.10 | 00:11:32:aa:bb:10 | Synology | nas | Linux 4.4 (97 %) | 22, 80, 443, 445, 5000, 5001 |
| brother-hl-l2350 | 10.10.20.20 | 00:1b:a9:77:88:20 | Brother | printer | — | 80, 443, 515, 631, 9100 |
| iphone-awa | 10.10.20.30 | a4:83:e7:30:00:30 | Apple | phone | iOS 17 | 62078 |
| galaxy-s24 | 10.10.20.31 | 8c:79:f5:31:00:31 | Samsung | phone | Android 14 | — |
| redmi-note-13 | 10.10.20.32 | 64:cc:2e:32:00:32 | Xiaomi | phone (**hors ligne**) | Android 13 | — |
| pc-bureau | 10.10.20.40 | d4:81:d7:40:00:40 | Dell | computer | Windows 11 | 135, 139, 445, 3389 |
| macbook-air | 10.10.20.41 | 3c:22:fb:41:00:41 | Apple | computer | macOS 14 | 22, 5000 |
| pihole | 10.10.20.50 | d8:3a:dd:50:00:50 | Raspberry Pi | server | Linux 6.1 | 22, 53, 80 |
| esp-salon-temp | 10.10.20.60 | 24:0a:c4:60:00:60 | Espressif | iot | lwIP | 80 |
| esp-arrosage | 10.10.20.61 | 24:0a:c4:61:00:61 | Espressif | iot | lwIP | 80 |

| Conteneur | Image | Réseaux (IP) | État |
|---|---|---|---|
| caddy | caddy:2.10 | proxy .0.2 · bridge .0.2 | running, 80/443 publiés |
| adguard | adguard/adguardhome | bridge .0.3 · proxy .0.3 | running |
| portainer | portainer-ce:2.27 | bridge .0.4 | **exited** |
| grafana | grafana/grafana:12.3 | proxy .0.5 · monitoring .0.5 | running |
| prometheus | prom/prometheus:v3.8 | monitoring .0.6 · proxy .0.6 | running |
| node-exporter | prom/node-exporter | monitoring .0.7 | running |
| homeassistant | home-assistant:2026.12 | host (10.10.20.5) | running, **unhealthy** |
| omada-controller | mbentley/omada-controller | bridge .0.9 · proxy .0.9 · monitoring .0.9 | running |

Les MAC des conteneurs suivent le motif `02:42:ac:14:00:05` (pour 172.20.0.5).

**Topologie de la carte** : le hub sous-réseau relie tous les hôtes. `self` relie le sous-réseau
aux 3 hubs Docker (arêtes en pointillés) et au hub « host ». Chaque conteneur est relié à
**chacun** de ses réseaux : omada-controller a donc 3 arêtes. Place les étiquettes **sans
chevauchement**.

## Livrables

1. Le fichier OpenPencil.
2. **`design/tokens.json`**, au format *Design Tokens* (W3C DTCG), avec `$type` et `$value`,
   et cette structure exacte (elle sera convertie automatiquement en variables CSS
   `--color-bg`, `--color-node-subnet`, etc.) :
   ```json
   {
     "color": {
       "dark":  { "bg": {...}, "text": {...}, "panel": {...}, "node": { "subnet": {...}, "docker": {...}, "self": {...}, "gateway": {...}, "container-from": {...}, "container-to": {...}, "offline": {...} }, "category": { "router": {...}, "ap": {...}, "...": {} }, "status": { "success": {...}, "warning": {...}, "error": {...}, "info": {...} } },
       "light": { "...mêmes clés..." : {} }
     },
     "font":    { "family": { "sans": {...}, "mono": {...} }, "size": { "11": {...}, "...": {} }, "weight": {...}, "line-height": {...} },
     "radius":  { "sm": {...}, "md": {...}, "lg": {...}, "pill": {...} },
     "space":   { "1": {"$type":"dimension","$value":"4px"}, "...": {} },
     "shadow":  { "sm": {...}, "md": {...}, "lg": {...} },
     "blur":    { "panel": {"$type":"dimension","$value":"16px"} }
   }
   ```
   Les thèmes sombre et clair ont **exactement les mêmes clés**.
3. **Exports PNG en 2×** dans `design/exports/`, nommés ainsi :
   `00-tokens.png`, `01-nodes-edges.png`,
   `10-desktop-map.png`, `11-desktop-table.png`, `12-desktop-logs.png`, `13-desktop-settings.png`, `14-desktop-login.png`,
   `20-mobile-map.png`, `21-mobile-table.png`, `22-mobile-logs.png`, `23-mobile-settings.png`.
   Ajoute au minimum `30-desktop-map-light.png` pour le thème clair.

## Contraintes

- Tout ce qui est réalisable en CSS et dans Cytoscape. Pas d'effet 3D, pas d'illustration
  bitmap, pas de police autre qu'Inter et JetBrains Mono.
- Contraste **AA** pour tout le texte. Pas d'information portée **uniquement** par la couleur :
  l'état hors ligne se reconnaît aussi aux pointillés, et les niveaux du journal ont aussi un libellé.
- Textes de l'interface en **français**, avec les vraies données ci-dessus (pas de lorem ipsum).

Quand c'est terminé, montre-moi les exports, liste toute contrainte que tu n'as pas pu
respecter (et pourquoi), et **arrête-toi** : je dois valider avant l'implémentation.
