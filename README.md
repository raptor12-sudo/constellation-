# Constellation

**Voyez enfin ce qui vit sur votre réseau.**

Constellation est un petit tableau de bord que vous installez chez vous, par exemple sur un
Raspberry Pi. Il repère tous les appareils connectés à votre réseau (téléphones, ordinateurs,
imprimantes, objets connectés, conteneurs Docker…) et les affiche sur une **carte vivante**,
mise à jour en direct.

![Carte du réseau](design/exports/carte-clair.png)

- 🔎 **Il trouve tout seul** vos appareils, sans configuration.
- 🏷️ **Il les reconnaît** : fabricant, type (imprimante, téléphone, NAS…), système, services ouverts.
- 🗺️ **Il les dessine** sur une carte interactive, et dans un tableau qu'on peut trier et exporter.
- ⚡ **Il se met à jour en direct** : un nouvel appareil arrive, il apparaît et vous êtes prévenu.
- 🏠 **Tout reste chez vous** : aucune donnée envoyée sur Internet, aucun compte à créer.

> 📖 **Pour comprendre en détail ce que fait Constellation et comment il fonctionne sur le réseau**,
> lisez [**Constellation, expliqué simplement**](docs/FONCTIONNALITES.md).

> 🚧 **Projet en cours de développement.** Ce qui marche déjà : découverte des appareils, ports,
> systèmes, carte, tableau, journal, réglages et mises à jour. La détection des conteneurs Docker
> arrive dans la prochaine version.

---

## Installer sur un Raspberry Pi

**Ce qu'il vous faut** : un Raspberry Pi (3, 4 ou 5) avec **Raspberry Pi OS 64 bits**, branché à
votre réseau, et un accès en ligne de commande (écran-clavier ou SSH).

**1. Télécharger la dernière version**

```bash
curl -fsSLO https://github.com/raptor12-sudo/constellation-/releases/latest/download/constellation-pi-arm64.tar.gz
```

**2. Décompresser et installer**

```bash
tar xzf constellation-pi-arm64.tar.gz && cd constellation-pi-arm64 && sudo ./install.sh
```

**3. Ouvrir l'interface**

À la fin, le script affiche quelque chose comme :

```
Constellation est lancé : http://192.168.1.50:8080
Identifiant : admin
Mot de passe : Xk3v9QmT2pLw8RzA4nYe
```

Ouvrez cette adresse dans votre navigateur et connectez-vous. **Notez le mot de passe** : il
n'est affiché qu'une fois (il reste lisible dans `/etc/constellation.env` sur le Pi).

Au bout de quelques secondes, vos premiers appareils apparaissent. Le scan approfondi (ports et
systèmes) démarre une minute plus tard.

### Ce que fait l'installation

- Elle installe **nmap**, l'outil de scan réseau, s'il n'est pas déjà là.
- Elle crée un **service** qui démarre automatiquement avec le Pi et redémarre en cas de problème.
- Elle génère un **mot de passe aléatoire** et range la configuration dans `/etc/constellation.env`.
- Les données sont stockées dans `/var/lib/constellation`.

---

## Mettre à jour

```bash
sudo constellation-update
```

C'est tout. La commande vérifie s'il existe une nouvelle version, contrôle l'intégrité du
téléchargement, l'installe et redémarre le service. **Vos réglages et votre historique sont
conservés.**

---

## Commandes utiles

| Je veux… | Commande |
|---|---|
| voir si le service tourne | `systemctl status constellation` |
| suivre ce qu'il fait en direct | `journalctl -u constellation -f` |
| le redémarrer (après avoir changé la configuration) | `sudo systemctl restart constellation` |
| modifier la configuration | `sudo nano /etc/constellation.env` |
| le désinstaller (en gardant les données) | `sudo ./uninstall.sh` |
| le désinstaller complètement | `sudo ./uninstall.sh --purge` |

### Les réglages principaux (`/etc/constellation.env`)

| Variable | Par défaut | À quoi ça sert |
|---|---|---|
| `PORT` | `8080` | le port de l'interface web |
| `AUTH_PASSWORD` | généré | le mot de passe de connexion (identifiant `admin`) |
| `SCAN_SUBNETS` | vide (détection automatique) | les réseaux à surveiller, par exemple `192.168.1.0/24,192.168.10.0/24` |
| `FASTSCAN_INTERVAL` | `300` | secondes entre deux découvertes rapides |
| `DEEPSCAN_INTERVAL` | `3600` | secondes entre deux scans approfondis |
| `DEEPSCAN_TOP_PORTS` | `200` | nombre de ports testés par appareil |
| `STALE_DAYS` | `7` | jours avant d'oublier un appareil disparu |
| `DEMO` | `false` | `true` pour afficher un réseau simulé, sans rien scanner |

La plupart de ces réglages se changent aussi **depuis l'interface** (roue dentée), sans redémarrer.

---

## ⚠️ Sécurité, en deux phrases

Constellation connaît l'inventaire complet de votre réseau : **ne l'exposez jamais directement
sur Internet**. Pour y accéder de l'extérieur, passez par un VPN (WireGuard, Tailscale, NetBird…)
ou un reverse proxy HTTPS. Et ne scannez que des réseaux qui vous appartiennent.

Les détails sont dans la [section sécurité du guide](docs/FONCTIONNALITES.md#13-la-sécurité).

---

## Aperçu

| Thème clair | Thème sombre |
|---|---|
| ![Carte, thème clair](design/exports/carte-clair.png) | ![Carte, thème sombre](design/exports/carte-sombre.png) |
| ![Fiche d'un appareil](design/exports/details.png) | ![Inventaire](design/exports/tableau.png) |

Sur téléphone :

![Version mobile](design/exports/mobile.png)

---

## Pour les développeurs

<details>
<summary>Lancer en local, publier une version</summary>

**Lancer en mode démo** (aucun scan réel, ni nmap ni Docker nécessaires) :

```bash
cd frontend && npm ci && npm run build
```

```bash
cd ../backend && DEMO=true cargo run
```

Puis ouvrez http://localhost:8080. Pour travailler sur l'interface avec rechargement à chaud :
`npm run dev` dans `frontend/` (http://localhost:5173).

**Publier une nouvelle version** :

1. Changer `version` dans `backend/Cargo.toml` (par exemple `0.2.0`).
2. Committer et pousser sur `main`.

GitHub Actions voit qu'aucune release `v0.2.0` n'existe : il compile l'interface puis les
programmes pour Raspberry Pi (arm64) et Linux (x86_64), crée le tag et publie la release. Les Pi
la récupèrent avec `sudo constellation-update`.

**Documents de référence** :

- [`SPEC.md`](SPEC.md) : le cahier des charges complet ;
- [`DECISIONS.md`](DECISIONS.md) : les choix techniques et leurs raisons ;
- [`CLAUDE.md`](CLAUDE.md) : les conventions et commandes du projet.

**Technologies** : Rust (axum, tokio, rusqlite), nmap, TypeScript sans framework, Vite,
Cytoscape.js, icônes Lucide.

</details>
