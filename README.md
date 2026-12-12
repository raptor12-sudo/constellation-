# Constellation

Tableau de bord auto-hébergé de découverte réseau et Docker : hôtes, conteneurs, IP, MAC,
ports, réseaux et OS, sur une carte vivante.

![Carte du réseau](design/exports/carte-clair.png)

> 🚧 En cours de développement : voir `SPEC.md` pour le cahier des charges et `DECISIONS.md`
> pour les choix techniques. Le scan Docker arrive en phase 4 ; l'image Docker et le README
> complet en phase 5.

## Installation sur Raspberry Pi (Raspberry Pi OS 64 bits)

```bash
curl -fsSLO https://github.com/raptor12-sudo/constellation-/releases/latest/download/constellation-pi-arm64.tar.gz
tar xzf constellation-pi-arm64.tar.gz && cd constellation-pi-arm64 && sudo ./install.sh
```

Le script installe nmap si besoin, crée le service `constellation` (démarrage automatique)
et affiche l'adresse, l'identifiant `admin` et un mot de passe généré. La configuration est
dans `/etc/constellation.env`.

## Mise à jour

```bash
sudo constellation-update
```

La commande compare la version installée à la dernière release GitHub, vérifie l'empreinte
SHA-256 de l'archive, remplace le binaire et redémarre le service. La configuration et les
données (`/var/lib/constellation`) sont conservées.

## Publier une nouvelle version

1. Mettre à jour `version` dans `backend/Cargo.toml` (par exemple `0.2.0`).
2. Committer et pousser sur `main`.

Le workflow `Release` voit qu'aucune release `v0.2.0` n'existe : il construit les binaires arm64
et x86_64 (frontend inclus), crée le tag et publie la release. Il peut aussi être lancé à la main
depuis l'onglet *Actions*.

## Développement

Fonctionnalités et fonctionnement réseau : [`docs/FONCTIONNALITES.md`](docs/FONCTIONNALITES.md).

Voir `CLAUDE.md` (commandes) : `DEMO=true cargo run` dans `backend/` lance un réseau simulé.
