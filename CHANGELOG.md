# Nouveautés de Constellation

Chaque version publiée a sa section. `sudo constellation-update` affiche les sections des
versions installées par la mise à jour.

## 0.17.0

**À savoir avant la mise à jour**

- **Un mot de passe est maintenant toujours demandé.** Si vous en aviez un, il ne change pas. Sinon, la
  page « Premier démarrage » demande un code, écrit dans le journal du service
  (`sudo journalctl -u constellation` ou `docker logs constellation`).
- Vos **scripts** qui utilisaient un jeton `Bearer` ou `?token=` doivent passer par le cookie de session.
- Derrière un **reverse proxy**, transmettez l'en-tête `Host` d'origine, port compris (nginx :
  `proxy_set_header Host $http_host;`).
- Constellation ne peut plus être affiché dans le cadre (*iframe*) d'une autre page.
- Un retour à la 0.16 remet en vigueur `AUTH_PASSWORD` : sans valeur, elle démarre sans protection.

**Nouveautés**

- **Carte interactive** : zoom, déplacement, filtres, chemin d'un appareil jusqu'à Internet.
- **Omada** : ports des switchs avec leur vitesse et le PoE, radios des points d'accès, liens WAN et
  débit moyen entre deux scans, dans la fiche de chaque équipement.
- **Connexion** : « Rester connecté » pendant 30 jours, liste des sessions ouvertes que l'on peut
  fermer, changement du mot de passe dans Réglages, et `constellation reset-password` en cas d'oubli.
- **Téléphone** : Conteneurs et Supervision s'affichent en fiches. Textes plus contrastés, et noms
  longs lisibles en entier.

**Sécurité et fiabilité**

- **Certificat du contrôleur Omada** retenu à la première connexion : s'il change, la connexion est
  refusée et le journal explique quoi faire (`OMADA_CERT_SHA256`).
- **Notifications** : si vous changez l'adresse d'un serveur, son jeton est redemandé.
- **Docker** : le nouveau `docker-compose.yml` ne donne à Constellation qu'un accès filtré, en lecture,
  à Docker. Les anciens fichiers continuent de marcher.
- `TRUSTED_PROXIES` : derrière un reverse proxy, les échecs de connexion sont comptés par visiteur.
- **Mise à jour de nuit** : une version que vous avez quittée, ou qui n'a pas démarré, n'est plus
  réinstallée. Pour l'installer quand même : `sudo constellation-update`.
- La **capture du trafic** marche de nouveau avec les versions récentes de systemd.

## 0.16.0

- **Nouvelle carte du réseau** : un arbre qui part de la passerelle et descend par switch, port et
  point d'accès. Noms et adresses se lisent sans zoomer, sur téléphone aussi. En haut, les chiffres
  clés ; à droite, l'appareil choisi et ce qu'il y a à traiter ; dessous, la liste des appareils.
- **États plus clairs**, par forme et par couleur : en ligne, en panne, **coupé** (l'équipement auquel
  il est branché est en panne), absent, nouveau. Les branchements inconnus sont rangés à part, par
  sous-réseau : la carte reste utile sans contrôleur Omada.
- **Omada** : le dernier branchement connu d'un appareil disparu est conservé et signalé comme tel.
- **Vue d'ensemble** : elle commence par ce qu'il y a à traiter, le plus urgent d'abord.
- **Alertes** : « Ignorer » remplace « Vue » (les alertes déjà vues deviennent ignorées), et une alerte
  ignorée peut être rétablie. **Maintenance** d'un appareil pendant 1, 4 ou 24 h : ses alertes sont
  enregistrées mais pas envoyées, sauf celles de sécurité. Celles encore ouvertes à la fin sont
  envoyées ; une alerte terminée entre-temps n'envoie pas de message « résolu ».
- **Recherche globale** : `Ctrl K` depuis toutes les pages.
- **Interface** : des onglets remplacent la barre latérale, nouvelles couleurs, police IBM Plex.
  L'ancienne carte en graphe, son zoom et les raccourcis `f` et `r` disparaissent.
- **Mises à jour plus sûres** : la base est copiée avant chaque mise à jour et remise avec l'ancien
  programme en cas d'échec et, si nécessaire, lors d'un retour en arrière. Une version n'est publiée
  que si tous les tests passent. L'arrêt du service ne coupe plus une écriture en cours.
- Note : le passage à la 0.16.0 est encore fait par l'ancien script, **sans copie de la base**. Pour en
  garder une, suivez « Mise à jour » dans le README avant de le lancer.

## 0.15.0

- **Notifications** (Réglages → Notifications) : les alertes partent vers **ntfy** (application
  pour téléphone, ntfy.sh ou votre serveur), **Gotify** ou un **webhook** JSON (Home Assistant,
  n8n, Node-RED, services de discussion…). Choix du niveau envoyé, message facultatif quand une
  alerte se résout, lien vers votre Constellation. Les alertes rapprochées partent dans un seul
  message, un bouton Tester vérifie chaque canal. Les jetons ne sont jamais réaffichés.
  Rien n'est envoyé tant qu'aucun canal n'est activé.
- Page Alertes : bouton « Téléphone et webhooks » vers ces réglages.
- **Image Docker** pour amd64 et arm64 : `ghcr.io/raptor12-sudo/constellation` et un
  `docker-compose.yml` prêt à l'emploi (réseau de l'hôte, lecture seule, deux capacités
  seulement). Dans Docker, Réglages → Mise à jour donne la commande
  `docker compose pull && docker compose up -d`.
- Les journaux n'ont plus de codes couleur hors d'un terminal (`docker logs`, journalctl).

## 0.14.0

- **Mise à jour depuis l'interface** (Réglages → Mise à jour) : version installée et ses
  nouveautés, bouton « Rechercher une mise à jour » (contacte github.com seulement quand vous le
  demandez), notes des versions à installer, bouton « Mettre à jour » avec le suivi en direct,
  et retour à la **version précédente** en un clic. La page se recharge seule sur la nouvelle
  version. Il faut une installation Raspberry Pi (systemd, service lancé en root) et un mot de
  passe (`AUTH_PASSWORD`) ; sinon la page explique pourquoi et donne la commande à lancer.
- Activer ou couper la **mise à jour automatique de nuit** depuis la même page.
- Option « Vérifier les nouvelles versions » (ou `UPDATE_CHECK=true`) : une vérification par
  jour, et un rappel en bas de la barre latérale quand une version est disponible.
- `sudo constellation-update --rollback` remet la version précédente.
- **Nouveau style d'interface**, sobre et neutre : barre latérale groupée (Réseau, Analyse,
  Système) et repliable, contenu dans un panneau encadré, fil d'Ariane, utilisateur et version en
  bas de la barre, palette gris neutre, thème qui suit celui du système au premier lancement.
- Note : le passage à la 0.14.0 se fait encore avec `sudo constellation-update` ; les suivantes
  pourront se faire depuis l'interface.

## 0.13.0

- Navigation en **dix sections** dans une barre latérale : Vue d'ensemble, Appareils, Carte du
  réseau, Scanner de ports, Supervision, Trafic, Sécurité, Alertes, Historique des scans,
  Réglages. Le Journal reste en bas. Sur téléphone : Accueil, Appareils, Carte, Alertes et
  « Plus ».
- **Vue d'ensemble** : hôtes en ligne, conteneurs, ports, alertes, score de sécurité,
  disponibilité sur 24 h, réseaux actifs, derniers scans et ce qu'il faut traiter en priorité.
- **Supervision** : disponibilité de chaque hôte (1 h, 24 h, 7 jours), nombre de coupures, et
  temps de réponse (latence mesurée par nmap à chaque scan de découverte : dernière, moyenne,
  p95, courbe).
- **Trafic** avec **tcpdump** (option, Réglages → Fonctionnalités, ou `TRAFFIC_CAPTURE=true`) :
  chaque paquet vu par l'interface (heure, source → destination, protocole, service, taille),
  les flux (qui parle à qui, sur quel port, quel volume), protocoles, services, machines les
  plus actives, part locale / Internet et volume minute par minute. Seuls les en-têtes sont lus,
  jamais le contenu ; rien n'est écrit sur disque. Sur un réseau avec un switch, la machine ne
  voit que son propre trafic, la diffusion et le multicast : pour tout voir, un port miroir
  (SPAN) ou une installation sur le routeur. La mise à jour installe tcpdump s'il manque.
- **Sécurité** : constats tirés des scans (ports risqués comme Telnet, SMB, RDP ou l'API
  Docker, certificats expirés ou proches de l'expiration, conteneurs privilégiés ou avec le
  socket Docker, conflits de ports, appareils non validés, interface sans mot de passe), chacun
  avec une recommandation, et un score indicatif.
- **Scanner de ports** : scan approfondi ciblé sur les IP de votre choix, en plus de
  l'inventaire des ports.
- **Historique des scans** : chaque scan, son déclenchement, sa durée et son résultat.
- **Réglages** devient une page, avec une section **Compte et accès** (un seul compte,
  configuré par `AUTH_USERNAME` / `AUTH_PASSWORD`).
- Appareils, Conteneurs et Services web sont regroupés dans la section Appareils (sous-onglets).
  Les anciennes adresses (`#/table`) restent valables.

## 0.12.0

- Nouveaux onglets : **Appareils**, **Conteneurs**, **Ports** et **Services web** ont chacun leur
  page (avant, sous-vues du Tableau). Sur téléphone : Carte, Appareils, Conteneurs, Alertes et
  un menu « Plus » pour le reste.
- **Réglages → Fonctionnalités** : découverte mDNS/SSDP, mises à jour des images Docker et
  actions sur les conteneurs s'activent depuis l'interface, sans toucher aux variables
  d'environnement. Les actions sur les conteneurs demandent un mot de passe (`AUTH_PASSWORD`).
- La carte ne montre plus que les réseaux où Constellation est branché et les appareils actifs :
  si le Raspberry Pi change de réseau, l'ancien disparaît de la carte. Pour le revoir :
  Filtres → « Anciens réseaux et hors ligne », ou Réglages → Affichage.
- Vue **topologie** par défaut (Internet, passerelle, switchs, appareils), plus lisible.
- Lisibilité : textes secondaires plus contrastés (clair et sombre), noms plus grands sur la
  carte, liens plus visibles, légende repliée par défaut.
- Les alertes arrivées ensemble ne s'empilent plus : une seule notification les résume, et les
  alertes « info » restent dans la page Alertes.
- Cliquer un appareil dans un tableau ouvre sa fiche sur place (bouton « Sur la carte » pour
  le situer).
- Téléphone : la barre d'onglets ne déborde plus, bandeau d'avertissement raccourci, outils de
  la carte en ligne.

## 0.11.0

- Nouvelle vue **Tableau → Ports**, inspirée de portracker : tous les ports connus au même
  endroit. Ports en écoute sur cette machine avec le nom du programme (lus dans `/proc`), ports
  publiés par les conteneurs (même arrêtés), ports internes des conteneurs (déclarés mais non
  publiés), ports trouvés par le scan réseau.
- Détection des conflits : deux programmes ou conteneurs qui demandent le même port sur la même
  machine (par exemple un conteneur arrêté qui ne pourra pas redémarrer).
- Recherche de ports libres sur cette machine, en TCP ou UDP, à partir du port de votre choix.
- Filtres par origine et « Conflits seulement ».

## 0.10.0

- Mises à jour d'images (option `IMAGE_UPDATE_CHECK=true`, désactivée par défaut) : badge
  « Mise à jour » dans la vue Conteneurs et dans la fiche du conteneur, bouton « Vérifier les
  mises à jour ». Seul le digest du manifeste est demandé au registre, au plus toutes les 6 h.
- Actions sur les conteneurs (option `DOCKER_ACTIONS=true`, désactivée par défaut) : démarrer,
  arrêter, redémarrer et mettre à jour (nouvelle image, même configuration, retour à l'ancien
  conteneur en cas d'échec). Confirmation avant chaque action, résultat dans le journal.
- Le tableau ne déborde plus de la fenêtre : il défile dans son cadre.

## 0.9.0

- Mise à jour réparée : `constellation-update` ne passe plus par l'API GitHub (limitée à 60
  appels par heure, d'où l'erreur 403) mais par le lien « dernière version » de GitHub.
- Après chaque mise à jour, la liste des nouveautés de toutes les versions installées s'affiche.
  Elle est aussi copiée dans `/usr/local/share/doc/constellation/CHANGELOG.md`.

## 0.8.0

- Plusieurs hôtes Docker, avec les variables de dockpeek (`DOCKER_HOST_N_URL`,
  `DOCKER_HOST_N_NAME`, `DOCKER_HOST_N_PUBLIC_HOSTNAME`) : socket local et API distantes
  (socket proxy en TCP).
- Les réseaux et conteneurs d'un hôte distant sont rattachés à sa machine sur la carte. Les
  conteneurs distants ne sont pas analysés par nmap.
- Un hôte Docker injoignable n'empêche pas de lire les autres.
- Colonne « Hôte » dans la vue Conteneurs dès qu'il y a plusieurs hôtes.

## 0.7.0

- Vue **Tableau → Conteneurs** : accès en un clic aux ports publiés, routes Traefik, projet,
  état, lien vers la page de l'image sur son registre.
- Journaux des conteneurs en direct : filtre, pause, horodatage, téléchargement. Rien n'est
  enregistré.
- Libellés `constellation.*` (les `dockpeek.*` sont acceptés) : lien, ports en https, ports en
  plus, étiquettes, regroupement des plages de ports.

## 0.6.0

- Découverte mDNS (Bonjour) et SSDP (UPnP) : modèle, fabricant et services annoncés par les
  appareils, avec une section « Annonces réseau » dans leur fiche.
- Ce que les appareils annoncent sert à leur catégorie (imprimante, TV, routeur, objet
  connecté…) et à leur nom quand ils n'ont pas de nom DNS.
- `LAN_DISCOVERY=false` désactive cette découverte.

## 0.5.0

- Certificats TLS des appareils : émetteur, noms, date d'expiration, avec des alertes à J-30,
  J-7 et J-1.
- Inventaire des interfaces web : titre de la page, serveur, empreinte du favicon (vue
  **Tableau → Services web**).

## 0.4.0

- Centre d'alertes : machine critique injoignable, service arrêté, port sensible ouvert,
  appareil inconnu sur un réseau critique, conflit d'IP, usurpation ARP de la passerelle.
- Notifications du navigateur (rien ne sort de Constellation).
- Couleurs de la carte selon les alertes réelles.
- Détection des adresses MAC privées et des équipements Proxy-ARP.

## 0.3.0

- Notes, responsable, étiquettes et machines critiques.
- Historique par appareil, appareils à valider, réveil Wake-on-LAN.
- Raccourcis vers l'interface web et SSH, export `~/.ssh/config`.
