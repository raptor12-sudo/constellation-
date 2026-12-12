# Rapport d'audit architectural — PR #1 « Hybrid service discovery & plugin architecture »

| | |
|---|---|
| Objet | [raptor12-sudo/constellation-#1](https://github.com/raptor12-sudo/constellation-/pull/1), branche `docs/service-discovery-plugin-architecture` → `main` |
| Tête de PR auditée | `2480a21` (10 commits, base `a4d6ba5`) |
| `main` audité | `a4d6ba5` (v0.1.0) |
| Date | 2026-12-12 |
| Périmètre | Les 10 documents modifiés, la spécification existante (`docs/platform/*`), le code Rust et TypeScript, le schéma SQLite, l'API, le déploiement Pi |
| Nature | Audit uniquement. Aucun code, dépendance, migration ou configuration modifié ; la PR n'est pas fusionnée |

Légende des statuts : **IMPLEMENTED**, **PARTIALLY_IMPLEMENTED**, **STUB** (code présent qui
simule ou refuse), **PLANNED** (décrit dans la spécification, aucun code), **MISSING** (ni code
ni plan suffisant), **UNKNOWN** (non vérifiable dans cet audit).

---

## 1. Executive summary

La PR est **une PR de documentation pure** : 10 fichiers, +715 lignes, aucune ligne de code. Elle
est fusionnable sans conflit et sa CI est verte (3 exécutions vérifiées sur `2480a21`, `ec70254`,
`0155fd4`).

Sur le fond, ses principes sont bons et cohérents avec la spécification de la phase 0 :

- un seul moteur de découverte ;
- un fingerprinting qui consomme des observations ;
- des imports qui passent par la réconciliation ;
- des écritures réservées au moteur d'opérations ;
- un catalogue optionnel et sorti du chemin critique ;
- pas de chargement de bibliothèques natives.

En revanche, **deux prémisses sont fausses ou non tenables en l'état** :

1. **Le « contrat `DiscoveryAdapter` existant » n'existe pas.** Le backend ne contient aucun trait
   (`grep 'trait' backend/src` ne renvoie rien). `DiscoveryAdapter` est une esquisse marquée
   « Sketch only » dans `INTEGRATION_STRATEGY.md` §1. La PR propose de bâtir un contrat RPC
   *stable et public* pour des plugins communautaires au-dessus d'une interface qui n'a jamais
   été implémentée ni éprouvée.
2. **L'isolation promise aux plugins externes n'est pas atteignable avec la conception décrite.**
   Un simple processus enfant hérite du réseau, du système de fichiers et de l'identité du
   service, et **le service tourne aujourd'hui en `root`** (`deploy/pi/constellation.service`).
   L'affirmation « l'hôte médie chaque destination réseau » (SECURITY §10.2) suppose un bac à
   sable du système d'exploitation et des entrées-sorties relayées par l'hôte, deux choses que
   la PR ne spécifie pas.

S'y ajoutent des incohérences de modèle qui doivent être corrigées avant d'implémenter :

- `service_endpoint` impose une adresse d'interface, donc un appareil ;
- `service` n'accepte qu'un seul service par port ;
- les statuts de fingerprinting et les niveaux d'assertion forment deux systèmes de priorité
  sans correspondance définie ;
- `IntegrationConnector` et `integration_sync_run` dupliquent l'adaptateur de découverte et la
  table `discovery_run` ;
- les permissions utilisées par l'API sont absentes du catalogue RBAC ;
- les machines à états des plugins et des intégrations se contredisent d'un document à l'autre.

Enfin, l'audit du code révèle une **faiblesse préexistante, indépendante de la PR, qui bloque
SD-5** : les cibles manuelles d'un scan approfondi acceptent n'importe quelle IPv4, y compris
publique (`backend/src/api/scans.rs`), et les sous-réseaux des réglages ne sont pas limités aux
plages privées.

**Décision : APPROVED_WITH_CONDITIONS** (justification au §15).

- La direction HYBRID, ALL, COMMUNITY est acceptable.
- Le fingerprinting en tant que consommateur d'observations, et le registre local des
  descripteurs intégrés, peuvent avancer après les corrections HIGH du modèle.
- Le runtime de plugins externes et le catalogue communautaire **ne doivent pas être implémentés**
  avant que les deux CRITICAL soient levés.

---

## 2. État réel du dépôt

### 2.1 Branches et PR

| Élément | Constat | Vérification |
|---|---|---|
| Branche active de l'audit | `docs/architecture-audit-report`, créée depuis `main@a4d6ba5` pour ce seul rapport | `git branch --show-current` |
| PR #1 | Ouverte, non fusionnée, base `main`, tête `2480a21` | API GitHub publique |
| Diff | Uniquement `docs/platform/*.md` (10 fichiers). **0 fichier** sous `backend/`, `frontend/`, `deploy/`, `.github/` | `git diff --stat main...PR -- backend frontend deploy .github` |
| Base de la PR | `a4d6ba5` = `main` actuel, donc pas de dérive | `git merge-base` |
| CI de la PR | Succès sur 3 commits | API Actions |
| Tests sur `main` | 48 tests unitaires et 9 d'intégration passent ; clippy et fmt propres | Exécutés dans la même session, avant cet audit |

### 2.2 Inventaire fonctionnel vérifié dans le code

| Capacité | Statut | Preuve |
|---|---|---|
| Découverte d'hôtes ICMP + ARP | IMPLEMENTED (via nmap) | `scan/nmap.rs::fast_args` (`-sn -T4 --max-retries 1`) |
| Scan TCP SYN / connect | IMPLEMENTED (via nmap) | `deep_args` : `-sS` si root, sinon `-sT` (`is_root`) |
| Détection de service et de version | IMPLEMENTED (nmap `-sV --version-light`) | `Port{service, product, version}`, fixtures `nmap_deep_*.xml` |
| Détection d'OS | IMPLEMENTED (root uniquement) | `OsGuess{name, family, accuracy}` |
| Classification d'appareil | IMPLEMENTED | `classify.rs` (rôle → ports → fabricant → OS), 4 tests |
| **Fingerprinting au sens de la PR** (évaluations, preuves, versions de règles) | **PARTIALLY_IMPLEMENTED** | nmap `-sV`/`-O` + `classify.rs` produisent des identifications, mais sans évaluation, sans historique et sans provenance |
| UDP | MISSING | aucun argument `-sU` |
| SNMP, LLDP, CDP, FDB, routes | PLANNED | aucun code |
| Docker | **STUB** côté collecte, IMPLEMENTED côté ingestion | `scan/docker.rs` renvoie `Unavailable` ; `ingest_docker` + 5 tests |
| Mode démo | IMPLEMENTED (simulation) | `scan/demo.rs`, qui passe par la vraie ingestion |
| Proxmox, Omada | PLANNED | aucun code |
| IPv6 | STUB | colonne `interfaces.ipv6`, jamais remplie par nmap |
| **Trait `DiscoveryAdapter`** | **MISSING** (esquisse documentaire seulement) | aucun `trait` dans `backend/src` |
| Contrats Rust existants | IMPLEMENTED | Structures de résultat `FastResult`, `DeepResult`, `DockerResult`, `HostObs`, `DeepHost`, `ContainerObs`, `Port`, `OsGuess`, `LocalInfo` ; fonctions libres `nmap::run`, `netinfo::gather` ; `Runner::start(ScanType, trigger, targets)` avec 3 types figés |
| Autorisation de périmètre | PARTIALLY_IMPLEMENTED | CIDR ≥ /16 (`config::parse_subnet`), réduction à `MIN_AUTO_PREFIX`, 1 à 256 cibles IPv4. **Pas** d'approbation, **pas** de contrôle des plages privées, **pas** de contrôle « cible ∈ sous-réseaux configurés » pour les cibles manuelles |
| Privilèges | IMPLEMENTED (binaire root / non-root) | `nmap::is_root` |
| Timeouts | PARTIALLY_IMPLEMENTED | `--host-timeout 120s` sur le scan approfondi seulement ; **aucun** délai global sur un processus nmap |
| Annulation | PARTIALLY_IMPLEMENTED | `kill_on_drop(true)`, `JoinSet` interrompu à l'arrêt ; **pas** d'annulation par tâche ni par API |
| Concurrence | PARTIALLY_IMPLEMENTED | un scan par type (sinon 409), lots de 16 (`DEEP_BATCH`) |
| Retries | PARTIALLY_IMPLEMENTED | `--max-retries` de nmap ; aucune reprise au niveau tâche |
| Normalisation | IMPLEMENTED (par type de scan) | `nmap_xml.rs`, `normalize_mac` |
| Provenance | MISSING | la table `scans` ne garde que le type, le déclencheur et le résumé |
| Confiance | PARTIALLY_IMPLEMENTED | `os_accuracy` seulement |
| Observations historisées | MISSING | état écrasé ; `first_seen`/`last_seen` seulement |
| RBAC, coffre de secrets, audit, TLS, opérations | MISSING (PLANNED) | auth mono-utilisateur, journal circulaire |
| Plugins, registre, Integration Manager, catalogue | MISSING (PLANNED par la PR) | — |
| Service sans root | MISSING | `User=root` dans le fichier systemd |
| Image Docker | STUB | `Dockerfile` et compose sont des espaces réservés |
| Comportement sur un vrai Raspberry Pi | **UNKNOWN** | binaire arm64 testé uniquement sous qemu ; aucune mesure sur matériel réel |
| Rendu GitHub des blocs `~~~mermaid` de la PR | **UNKNOWN** | syntaxe validée par `mermaid.parse` (4 diagrammes OK), rendu GitHub non vérifié |

---

## 3. Résultat de l'analyse de la PR

| Commit | Document | Apport | Appréciation |
|---|---|---|---|
| `ca2fe0d` | PRODUCT_REQUIREMENTS §7 | Décisions HYBRID/ALL/COMMUNITY, UC11–UC16, exigences SD/FP/PLUG/INT, critères | Bonne base, identifiants cohérents (renvoie correctement à DISC-1, DISC-2, INV-5) |
| `70730df` | TECHNICAL_REQUIREMENTS §6 | Responsabilités, flux, contrats, pipeline, manifeste, runtime, cycles de vie, sécurité, livraison | Document central ; contient les contradictions H1, H2, H9 et la prémisse C1 |
| `92459e6` | DOMAIN_MODEL §10 | 8 concepts, 8 règles | Concepts justes ; ne résout pas le rattachement endpoint/appareil (H3) |
| `0155fd4` | DATABASE_DESIGN §7 | 10 tables candidates | Plusieurs tables prématurées ou redondantes (M2, H2) |
| `cc963fc` | API_DESIGN §7 | Ressources candidates | Permissions absentes du RBAC, autorisation non séparée (H7) |
| `057de71` | SECURITY_ARCHITECTURE §10 | Confiance ≠ permission, isolation, SSRF, audit | Bonnes règles ; isolation non spécifiée (C2) ; chaîne d'approvisionnement incomplète (H12) |
| `ec70254` | INTEGRATION_STRATEGY §5 | Classes de plugins, manifeste, cycle de vie, catalogue | Cycle de vie fusionné, en contradiction avec TECHNICAL §6.8 (H9) |
| `e58c102` | DEPLOYMENT_ARCHITECTURE §7 | Runtime désactivé sur Edge, catalogue optionnel | Bon ; ne couvre pas les collecteurs ni le profil conteneur (M7, M8) |
| `6c5879a` | DEVELOPMENT_ROADMAP §9 | Surcouche de jalons | Ordre globalement réaliste ; runtime et catalogue sans phase (M9) |
| `2480a21` | ARCHITECTURE_DECISIONS | ADR-019, ADR-020 | ADR-019 regroupe quatre décisions (M10) ; l'index n'est pas mis à jour (L1) |

**Points forts de la PR :**
- elle n'affirme jamais qu'une fonction est implémentée ;
- elle refuse le chargement natif et les brokers ;
- elle garde le catalogue hors du chemin critique ;
- elle sépare confiance et permission ;
- elle protège le principe « aucun appel sortant par défaut » (synchronisation du catalogue en
  opt-in).

---

## 4. Cohérence documentaire

| # | Constat | Documents | Gravité |
|---|---|---|---|
| D1 | La PR qualifie `DiscoveryAdapter` d'« existant » et évoque ses « implémentations existantes » : il n'y en a aucune | INTEGRATION §5.1, TECHNICAL §6.1/§6.3, ADR-019 « extend existing adapter contracts » | CRITICAL (C1) |
| D2 | Le fingerprinting « ne sonde pas » (FP-1, ADR-020), mais TECHNICAL §6.5 étape 4 « apply deeper or authenticated identification » décrit une sonde. FP-3 (métadonnées HTTP/TLS) exige des requêtes actives dont le propriétaire n'est pas désigné | PRODUCT §7.4, TECHNICAL §6.5, ADR-020 | HIGH (H1) |
| D3 | « DiscoveryAdapter reste la seule abstraction d'exécution » (INTEGRATION §5.1, SD-1), mais `IntegrationConnector::collect → ObservationBatch` en crée une seconde, et `integration_sync_run` double `discovery_run` | TECHNICAL §6.3, DATABASE §7 | HIGH (H2) |
| D4 | Trois machines à états déclarées séparées (TECHNICAL §6.8), mais fusionnées en une chaîne aux noms différents dans INTEGRATION §5.4 | TECHNICAL §6.8, INTEGRATION §5.4 | HIGH (H9) |
| D5 | Catalogue : `verified or rejected → published` implique que « publié ⇒ vérifié », alors que TECHNICAL §6.8 et SECURITY §10.1 disent que la publication n'implique pas la vérification | TECHNICAL §6.8, SECURITY §10.1, PLUG-4 | HIGH (H9) |
| D6 | Statuts FP-5 (`candidate…confirmed/rejected`) contre niveaux d'assertion (`observed < inferred < imported < manual_verified`) : aucune correspondance | PRODUCT FP-5/FP-7, DOMAIN §2 et §10 | HIGH (H5) |
| D7 | Permissions `plugins.read`, `plugins.manage`, `integrations.read`, `integrations.manage` utilisées par l'API mais absentes du catalogue SECURITY §3 | API §7, SECURITY §3 | HIGH (H7) |
| D8 | `service_endpoint(interface_address_id NOT NULL)` contredit « un endpoint peut exister sans identité d'appareil » | DATABASE §3.3, DOMAIN §10 règle 1, SD-2, critère §7.8 | HIGH (H3) |
| D9 | Le fingerprinting existant (nmap `-sV`/`-O`, `classify.rs`) n'est pas mentionné : risque de deux classifieurs | PRODUCT §7.4, TECHNICAL §6.5 | MEDIUM (M1) |
| D10 | ALL inclut cloud et Kubernetes, que la phase 0 classait P3 et reportait : à clarifier comme vision, pas comme engagement | PRODUCT §6, §7.1 ; INTEGRATION §2 | MEDIUM (M11) |
| D11 | L'index des ADR (tableau en tête), l'index `README.md`, la matrice PRODUCT §4 et le tableau technologique TECHNICAL §4 ne reflètent pas les ajouts | ARCHITECTURE_DECISIONS, README, PRODUCT §4, TECHNICAL §4 | LOW (L1) |
| D12 | Titre « ## 9. » dans une feuille de route structurée en « Phase N » ; blocs `~~~mermaid` alors que le reste utilise ` ``` ` | DEVELOPMENT_ROADMAP, TECHNICAL | LOW (L2) |
| D13 | Omada passe de « API constructeur P2, phase 6+ » (INTEGRATION §2) à « lecture seule, phases 3–5 » sans mise à jour du tableau §2 | INTEGRATION §2 et §5.6, ROADMAP §9 | LOW (L3) |

**Identifiants :** SD-1..10, FP-1..9, PLUG-1..10, INT-1..10 et UC11–16 sont uniques et sans
collision avec DISC, INV, TOPO, IPAM, MON, CFG, OPS, SEC, AUTO, SITE et COL. Les renvois vers
DISC-1, DISC-2 et INV-5 sont corrects. **Décision prématurée :** figer un « host contract stable »
et un catalogue public avant d'avoir un seul adaptateur interne derrière un trait.

---

## 5. Audit du modèle de domaine

### 5.1 Réponses aux questions obligatoires

**1. Le modèle Service et ServiceEndpoint suffit-il ?** Non, deux corrections locales sont
nécessaires.

- (a) **Rattachement.** `service_endpoint` doit pouvoir exister sur une adresse, avant qu'un
  appareil soit réconcilié, et sur une adresse partagée (VIP, VRRP, anycast). Correction minimale :
  - colonnes `vrf_id` et `addr_bin` ;
  - unicité `(org, vrf_id, addr_bin, proto, port)` ;
  - `interface_address_id` rendu **nullable**, résolu par la réconciliation.
  Les endpoints désignés par nom DNS ou URL (API Proxmox, Omada) appartiennent à
  `integration_connection`, pas à `service_endpoint`.
- (b) **Multiplicité.** `service UNIQUE(endpoint_id)` interdit plusieurs applications derrière un
  même port (reverse proxy en 443 avec vhost ou SNI), ce que l'objectif ALL rend courant.
  Correction : `service` est unique sur `(endpoint_id, locator)`, où `locator` est vide par défaut
  ou porte le SNI ou l'hôte HTTP.

**2. Où stocker les preuves de fingerprinting ?** Dans les **observations existantes**, avec de
nouveaux types (`banner`, `http_meta`, `tls_cert`, `ssh_ident`, `snmp_system`, `api_meta`) et une
charge utile typée et réduite. Il ne faut **pas** de table `ServiceEvidence` ni
`ServiceObservation` séparée, ce qui dupliquerait `observation`.

Le lien se fait par `fingerprint_assessment_evidence(assessment_id, observation_id NULL,
evidence_digest, summary_redacted)`. Le condensat et le résumé survivent à la purge des
observations (7 jours sur Edge) : voir M4.

**3. Plusieurs services sur un même équipement ?** Device → Interface → InterfaceAddress →
ServiceEndpoint (adresse, proto, port) → Service (locator). Un équipement a N adresses, une
adresse N endpoints, un endpoint N services (par locator). Le *type* d'appareil (`classify`) reste
une évaluation au niveau du device, distincte des évaluations de service.

**4. Comment éviter deux appareils pour une même ressource ?**
- Toute donnée importée devient observation, puis réconciliation (INT-7, déjà acté).
- Les imports apportent des **identifiants forts** : UUID de VM Proxmox, identifiant de conteneur
  Docker, MAC et numéro de série remontés par Omada.
- **La force d'un identifiant est fixée par l'hôte**, selon le couple (classe de source, schéma),
  jamais par le plugin.
- Un identifiant issu d'un plugin communautaire est plafonné sous le seuil de fusion automatique
  (80). Toute fusion qui ne repose que sur de telles preuves part dans la file d'ambiguïté (H6).
- Le cas « même machine vue par nmap, par Docker et par Proxmox » se règle par corroboration
  MAC + UUID, avec le lien hôte → VM porté par `parent_device_id`.

**5. Conserver l'historique des identifications ?**
- `fingerprint_assessment` ne fait qu'ajouter des lignes, avec `superseded_by`.
- `service` et le type d'appareil restent des **projections courantes** qui pointent vers
  l'évaluation retenue (`assessment_id`).
- Chaque changement produit un `change_event`, déjà prévu.
- Les preuves condensées survivent à la purge (point 2).

**6. Empêcher une observation faible d'écraser une validation manuelle ?** Une seule règle de
priorité : les **niveaux d'assertion** existants (DOMAIN §2, règle 8).
- Une évaluation de fingerprint écrit au niveau `inferred`.
- Un import d'intégration écrit au niveau `imported`.
- `POST …/verify` écrit au niveau `manual_verified`.
- Le statut FP-5 `confirmed` n'est atteignable **que** par vérification manuelle ou par une preuve
  authentifiée de niveau `imported` ; `identified` est le maximum automatique.

Il faut aussi stocker les **rejets manuels** (assertion négative sur le couple endpoint +
candidat), sinon le moteur reproposera indéfiniment le candidat écarté.

**7. Rattacher les imports à l'organisation et au site ?**
- `integration_connection` appartient à une organisation.
- Son site est un **site par défaut**, complété par un mappage `remote_scope → site` : une
  contrôleur Omada gère plusieurs sites, un cluster Proxmox peut en couvrir plusieurs.
- Une ressource sans correspondance va dans un site de quarantaine « Non affecté » ; elle n'est ni
  rejetée, ni rattachée au hasard.
- L'observation porte `org_id`, `site_id` et `connection_id` ; la réconciliation refuse toute
  référence entre organisations (ADR-008).

### 5.2 Modèle minimal recommandé

| Concept PR | Recommandation | Justification |
|---|---|---|
| ServiceEndpoint | **Modifier** (adresse VRF + `interface_address_id` nullable) | H3 |
| Service | **Modifier** (`locator`, `assessment_id`) | H4, historique |
| ServiceEvidence / ServiceObservation | **Ne pas créer** : types d'observation | doublon de `observation` |
| FingerprintSignature / `fingerprint_signature_set` | **Reporter** la table ; garder une chaîne de version dans l'évaluation tant que les règles sont compilées dans le binaire | aucune distribution de règles au MVP |
| FingerprintAssessment + table de preuves | **Créer** | historique, provenance |
| PluginDescriptor | Structure en mémoire (descripteurs intégrés) ; **pas de table** au MVP | registre local en lecture seule |
| PluginInstallation, PermissionGrant | **Reporter** au jalon du runtime externe ; installation **au niveau instance** (pas par organisation), permissions par organisation et site | H8 |
| `plugin_catalogue_source`, `plugin_release` | **Reporter** au jalon catalogue | M2 |
| IntegrationConnection | **Créer** au jalon Integration Manager, plus `site_mapping` | M5 |
| IntegrationSyncRun | **Ne pas créer** : `discovery_run.connection_id` | H2 |
| `integration_health_event` | **Ne pas créer** : statut et `change_event`, ou un contrôle du module de supervision | M2 |

Bilan : **2 tables créées** (`fingerprint_assessment`, `fingerprint_assessment_evidence`), plus
`integration_connection` et `site_mapping` au jalon Integration Manager, **2 tables modifiées**, et
**6 tables reportées ou supprimées**.

---

## 6. Audit Discovery et Fingerprinting

### 6.1 Le contrat d'adaptateur

Il n'existe **aucun contrat d'adaptateur** dans le code (C1). Le code réel est fait de fonctions
libres et de trois types de résultat propres à chaque scan, orchestrés par
`Runner::start(ScanType)`. L'esquisse d'`INTEGRATION_STRATEGY.md` §1 manque de ce qu'exige la
spécification :

| Exigence | Esquisse actuelle | Manque |
|---|---|---|
| Annulation | — | `CancellationToken` dans `JobContext`, arrêt propre du sous-processus |
| Progression | — | canal de progression (le SSE `scan` existe déjà côté runner) |
| Flux | `-> ObservationBatch` unique | flux de lots bornés (gros /16, imports volumineux) |
| Erreurs partielles | `AdapterError` global | résultat `partial` avec erreurs par cible |
| Privilèges | dans le descripteur | négociation à l'exécution (repli SYN → connect, déjà fait par `is_root`) |
| Sources passives et API (SD-6) | `TargetSet` d'adresses | sources typées : `Prefixes`, `Endpoint(connection_id)`, `LocalHost` |
| Délai global | — | délai par exécution imposé par le moteur, pas par l'adaptateur |

### 6.2 Compatibilité par méthode

| Méthode | Compatible avec un trait unique ? | Remarques |
|---|---|---|
| nmap (`-sn`, `-sS`/`-sT`, `-sV`, `-O`) | Oui | à porter tel quel ; les fixtures servent de tests de contrat |
| ARP / ND passif (`ip -j neigh`) | Oui, source `LocalHost` | aucune sonde, donc périmètre « lecture locale » |
| ICMP, TCP natifs | Oui | nouveaux, utiles pour la supervision |
| UDP | Oui | coûteux, opt-in par profil |
| SNMP, LLDP/CDP, FDB | Oui, source `Prefixes` + identifiants | ADR-013 toujours ouvert |
| Docker | Oui, source `Endpoint` (socket) | ingestion prête ; collecteur à écrire |
| Proxmox, Omada | Oui, source `Endpoint(connection)` | **à condition** que `IntegrationConnector` ne soit pas un second trait (H2) |
| Sondes HTTP/TLS/bannière | Oui | **doivent** être des adaptateurs de découverte, pas du fingerprinting (H1) |

### 6.3 Séparation entre découverte et fingerprinting

La PR la pose correctement dans ses principes (FP-1, ADR-020), mais pas dans les contrats :

- `FingerprintEngine::evaluate` est `async`, ce qui laisse la porte ouverte aux entrées-sorties ;
- §6.5 étape 4 décrit une sonde.

Correction : le moteur est une **fonction pure synchrone**
`evaluate(&[Observation], &RuleSet) -> Vec<Assessment>`, sans accès réseau ni base. Il est
déclenché par une étape persistée qui suit la réconciliation d'une exécution, **pas** par le bus
(qui perd des messages en cas de retard, M10). Toute « identification approfondie » devient un
adaptateur de découverte (`http_probe`, `tls_probe`) soumis au périmètre et au profil.

Le premier jeu de règles doit **reprendre l'existant** : sorties `-sV`/`-O` de nmap et règles de
`classify.rs`, versionnées `nmap@<version>` et `classify@1` (M1).

---

## 7. Audit Plugin Registry

### 7.1 Les quatre options

| Option | Isolation réelle | Avantages | Risques et limites pour Constellation | Verdict |
|---|---|---|---|---|
| **1. Traits Rust intégrés** | **Aucune** : même processus, confiance totale | Zéro surcoût, typage fort, déjà le modèle de build | Nécessite une release pour chaque ajout ; inadapté au catalogue communautaire | **Retenu** pour le cœur et les intégrations officielles |
| **2. Bibliothèques dynamiques** (`cdylib`/`dlopen`) | **Aucune** : même espace mémoire, un crash ou une corruption tue l'hôte | Performance native | Pas d'ABI Rust stable (il faut `abi_stable` ou une ABI C) ; **les binaires statiques musl actuels ne supportent pas `dlopen` de façon fiable** (point décisif pour le build Pi) ; un plugin malveillant = compromission totale | **Rejeté** (comme la PR) |
| **3. Processus externe + RPC** | **Isolation des crashs : oui. Isolation de sécurité : seulement si un bac à sable système est ajouté** : utilisateur dédié, espaces de noms (réseau), Landlock, seccomp, limites cgroup v2 | Tous langages ; limites CPU et RAM réelles via cgroups ; tuable ; facile à déboguer | Sans bac à sable, le processus a le réseau, les fichiers et l'utilisateur du service (**root aujourd'hui**) ; surcoût RAM par processus (Rust quelques Mo, Python des dizaines de Mo : **à mesurer**) ; coût de démarrage ; le bac à sable dépend du noyau et de systemd et fonctionne mal dans un conteneur non privilégié | **Retenu sous conditions** (C2) |
| **4. WebAssembly** (wasmtime, wasmi) | Mémoire isolée, **capacités explicites** (aucun accès réseau ni fichier sans import) ; limites CPU par carburant ou époques, mémoire bornée | Un seul artefact pour arm64 et x86_64 (très utile au catalogue) ; modèle de capacités naturellement « refus par défaut » | **Même processus** : une faille du moteur compromet l'hôte (wasmtime a déjà eu des CVE de sortie de bac à sable) ; canaux auxiliaires de type Spectre ; poids du moteur sur Edge **UNKNOWN, à mesurer** (wasmtime lourd, wasmi léger mais lent) ; écosystème réseau et TLS en WASI encore jeune ; langages limités | **À évaluer** en parallèle ; non prérequis (comme la PR) |

**Observation clé :** quelle que soit l'option 3 ou 4, la conception sûre est la même. **Le plugin
n'a aucun accès direct au réseau.** Il demande à l'hôte d'effectuer
`http_request(connection_id, …)` ou `tcp_probe(target, …)`. L'hôte applique le périmètre, la
politique SSRF, le DNS épinglé, les redirections, le TLS et les quotas, puis renvoie la réponse.

Si le contrat RPC est défini comme un **ensemble d'appels de capacités fournis par l'hôte**, il
devient portable entre processus et WASM, et le choix du runtime peut être reporté sans risque.
C'est la correction proposée pour C2 et H12.

### 7.2 Catalogue communautaire

| Exigence | Couverte par la PR ? | Manque |
|---|---|---|
| Manifeste versionné, schéma épinglé | Oui (PLUG-2, TECHNICAL §6.6) | format (TOML ou JSON) et schéma non choisis |
| Provenance, signature, intégrité | Oui, de principe | **algorithme et racines de confiance non spécifiés** ; une signature hors ligne type ed25519/minisign est compatible avec la règle « aucun appel sortant » |
| Attaques sur les métadonnées (retour arrière, gel, mélange de versions) | **Non** | index signé avec version monotone et **date d'expiration**, ou modèle de type TUF (root, targets, snapshot, timestamp) |
| Compromission de clé, rotation | Mentionnée | seuil de signatures pour la racine, procédure de révocation de clé |
| Révocation hors ligne | Oui (SECURITY §10.4) | liste de révocation embarquée dans l'index signé et appliquée au démarrage |
| Signalement, retrait | Oui (PLUG-10) | **gouvernance inconnue** : qui opère le catalogue, qui relit, quel délai de réponse sécurité (UNKNOWN) |
| Versions épinglées, mise à jour, rollback | Oui (PLUG-5) | conserver N-1 sur disque ; rollback = réactivation de N-1 + migration de configuration |
| Règles de fingerprint venant du catalogue | Non traité | **une règle malveillante peut orienter les suggestions vers un plugin malveillant** : n'accepter que les règles intégrées ou signées par la racine officielle, et ne suggérer que des plugins vérifiés |

---

## 8. Audit Integration Manager

| # | Étape | Distincte dans la PR ? | Remarque |
|---|---|---|---|
| 1 | Découverte | Oui | adaptateurs, puis observations |
| 2 | Identification probable | Oui | évaluation de fingerprint |
| 3 | Suggestion de plugin | Oui (FP-9) | événement en lecture seule |
| 4 | Installation | Oui | doit être **au niveau instance**, permission dédiée (H8) |
| 5 | Activation | Oui | — |
| 6 | Configuration | Oui | — |
| 7 | Fourniture des identifiants | Oui (INT-3) | via le coffre de secrets |
| 8 | Test de connexion | Oui | lecture seule, politique SSRF |
| 9 | Présentation des permissions | Oui (INT-10) | — |
| 10 | **Autorisation humaine** | **Partiellement** | `/authorize` partage `integrations.manage` avec la configuration : pas de séparation des rôles (H7) |
| 11 | Synchronisation | Oui | doit être une tâche de découverte (H2) |
| 12 | Révocation | Oui | **manque le sort des données importées** : quarantaine ou purge des observations d'un plugin compromis (H6) |

Garanties vérifiées dans le texte : une découverte n'entraîne aucune installation (FP-9, INT-2,
critère §7.8) ; une authentification ne donne pas de droit d'écriture (INT-8, §6.9) ; les imports
passent par la réconciliation (INT-7). Elles ne sont **pas encore testables**, faute de code.

---

## 9. Audit sécurité

### 9.1 Revue de menaces

| Menace | Mesure prévue par la PR | Lacune | Correction proposée |
|---|---|---|---|
| Plugin malveillant | processus séparé, permissions | **pas de bac à sable système ; service en root** | C2 : utilisateur dédié, espace de noms réseau vide, Landlock, seccomp, cgroups, entrées-sorties relayées par l'hôte |
| Plugin compromis après mise à jour | version épinglée, pas de mise à jour silencieuse | permissions héritées automatiquement | toute mise à jour qui **ajoute** une capacité exige une nouvelle autorisation ; rollback vers N-1 |
| Vol de secrets | coffre, références seulement | le secret doit bien finir chez le plugin pour s'authentifier | préférer que l'**hôte** injecte l'authentification dans les requêtes relayées ; sinon secret transmis par appel, en mémoire uniquement, jamais par variable d'environnement |
| SSRF | validation, blocage loopback, link-local, métadonnées | — | conforme ; s'applique aussi aux sondes HTTP de découverte |
| DNS rebinding | « validate DNS answers… at every reconnect » | fenêtre entre la résolution et la connexion | **épingler l'IP résolue** pour la connexion (résolveur de l'hôte, connexion à l'IP vérifiée, SNI et Host conservés) |
| Redirections HTTP | revalidation, pas de redirection inter-hôtes par défaut | — | conforme ; plafonner le nombre de redirections |
| Accès à un autre site ou une autre organisation | portée sur les connexions et permissions | installation non rattachée à un niveau (H8) ; observations de plugin non vérifiées | l'hôte réécrit `org_id`/`site_id` à partir de la connexion, jamais à partir de la charge utile du plugin |
| Escalade de privilèges | lecture et écriture séparées, moteur Operations | permissions RBAC absentes (H7) | catalogue de permissions complété ; architecture testée |
| Exécution de commandes arbitraires | pas de shell, pas de NSE | — | conforme ; ajouter un test interdisant `Command::new` hors des modules nmap/netinfo et du lanceur de plugins |
| Épuisement CPU/RAM, déni de service | quotas déclarés | mécanisme non choisi | cgroup v2 via unités systemd transitoires (Pi et serveur), `RLIMIT_AS` en repli ; plafond de plugins simultanés |
| Falsification d'observations | validation de schéma, provenance | **détournement d'identité** par des identifiants forts injectés | force fixée par l'hôte, plafond pour les sources communautaires, fusion vers la file d'ambiguïté (H6) |
| Compromission du catalogue | signatures, révocation | pas de protection contre le retour arrière ou le gel ; gouvernance inconnue | H12 |
| Dépendances malveillantes | — (hors PR) | `cargo deny` et `npm audit` prévus en phase 1 (S12) mais pas en place | prérequis avant toute dépendance de plugin |
| **Scan hors périmètre (existant)** | SD-5 (cible) | **aujourd'hui, les cibles manuelles acceptent toute IPv4** | H10, correctif intermédiaire de phase 1 |

### 9.2 Contrôles transverses (état vérifié dans le code)

| Contrôle | Code actuel | Exigé avant… |
|---|---|---|
| RBAC | MISSING | Integration Manager (autorisation séparée), toute installation |
| Isolation organisation/site | MISSING (mono-tenant) | imports multi-sites (Omada) |
| Coffre de secrets | MISSING | toute intégration authentifiée |
| Journal d'audit | MISSING (journal circulaire et effaçable) | installation, autorisation, synchronisation |
| TLS | MISSING | saisie d'identifiants d'intégration dans l'interface |
| Autorisation de périmètre | PARTIALLY_IMPLEMENTED (H10) | sondes HTTP/TLS de fingerprinting |
| Cycle d'approbation Operations | MISSING | toute capacité d'écriture (la PR le respecte) |

---

## 10. Audit performances et déploiement

| Dimension | Mesure actuelle | Impact de la PR | Évaluation |
|---|---|---|---|
| RAM au repos | 6,5 Mo (x86_64, démo, mesuré) | règles en mémoire : faible ; runtime externe : N × surcoût par processus (**UNKNOWN**) | Edge OK si le runtime est désactivé par défaut (déjà acté) |
| CPU | négligeable au repos | évaluation des règles par exécution : faible si le moteur regex est linéaire (`regex` de Rust) | à mesurer avec 500 appareils sur Pi 5 |
| Binaire | 5,0 Mo (x86_64), 4,8 Mo (arm64 musl) | client TLS (rustls) + `regex` + sérialisation RPC : **delta UNKNOWN** ; wasmtime probablement plusieurs Mo (**UNKNOWN**) | règle des dépendances de TECHNICAL §4 : mesurer avant d'ajouter |
| Démarrage | 36 ms | registre local en lecture : négligeable ; **aucun accès au catalogue au démarrage** (déjà acté) | OK |
| Stockage | — | évaluations + preuves condensées ; observations `http_meta`/`tls_cert` avec regroupement | budget d'environ 5 Mo/semaine pour 500 appareils (DATABASE §6) à revalider |
| SQLite / PostgreSQL | SQLite uniquement | 2 à 4 tables, index sur `(org, endpoint, assessed_at)` | sans risque particulier |
| Plugins externes | — | nécessitent systemd ou des espaces de noms | **profil conteneur : non supporté au départ** (M8) |
| Synchronisation du catalogue | — | sortante, opt-in, hors démarrage | OK |
| Tâches asynchrones | un scan par type, file en mémoire | la synchronisation des intégrations passe par la file de découverte (H2) | demande la file persistante de la phase 2.3 |
| ARM64 / x86_64 | les deux, musl statique | `dlopen` exclu (musl) ; plugins externes à livrer par architecture, sauf WASM | à inscrire dans le manifeste (`platforms`) |
| Distributed | — | **non traité** : où tournent les plugins, comment les artefacts atteignent les collecteurs, où se vérifie la signature | M7 : plugins externes côté central uniquement jusqu'à un ADR dédié |

Aucune nouvelle infrastructure (Redis, Kafka, Kubernetes, microservices) n'est nécessaire, et la
PR n'en propose pas. C'est conforme.

---

## 11. Tableau des problèmes classés

| ID | Gravité | Fichier | Section / symbole | Description | Conséquence | Correction proposée | Dépendances |
|---|---|---|---|---|---|---|---|
| **C1** | CRITICAL | INTEGRATION_STRATEGY.md ; TECHNICAL_REQUIREMENTS.md ; ARCHITECTURE_DECISIONS.md | §5.1 ; §6.1, §6.3 ; ADR-019 « extend existing adapter contracts » | `DiscoveryAdapter` est présenté comme existant et implémenté ; il n'existe aucun trait dans le code | Un contrat RPC « stable » et public serait figé sur une interface jamais éprouvée ; coût de changement maximal une fois des plugins tiers publiés | Remplacer « existing » par « planned (sketch) ». Implémenter d'abord `DiscoveryAdapter` v0 **interne** (phase 2.1) en portant nmap, netinfo, démo et Docker, plus une sonde HTTP/TLS. Ne geler le contrat qu'après **3 adaptateurs internes** dont un de type API. Le contrat RPC n'est dérivé qu'ensuite | Phase 2.1 |
| **C2** | CRITICAL | SECURITY_ARCHITECTURE.md ; TECHNICAL_REQUIREMENTS.md ; DEPLOYMENT_ARCHITECTURE.md | §10.2 ; §6.7, §6.13 ; §7 | Isolation et « médiation de chaque destination réseau » promises sans mécanisme ; le service tourne en root | Un plugin communautaire malveillant obtient les droits root, le réseau, le fichier de clé maîtresse et des scans hors périmètre | Ajouter un ADR runtime : (1) service non-root (S6) et lanceur à privilèges minimaux, ou `systemd-run` en unité transitoire ; (2) utilisateur dédié par plugin ; (3) espace de noms réseau vide et **toutes les entrées-sorties via des appels de capacités de l'hôte** ; (4) Landlock + seccomp ; (5) cgroup v2 (`MemoryMax`, `CPUQuota`, `TasksMax`) ; (6) repli pour les conteneurs = runtime désactivé ; (7) tests d'évasion. Pas de runtime externe tant que l'ADR n'est pas approuvé | S6, phase 1.1 |
| **H1** | HIGH | TECHNICAL_REQUIREMENTS.md ; PRODUCT_REQUIREMENTS.md | §6.5 étape 4 ; §6.3 `FingerprintEngine` `async` ; FP-3 | Le fingerprinting peut sonder ; les requêtes HTTP/TLS n'ont pas de propriétaire | Second moteur de scan, contournement du périmètre | Moteur pur et synchrone ; sondes = adaptateurs de découverte | C1 |
| **H2** | HIGH | TECHNICAL_REQUIREMENTS.md ; DATABASE_DESIGN.md | `IntegrationConnector::collect` ; `integration_sync_run` | Seconde abstraction d'exécution et doublon de `discovery_run` | Deux planificateurs, deux provenances, contradiction avec SD-1 | La synchronisation = tâche de découverte d'un profil `integration` ; le connecteur n'ajoute que `test_connection` ; `discovery_run.connection_id` | C1, phase 2.3 |
| **H3** | HIGH | DATABASE_DESIGN.md | §3.3 `service_endpoint` | `interface_address_id NOT NULL` contredit « endpoint sans appareil » | Critère d'acceptation §7.8 impossible ; VIP et adresses partagées mal modélisées | `(org, vrf_id, addr_bin, proto, port)` unique ; `interface_address_id` nullable | Schéma v2 (phase 1.4) |
| **H4** | HIGH | DATABASE_DESIGN.md | §3.3 `service UNIQUE(endpoint_id)` | Un seul service par port | Applications derrière un reverse proxy invisibles (objectif ALL) | `UNIQUE(endpoint_id, locator)` + `assessment_id` | H3 |
| **H5** | HIGH | PRODUCT_REQUIREMENTS.md ; DOMAIN_MODEL.md | FP-5, FP-7 ; §2 niveau d'assertion | Deux systèmes de priorité sans correspondance ; pas de rejet persistant | Écrasement possible d'une validation manuelle ; propositions répétées | Correspondance normative (§5.1 question 6) ; assertion négative stockée | — |
| **H6** | HIGH | DOMAIN_MODEL.md ; SECURITY_ARCHITECTURE.md | §5 réconciliation ; §10 | Un plugin peut injecter des identifiants forts et provoquer des fusions ; données d'un plugin révoqué non traitées | Détournement d'identité, empoisonnement de l'inventaire | Force fixée par l'hôte ; plafond communautaire < 80 ; fusion vers la file d'ambiguïté ; quarantaine ou purge par `source_plugin_id` à la révocation | — |
| **H7** | HIGH | API_DESIGN.md ; SECURITY_ARCHITECTURE.md | §7 ; §3 catalogue de permissions | `plugins.*` et `integrations.*` absentes ; `/authorize` = même permission que la configuration | RBAC incohérent ; pas de séparation des rôles (INT-1) | Ajouter `plugins.read`, `plugins.install` (instance), `plugins.enable`, `integrations.read`, `integrations.manage`, `integrations.authorize`, `fingerprint.verify` ; règle « qui configure n'autorise pas », comme pour `operations.approve` | Phase 1.5 |
| **H8** | HIGH | DATABASE_DESIGN.md ; DOMAIN_MODEL.md | `plugin_installation` ; règle 7 | Installation sans niveau défini : en multi-organisation, du code tiers s'exécute pour toutes | Fuite inter-organisations (MSP) | Installation = instance, superadmin ; activation et permissions par organisation et site | ADR-008 |
| **H9** | HIGH | TECHNICAL_REQUIREMENTS.md ; INTEGRATION_STRATEGY.md ; SECURITY_ARCHITECTURE.md | §6.8 ; §5.4 ; §10.1 | Machines à états contradictoires (fusion, noms, « publié ⇒ vérifié ») | Implémentations divergentes, tests ambigus | **Une** table normative (3 machines, noms, transitions, permissions) dans DOMAIN_MODEL, référencée ailleurs | — |
| **H10** | HIGH | code `backend/src/api/scans.rs`, `config.rs` (préexistant, hors PR) | `start` (cibles), `parse_subnet` | Cibles manuelles = toute IPv4 ; sous-réseaux non limités aux plages privées ; authentification optionnelle | Scan non autorisé possible aujourd'hui ; serait aggravé par des sondes HTTP | Correctif intermédiaire en phase 1 : cibles ⊆ sous-réseaux configurés, avertissement ou refus des plages publiques sans confirmation ; puis ADR-010 | Phase 1.1 |
| **H11** | HIGH | TECHNICAL_REQUIREMENTS.md ; ARCHITECTURE_DECISIONS.md | §6.7 « versioned typed RPC » | Protocole non spécifié : transport, trames, sérialisation, poignée de main de version, échéances, annulation, contre-pression, taille maximale | Contrat public instable ; dépendances lourdes possibles (gRPC) | ADR : stdio, trames préfixées par leur longueur, serde (JSON ou CBOR), poignée de main de version, échéance par appel, message d'annulation, trames ≤ 1 Mio, lots d'observations en flux, appels de capacités de l'hôte (§7.1) ; gRPC exclu sauf besoin mesuré | C1, C2 |
| **H12** | HIGH | SECURITY_ARCHITECTURE.md ; TECHNICAL_REQUIREMENTS.md | §10.1 ; §6.8 | Chaîne d'approvisionnement : pas de protection contre retour arrière, gel ou mélange ; schéma de signature et racines non définis ; règles du catalogue capables d'orienter les suggestions | Un catalogue compromis ou rejoué installe une version vulnérable, ou pousse un plugin malveillant | Index signé, expirant et monotone (ou TUF) ; ed25519 hors ligne ; seuil sur la racine ; règles officielles seulement ; suggestions limitées aux plugins vérifiés ; gouvernance à définir | Jalon catalogue |
| M1 | MEDIUM | PRODUCT_REQUIREMENTS.md ; TECHNICAL_REQUIREMENTS.md | FP-1 ; §6.5 | nmap `-sV`/`-O` + `classify.rs` ignorés | Double classifieur, régressions | MVP = envelopper l'existant comme évaluations versionnées | — |
| M2 | MEDIUM | DATABASE_DESIGN.md | §7 | Tables prématurées (`fingerprint_signature_set`, `plugin_catalogue_source`, `plugin_release`, `integration_health_event`) | Schéma et migrations inutiles | Reporter (§5.2) | — |
| M3 | MEDIUM | TECHNICAL_REQUIREMENTS.md | §6.4 `ServiceEvidence`, `ServiceObservation` | Doublons d'`Observation` | Modèle parallèle | Types d'observation typés | — |
| M4 | MEDIUM | DATABASE_DESIGN.md | `fingerprint_assessment_evidence.observation_id` FK | Conflit avec la purge à 7 jours sur Edge | Purge bloquée ou preuves perdues | FK `ON DELETE SET NULL` + condensat et résumé réduit dans le lien | — |
| M5 | MEDIUM | DOMAIN_MODEL.md ; DATABASE_DESIGN.md | `IntegrationConnection` « one site » | Contrôleurs multi-sites (Omada, Proxmox) | Ressources mal rattachées | Site par défaut + `site_mapping` + quarantaine « Non affecté » | ADR-008 |
| M6 | MEDIUM | API_DESIGN.md | §7 | `/plugins/{id}/install` sans version ; `/revoke` ambigu (catalogue ou local) ; pas de `/reject` d'évaluation | API ambiguë | `POST /plugin-installations {plugin_id, version}` ; `disable` local vs révocation catalogue (lecture) ; `/verify` et `/reject` | H7, H9 |
| M7 | MEDIUM | DEPLOYMENT_ARCHITECTURE.md | §3, §7 | Plugins externes et collecteurs non traités | Profil Distributed incohérent | Plugins externes côté central uniquement jusqu'à un ADR dédié | Phase 8 |
| M8 | MEDIUM | DEPLOYMENT_ARCHITECTURE.md | §7 | Profil conteneur : le bac à sable exige des privilèges | Promesse non tenable en Docker | Runtime externe non supporté dans l'image Docker v1 | C2 |
| M9 | MEDIUM | DEVELOPMENT_ROADMAP.md | §9 « Later dedicated milestone » | Runtime et catalogue sans place dans les phases | Planification flottante | Placer le runtime **après la phase 6** (RBAC, coffre, audit, opérations mûrs) et le catalogue après le runtime | — |
| M10 | MEDIUM | ARCHITECTURE_DECISIONS.md ; TECHNICAL_REQUIREMENTS.md | ADR-019 ; §6.5 étape 1 « streaming », §6.12 | ADR-019 regroupe 4 décisions ; déclenchement par le bus (qui perd des messages) | Approbation tout-ou-rien ; évaluations perdues | Scinder : 019a registre local et Integration Manager, 019b runtime externe, 019c catalogue ; fingerprinting déclenché par une étape persistée de la tâche | — |
| M11 | MEDIUM | PRODUCT_REQUIREMENTS.md | §7.1 ALL vs §6 hors périmètre et P3 | « ALL » ambigu face aux reports cloud et Kubernetes | Attentes non alignées | Préciser : ALL = direction ; l'ordre suit INTEGRATION §2 | — |
| L1 | LOW | ARCHITECTURE_DECISIONS.md ; README.md ; PRODUCT §4 ; TECHNICAL §4 | index | Index et matrices non mis à jour | Traçabilité | Ajouter les lignes | — |
| L2 | LOW | DEVELOPMENT_ROADMAP.md ; TECHNICAL_REQUIREMENTS.md | « ## 9. » ; `~~~mermaid` | Numérotation et clôtures de bloc hétérogènes | Lisibilité ; rendu GitHub **UNKNOWN** | Harmoniser | — |
| L3 | LOW | INTEGRATION_STRATEGY.md | §2 tableau | Omada : priorité et phase non mises à jour | Contradiction mineure | Mettre à jour la ligne | — |

---

## 12. Architecture cible recommandée

Elle reste dans l'architecture existante (monolithe modulaire, ADR-001) ; il n'y a pas
d'architecture parallèle.

```mermaid
flowchart LR
  subgraph Engine["Discovery engine (unique)"]
    Scope["Scope check<br/>(ADR-010)"] --> Sched["Persistent job queue"]
    Sched --> Reg["Adapter registry"]
    Reg --> BI["Built-in adapters (traits)<br/>nmap, netinfo, docker, http/tls probe, snmp"]
    Reg --> CONN["Connection-bound adapters<br/>proxmox, omada (built-in first)"]
    Reg -. "later, after C2/H11" .-> EXT["External plugin host<br/>sandboxed process, capability RPC"]
  end
  BI --> OBS[("observation")]
  CONN --> OBS
  EXT --> OBS
  OBS --> REC["Reconciliation<br/>(host-assigned identifier strength)"]
  REC --> PROJ[("projections<br/>device, interface, address,<br/>service_endpoint, service")]
  REC --> FPSTEP["Fingerprint step (pure, sync)<br/>rules: nmap@v, classify@1, http/tls@1"]
  FPSTEP --> ASM[("fingerprint_assessment<br/>+ evidence links")]
  ASM --> PROJ
  ASM --> SUG["Suggestion (read-only)<br/>verified plugins only"]
  SUG --> IM["Integration Manager<br/>configure ≠ authorize"]
  VAULT["Vault"] --> IM
  IM --> CONN
  OPS["Operations engine"] -. "only writer to infrastructure" .-> CONN
```

Principes retenus de la PR : un moteur unique ; fingerprinting consommateur ; registre local hors
ligne ; imports par réconciliation ; écritures via Operations ; catalogue optionnel. Ajouts du
présent audit : C1, C2, H1 à H12.

---

## 13. Roadmap corrective

| Étape | Contenu | Réutilise | Critères de sortie mesurables |
|---|---|---|---|
| **E0 : Corrections documentaires** (pas de code) | Corriger C1 (wording), H1 à H9, H11, M1 à M11, L1 à L3 dans la PR ; ADR runtime (C2), ADR RPC (H11), ADR catalogue (H12) en *Proposed* | — | 0 contradiction restante sur les 13 points D1–D13 ; index des ADR à jour ; relecture CTO |
| **E1 : Correctifs de sécurité préexistants** (phase 1.1) | H10 (cibles ⊆ sous-réseaux configurés), auth obligatoire, S6 (service non-root avec capacités), `cargo deny` | `api/scans.rs`, `config.rs`, systemd | Test : une cible hors sous-réseau est refusée (422) ; le service tourne non-root sur un Pi 5 avec un scan SYN fonctionnel **ou** une décision documentée de rester root ; CI `cargo deny` verte |
| **E2 : Contrat d'adaptateur interne** (phase 2.1–2.3) | `DiscoveryAdapter` v0 + registre + file persistante ; portage nmap, netinfo, démo ; Docker (bollard) | nmap.rs, nmap_xml.rs, netinfo.rs, demo.rs, ingest_docker | Les 57 tests existants passent **inchangés** ; fixtures nmap produisant des observations identiques ; Docker testé contre un vrai dockerd en CI ; annulation d'une tâche < 2 s ; binaire ≤ +5 % |
| **E3 : Modèle de service** (schéma v2) | H3, H4, H5 : `service_endpoint` sur l'adresse, `service.locator`, assertions et rejets | migration additive (DATABASE §4) | Test : endpoint sans appareil ; 2 services sur 443 (SNI) ; une validation manuelle survit à 100 évaluations contraires |
| **E4 : Fingerprinting MVP** | Moteur pur ; règles `nmap@`, `classify@1` ; puis adaptateurs `http_probe` et `tls_probe` | `classify.rs`, sorties `-sV`/`-O` | Fixtures positives, négatives, ambiguës, malformées et sur port non standard ; **port seul ⇒ jamais au-delà de `candidate`** ; aucune entrée-sortie dans le module (test d'architecture) ; RAM au repos Edge < 30 Mo ; débit ≥ 500 appareils évalués en < 1 s sur Pi 5 (**à mesurer**) |
| **E5 : Registre local intégré** | Descripteurs en mémoire, compatibilité, suggestions | — | Hors ligne par construction (test sans réseau) ; une suggestion ne crée aucune ligne d'installation ni de connexion |
| **E6 : Integration Manager en lecture seule** | Docker, puis Proxmox et Omada **intégrés** ; connexion, `site_mapping`, coffre, SSRF, audit, `integrations.authorize` | coffre (1.7), RBAC (1.5), audit | Matrice de tests SSRF (loopback, link-local, métadonnées, rebinding, redirection inter-hôtes) ; « qui configure n'autorise pas » ; données importées uniquement via observations ; aucun doublon d'appareil sur le lab nmap + Docker + Proxmox simulé |
| **E7 : Runtime externe** (après la phase 6) | ADR C2 + H11 approuvés ; hôte en bac à sable ; spike comparatif processus vs WASM | — | Tests d'évasion (ouvrir un socket, lire `/etc`, lire la clé, fork bomb) **tous refusés** ; crash, délai et dépassement de taille gérés ; surcoût mesuré sur Pi 5 ; désactivé par défaut sur Edge |
| **E8 : Catalogue communautaire** | Index signé et expirant, révocation, gouvernance, épinglage, rollback | — | Rejet d'un index expiré, rejoué ou falsifié ; révocation appliquée hors ligne ; rollback N-1 testé |

**À concevoir mais pas encore développer :** runtime externe, RPC, catalogue, plugins capables
d'écrire. **À repousser :** WASM (spike seulement en E7), Kubernetes, cloud, plugins sur les
collecteurs.

---

## 14. Tests et critères d'acceptation

### 14.1 Tests obligatoires avant chaque étape

| Avant | Tests qui doivent exister et passer |
|---|---|
| E2 | Suite actuelle (57) ; test de non-régression de `/api/state` (instantané) |
| E3 | Tests de migration v1 → v2 (DATABASE §4) ; tests d'ingestion portés |
| E4 | Fixtures de fingerprint + test d'architecture « pas d'entrée-sortie dans fingerprinting » |
| E6 | Matrice RBAC (rôle × endpoint × portée) ; tests de fuite de secrets ; suite SSRF |
| E7 | Suite d'évasion du bac à sable ; tests de contrat RPC (version, annulation, contre-pression) |
| E8 | Tests de la chaîne d'approvisionnement (signature, expiration, retour arrière, révocation) |

### 14.2 Matrice de traçabilité

| Exigence | Implémentation existante | Écart | Correction proposée | Test |
|---|---|---|---|---|
| SD-1 (un seul moteur) | `Runner` à 3 types figés | pas de trait ni de registre ; `IntegrationConnector` parallèle | C1, H2 | Test d'architecture : un seul trait d'exécution ; synchronisation visible comme `discovery_run` |
| SD-2 (endpoint ≠ identité) | ports en JSON dans `devices` | FK obligatoire vers l'interface | H3 | Endpoint persisté sans appareil |
| SD-5 (périmètre dans le moteur) | CIDR ≥ /16, IPv4 strict | cibles manuelles non restreintes ; pas d'approbation | H10 puis ADR-010 | Cible hors périmètre refusée depuis l'API, le planificateur et un adaptateur |
| SD-6 (sources passives et API) | netinfo (`ip -j`) | pas de notion de source dans le périmètre | §6.1 sources typées | Une connexion sans portée de source ne peut pas s'exécuter |
| SD-7 (observation + provenance) | aucune | tout | ADR-006, E2 | Chaque observation porte adaptateur, version, exécution, collecteur |
| SD-9 (bornes) | `--host-timeout` (scan approfondi seulement) | pas de délai global ni de taille maximale | délai imposé par le moteur, taille maximale de réponse | Délai global respecté ; réponse > limite tronquée et marquée |
| FP-1 (pas de sonde) | — | §6.5 étape 4, trait `async` | H1 | Le module fingerprinting n'a pas de dépendance réseau (test) |
| FP-4 (port seul insuffisant) | `classify.rs` déduit par ports (9100, 554…) | la catégorie d'appareil par port est un *indice* | `classify` écrit au niveau `inferred` | Port seul : statut ≤ `candidate` |
| FP-5 / FP-7 (statut, priorité) | aucun | deux systèmes | H5 | Validation manuelle inchangée après N évaluations contraires |
| INV-5 (manuel protégé) | aucun champ manuel | — | niveaux d'assertion | idem |
| PLUG-2 (manifeste) | — | format et schéma non choisis | ADR catalogue | Manifeste invalide refusé (tests de schéma) |
| PLUG-5 (épinglage, rollback) | — | — | N-1 conservé | Rollback testé |
| PLUG-7 / PLUG-8 (moindre privilège appliqué par l'hôte) | — | pas de mécanisme | C2, appels de capacités de l'hôte | Accès non accordé refusé (matrice) |
| PLUG-9 (intégrité) | `SHA256SUMS` pour les releases du cœur uniquement | pas de signature | H12 | Artefact falsifié ou révoqué refusé |
| INT-2 (découverte ≠ connexion) | — | — | E5, E6 | Une suggestion ne crée aucune connexion |
| INT-3 (coffre) | aucun coffre | — | ADR-011 (phase 1.7) | Fuite de secret : 0 occurrence dans les logs et les DTO |
| INT-4 (SSRF, DNS, TLS) | aucun client sortant | épinglage DNS absent | §9.1 | Suite SSRF + rebinding |
| INT-7 (imports par réconciliation) | `ingest_docker` (modèle à suivre) | force des identifiants | H6 | Pas de doublon nmap + Docker + Proxmox ; identifiant de plugin plafonné |
| INT-8 (lecture ≠ écriture) | aucune écriture | — | ADR-014 | Aucune capacité d'écriture hors Operations (test d'architecture) |
| INT-1 / INT-10 (autorisation explicite) | auth mono-utilisateur | permission non séparée | H7 | Configurateur ≠ autorisateur |
| DISC-4 / SEC-7 | voir SD-5 | — | — | — |
| Budget Edge (NFR-1..3) | 6,5 Mo RAM, 5,0 Mo binaire, 36 ms (x86_64) | **pas de mesure sur Pi réel** | mesure à chaque étape | Gates CI + rapport Pi 5 |

---

## 15. Décision finale

**APPROVED_WITH_CONDITIONS**

**Pourquoi pas REJECTED :** aucun problème structurel n'empêche de poursuivre. Les principes de la
PR sont sains et alignés sur la spécification existante (ADR-001, 006, 010, 011, 014) :

- un moteur de découverte unique ;
- un fingerprinting qui ne fait qu'évaluer ;
- un catalogue optionnel ;
- des imports qui passent par la réconciliation ;
- des écritures confinées à Operations ;
- le refus du chargement natif.

Les défauts sont **locaux et corrigeables dans les documents**, sans réécriture.

**Pourquoi pas APPROVED :** deux prémisses critiques empêchent d'implémenter le runtime et le
catalogue :
- C1, le contrat d'adaptateur supposé existant ;
- C2, l'isolation non spécifiée d'un processus lancé par un service root.

S'y ajoutent dix corrections HIGH (H1 à H9, H11, H12) sur le modèle et la sécurité, et un risque
préexistant de scan hors périmètre (H10) que les sondes de fingerprinting aggraveraient.

**Conditions :**
1. Avant fusion de la PR : corrections documentaires de E0 (au minimum C1, H1 à H9, H11), avec
   ADR-019 scindé et les ADR runtime et catalogue en *Proposed*.
2. Avant tout code de fingerprinting : E1 (H10) et E2 (contrat interne `DiscoveryAdapter`
   éprouvé sur 3 adaptateurs).
3. Avant tout runtime externe ou catalogue : C2 et H11/H12 approuvés, phase 6 terminée, mesures
   sur Pi 5.

En attente de la validation explicite du CTO avant toute implémentation.
