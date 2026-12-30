# Cahier des charges — Moniteur d'uptime self-hosted en Rust

**Nom de code :** Illuin · **Statut :** v1.0 (finalisé) · **Date :** 30 décembre 2026

---

## 1. Contexte et objectifs

Construire un moniteur d'uptime et pages de statut self-hosted en Rust, alternative à Uptime Kuma, en capitalisant sur l'analyse des concurrents Rust existants (Uptimepage, uptimefish, hora, UptimePulse, uptimer, Keepup, Pingwarden, kuma-rs, Vigil) et des références (Uptime Kuma, Gatus).

**Objectifs clés :**

- **Un seul binaire statique, sans conteneur** (décision actée : pas de Docker) : cible musl sous Linux, déploiement = copier le binaire et l'exécuter. Empreinte RAM cible < 15 Mo en charge nominale (références : UptimePulse ~11 Mo, Pingwarden ~5 MiB, kuma-rs < 5 Mo revendiqués).
- **Zéro dépendance externe obligatoire** au lancement : base de données embarquée, assets compilés dans le binaire (rust-embed ou include).
- **Fiabilité avant fonctionnalités** : anti-faux-positifs, alertes dédupliquées, aucun crash sur config invalide.
- **Tout pilotable par API** : chaque action du dashboard doit avoir son endpoint REST documenté.
- **Config as code optionnelle** : définition des monitors en TOML/YAML versionnable dans Git, en complément (pas en remplacement) du dashboard.

## 2. Périmètre

**Inclus :** monitoring actif (probes sortants), monitoring passif (push/heartbeat), incidents, notifications, page de statut publique, API REST, authentification multi-comptes.

**Exclus (v1) :** on-call avec escalades complexes, supervision de métriques serveur (CPU/RAM, type Checkmk/Zabbix), agrégation de statuts tiers (type StatusGator), monitoring browser complet (Playwright).

## 3. Catalogue des fonctionnalités (union des concurrents)

Chaque fonctionnalité est tracée jusqu'à son origine concurrente et priorisée par jalon (M0 = MVP ~2 semaines, M1 = ~2 mois, M2 = ensuite).

### 3.1 Types de monitors

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| HTTP/HTTPS : code de statut, mot-clé, inversion, redirections, auth Basic | Kuma, tous | M0 |
| HTTP avec assertion JSON (`json_path` + opérateurs de comparaison) | UptimePulse, Pingwarden, uptimefish | M0 |
| TCP : port ouvert, lecture de bannière | Kuma, uptimer, kuma-rs | M0 |
| ICMP ping (multi-paquets, tolérance gigue) | UptimePulse, uptimer, Pingwarden | M0 |
| Push / heartbeat (ping entrant d'un cron) | Kuma, hora, Pingwarden, Uptimepage | M1 |
| DNS : résolution, enregistrement attendu | Pingwarden, uptimefish | M1 |
| Certificats TLS : expiration (alerte configurable, ex. 21 jours) | hora, Pingwarden, Kuma | M1 |
| STARTTLS : SMTP, IMAP, POP, FTP, PostgreSQL, LDAP | Pingwarden (unique) | M2 |
| PostgreSQL / MySQL-MariaDB : connexion + requête simple | Pingwarden | M2 |
| UDP avec sémantique explicite | Pingwarden | M2 |
| gRPC (health check) | uptimer | M2 |
| NTP (dérive d'horloge) | Pingwarden | M2 |
| Suivi de la version de service (version retournée vs connue) | uptimer (unique) | M2 |
| Flux de login navigateur (login flow supervisé) | Uptimepage (unique) | hors périmètre |
| Docker container health | Checkmate (réf. Go/TS) | hors périmètre |
| Probes multi-régions (agents distants) | Uptimepage, uptimefish (preview) | M2 |

### 3.2 Ordonnancement et fiabilité des checks

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Intervalle par monitor (1 s à 24 h, défaut 60 s) | tous | M0 |
| Retries avec seuil de défaillance avant incident (ex. 3 échecs) | UptimePulse, Kuma | M0 |
| Échelonnement des checks (anti « thundering herd ») | UptimePulse | M0 |
| Timeout par monitor | tous | M0 |
| Latence détaillée : DNS / connect / TLS / TTFB séparés | Uptimepage (unique) | M1 |
| Percentiles p50/p95 par monitor | kuma-rs, Uptimepage | M1 |
| Fuseaux horaires par monitor et par planning (sauts d'horloge gérés) | hora | M1 |
| Checks manuels « run now » via API | Pingwarden, uptimefish | M0 |

### 3.3 États, incidents et historique

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Machine à états Up / Down (+ Degraded, Maintenance) | Kuma, Keepup, Pingwarden | M0 |
| Journal des incidents avec cause racine (timeout, DNS, refus, SSL, code HTTP) | hypeup (unique), tous | M0 |
| Uptime 24 h / 7 j / 30 j / 90 j calculé sur incidents (exact après purge) | hypeup, uptimer | M0 |
| Acquittement d'un incident (stoppe les rappels) | Pingwarden | M1 |
| Silence / pause d'un monitor sans toucher la config | Pingwarden, uptimefish | M1 |
| Fenêtres de maintenance planifiées (start/end, récurrence, fuseau) | Keepup, uptimefish, Kuma | M1 |
| Historique conservé avec agrégats + rétention configurable | hora, Uptimepage | M0 |
| Rappels pendant un down prolongé + notification de récupération | Kuma, Pingwarden | M1 |

### 3.4 Notifications

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Webhook générique (JSON) | tous | M0 |
| Discord, Slack | uptimer, kuma-rs, tous | M0 |
| ntfy | Pingwarden, uptimefish | M0 |
| Email (SMTP) | uptimer, uptimefish | M1 |
| Telegram | hora, UptimePulse, uptimefish | M1 |
| Microsoft Teams, Pushover | uptimefish | M2 |
| Déduplication : pas de re-notification tant que down, une seule notification de récupération | hypeup, tous | M0 |
| Test de la chaîne de notification avant le premier incident (« test-alert ») | hora (unique) | M1 |
| Digest quotidien / hebdomadaire | hora | M2 |
| On-call avec escalades et remplaçants | Uptimepage (unique) | hors périmètre v1 |

### 3.5 Pages de statut publiques

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Page publique par groupe de monitors, affichage up/down, uptime % | Kuma, Keepup, hora | M1 |
| Timeline fine (90 barres/24 h) | UptimePulse, kuma-rs | M1 |
| Thèmes clair/sombre (+ OLED, auto selon OS) | Keepup (4 thèmes) | M1 |
| Badges SVG intégrables (`/badge/{id}.svg`) | Keepup, kuma-rs, hora | M1 |
| Abonnés email à la page (inscription confirmée) | Uptimepage, uptimefish | M2 |
| Flux RSS | Kuma | M2 |
| Badges de maintenance et statuts dégradés distincts | Keepup | M2 |

**Décision (30 déc. 2026) :** le schéma de données supporte **plusieurs pages par groupes dès M0** (table `status_pages` + association monitors/pages), l'UI d'édition des pages arrive en M1 ; en M0 une seule page publique est exposée.

### 3.6 Dashboard (interface privée)

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Liste des monitors avec statut temps réel, refresh < 10 s | tous | M0 |
| CRUD complet via l'UI : créer, éditer, pauser, supprimer (décision actée : dashboard cliquable dès M0) | Kuma, uptimefish | M0 |
| Groupes de monitors, recherche, filtre par statut | Keepup, hypeup | M1 |
| Réordonnancement par drag & drop | UptimePulse | M2 |
| Graphiques de latence (uPlot ou équivalent, sans SPA) | uptimefish, Uptimepage | M1 |
| Heatmap par heure | hora | M2 |
| Dark mode automatique | uptimer, Keepup | M1 |

**Principe : UI server-rendered (Askama ou Maud + HTMX), pas de framework SPA**, assets embarqués dans le binaire (modèle uptimefish/hora).

### 3.7 Configuration et API

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Config TOML/YAML complète (monitors, groupes, notifications) | Pingwarden, hora, uptimer | M0 |
| Validation au démarrage : refuser de démarrer sur config invalide avec liste d'erreurs | uptimer (unique) | M0 |
| Import d'un backup Uptime Kuma | hora (unique) | M1 |
| API REST complète : tout ce que fait le dashboard (CRUD monitors, pauses, checks manuels) | uptimefish, Uptimepage | M0 |
| Tokens API avec scopes (read-only possible) | uptimefish | M1 |
| Auth par token Bearer administrateur | Pingwarden | M0 |
| OpenID Connect / OAuth2 | Pingwarden (en cours), Uptimepage (MCP) | M2 |
| Badges + métriques exposés en JSON | hora | M1 |
| One-shot CI : `check` en ligne de commande, code de sortie non nul si down | kuma-rs (unique) | M1 |
| Doctor : diagnostic de l'environnement (IPv6, socket ICMP, DNS, port, base) | hora (unique) | M1 |
| Terraform provider, serveur MCP | Uptimepage (unique) | hors périmètre v1 |

### 3.8 Comptes et rôles

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Rôles owner / admin / viewer | uptimefish | M1 |
| Sessions navigateur + MFA | Kuma, uptimefish | M2 |
| Multi-comptes (chaque compte voit ses monitors) | hypeup (unique) | M2 |

### 3.9 Architecture, déploiement et ops

| Fonctionnalité | Existant chez | Jalon |
|---|---|---|
| Binaire unique statique (musl), migrations embarquées | tous | M0 |
| Exécution directe, **aucune image conteneur** (décision actée : pas de Docker) | — | M0 |
| Unité systemd durcie, mode de déploiement principal | uptimefish | M0 |
| `/healthz` et `/readyz`, logs structurés texte ou JSON | uptimefish | M0 |
| Script d'installation (`curl … | sh`) | hora, uptimer | M1 |
| Agent « push » pour sonder un réseau privé sans l'exposer | uptimefish (preview), Uptimepage | M2 |
| Haute disponibilité : instances partageant la base, élection d'un leader qui seul exécute les checks | Pingwarden (unique) | M2 |
| Backup/export JSON, restauration | Kuma, Uptimepage | M1 |
| Binaires multi-plateformes : Linux amd64/arm64 (musl), macOS aarch64, Windows | UptimePulse, uptimer | M0 |

### 3.10 Cibles de performance (références concurrentes)

| Métrique | Cible | Référence concurrente |
|---|---|---|
| RAM en production (50 monitors/60 s) | < 15 Mo | UptimePulse ~11 Mo, Pingwarden ~5 MiB |
| Taille binaire | < 25 Mo | Uptimepage 23 Mo (avec tout), uptimer 3 Mo |
| Démarrage à froid | < 2 s | — |
| Écritures DB | SQLite WAL, batchs, agrégats horaires | hora, UptimePulse |
| Bench continu (au-delà de 10k monitors) | non requis v1 | Uptimepage 130k checks/s |

## 4. Décision à trancher : SQLite ou PostgreSQL ?

### 4.1 Comparatif

| Critère | SQLite (WAL) | PostgreSQL |
|---|---|---|
| Déploiement | Aucune dépendance, un fichier à sauvegarder | Un service de plus à opérer, patcher, surveiller |
| Adéquation à la charge d'écriture | Largement suffisant : 50 monitors × 1 check/60 s = ~72 k lignes/jour, trivial en WAL | Surdimensionné pour une instance unique |
| Concurrence | Un seul écrivain (suffisant : un seul processus) | Multi-écrivains, utile si plusieurs instances |
| Haute disponibilité (élection de leader, base partagée) | Pas possible proprement | Nécessaire (choix de Pingwarden) |
| Type Time-series lourd (millions de points, dashboards temps réel) | Bon jusqu'à quelques millions de lignes avec agrégats | Mieux, mais ClickHouse serait le vrai choix (Uptimepage) |
| Requêtes avancées, recherche | LIMITées (pas de full-text riche, JSON partiel) | Completes |
| Backup | copie de fichier + export JSON | pg_dump, plus lourd |
| Sentiment des concurrents | Kuma, hora, uptimer, Keepup, UptimePulse | Pingwarden (pour HA), uptimefish et Uptimepage (les deux) |

### 4.2 Analyse

1. **Le facteur décisif n'est pas la charge, c'est l'architecture de déploiement.** Une instance unique de monitoring écrit très peu : SQLite en mode WAL absorbe l'usage visé sans effort. Postgres ne se justifie que si l'on veut la haute disponibilité (plusieurs instances, élection de leader, comme Pingwarden) ou des dashboards très concurrents.
2. **La promesse produit « un binaire, zéro dépendance » impose SQLite par défaut.** C'est aussi ce qu'utilise Uptime Kuma lui-même : l'expérience Kuma ne prouve pas qu'il faille Postgres, elle prouve que SQLite suffit pour ce produit.
3. **Le risque à éviter : se verrouiller.** Écrire du SQL directement contre rusqlite partout rend la migration Postgres douloureuse (types, upserts, JSON).

### 4.3 Décision actée (30 déc. 2026)

**Décision : SQLite**, confirmée par la cible de déploiement (VPS unique, pas de multi-instance au départ).

- **M0/M1 : SQLite (rusqlite, mode WAL), embarqué**, un seul fichier, migrations exécutées au démarrage.
- **Couche d'accès via un trait `Storage`** (modèle uptimefish : « trait + sqlite et postgres backends »), requêtes écrites dans un dialecte portable, migrations tenues compatibles dès le départ. Ce n'est pas une option : c'est la condition pour que la promesse Postgres de M2 reste tenable sans réécriture.
- **M2 : backend PostgreSQL optionnel**, activé par configuration, requis uniquement pour le mode HA (élection de leader sur table `lease`). Comme le produit est public, cette option a une vraie valeur pour les adopters qui déploient en cluster, même si notre propre déploiement reste un VPS unique.
- **Position sur ClickHouse : hors périmètre.** Uptimepage l'utilise pour ses volumes ; notre cible n'en a pas besoin.

**Critère de bascule documenté (pour la doc publique) :** on migre vers Postgres le jour où l'on veut soit plusieurs instances actives, soit > 500 monitors avec rétention > 1 an, soit des pages de statut à fort trafic lisant directement la base.

## 5. Stack technique

| Brique | Choix | Alternative |
|---|---|---|
| Runtime async | tokio | — |
| HTTP client | reqwest + rustls | hyper direct (mesure DNS/connect/TLS/TTFB séparés) |
| DNS | hickory-dns | trust-dns |
| Serveur web / API | axum | actix-web |
| Templates | Askama (compile-time) | Maud |
| Interactivité UI | HTMX + uPlot embarqués (vendoring, modèle uptimefish) | — |
| SQLite | rusqlite + WAL | sqlx (voir décision 4.3) |
| Email | lettre | — |
| Dates/fuseaux | jiff | chrono-tz |
| i18n UI | rust-i18n (traductions YAML embarquées) — décision : infra branchée dès M0, anglais au lancement | fluent-rs |
| Config | serde + TOML, validation structurée | — |
| Observabilité interne | tracing + tracing-subscriber (JSON) | — |
| TLS embarqué | rustls + **ring** (cross-compilation statique simple, pas de CMake requis) | aws-lc-rs (plus durci, mais exige une toolchain C) |

**Workspace cargo proposé (modèle uptimefish/hora) :** `core` (modèle, scheduler, machine à états), `checker` (sondes), `notify` (canaux), `storage` (trait + backends), `web` (API + dashboard + page de statut), `server` (binaire).

### 5.1 Diffusion open source (décision actée : produit public, licence MIT)

- **CI GitHub Actions dès M0 :** build, tests, clippy, `cargo-audit` sur chaque PR (modèle uptimefish).
- **Releases publiques :** binaires statiques Linux amd64/arm64 (musl), macOS aarch64, Windows. **Pas d'image conteneur** (décision actée) ; si la communauté en publie une, elle restera non officielle.
- **README avec badges** (CI, licence, version), captures d'écran, quick start en 3 commandes.
- **CHANGELOG, CONTRIBUTING, roadmap publique (milestones GitHub)** dès la première release.
- **Documentation utilisateur** : site statique (modèle hora/docs, Starlight ou équivalent) visé M1, README seul suffisant en M0.

## 6. Jalons

| Jalon | Contenu | Durée estimée |
|---|---|---|
| **M0 — MVP** | HTTP/TCP/ICMP, TOML + UI, états + incidents, SQLite WAL, API REST complète, **dashboard complet cliquable (CRUD)**, alertes webhook Discord/Slack/ntfy, anti-faux-positifs, binaire statique + unité systemd, CI + première release publique | 3 à 4 semaines |
| **M1 — Adoptable** | Push/heartbeat, DNS, expiration TLS, email/Telegram, page de statut publique + badges SVG, maintenance, rôles, import Kuma, agrégats + rétention, `/healthz`, doctor, CLI `check` | 2 mois |
| **M2 — Équipe** | Pingwarden-style checks avancés (STARTTLS, BDD, UDP, gRPC, NTP), OIDC, abonnés statut, agents distants, backend Postgres + HA | 3 mois et plus |

## 7. Critères d'acceptation (M0)

1. Le binaire statique démarre par simple exécution (`./illuin`) sur un système vierge, sans dépendance système ni conteneur ; `/healthz` répond ; RAM résidente < 20 Mo avec 20 monitors à 60 s.
2. Un down simulé avec `retries = 3` ne crée d'incident qu'au 3e échec, envoie exactement une notification, et une notification de récupération au retour.
3. Une config TOML invalide refuse le démarrage et liste chaque erreur avec la ligne concernée.
4. Chaque action du dashboard (créer, éditer, pauser, lancer un check) est rejouable en `curl` sur l'API documentée.
5. Redémarrage brutal du processus : zéro perte d'historique, reprise des schedules sans double-notification.
6. Sauvegarde/restauration par copie du fichier SQLite + export JSON vérifiés.

## 8. Risques identifiés

| Risque | Impact | Atténuation |
|---|---|---|
| Portage SQLite→Postgres repoussé puis bloquant | M2 HA impossible | Trait `Storage` + dialecte portable dès M0, test de parité |
| Faux positifs sur réseau instable | Perte de confiance, alertes ignorées | Retries par monitor, seuils, digest quotidien |
| ICMP sans privilèges | Checks ping impossibles en utilisateur normal | `setcap cap_net_raw+ep ./illuin` documenté (plus simple hors conteneur) + fallback TCP |
| Prolifération des canaux de notification | Charge de maintenance | Plugin simple (payload webhook HTTP), canaux natifs limités à 5 |
| Perte de motivation après M0 (classique) | Projet abandonné comme la majorité | M0 visé petit et utilisable en prod dès la première semaine |
| Concurrency bugs (checks/écritures DB) | Corruption, incidents fantômes | Un seul écrivain (canal mpsc vers le stockeur), fuzz des parseurs (modèle hora) |
| Charge communautaire dès la publication (issues, PR, questions) | Dérive du temps de dev | Docs + CONTRIBUTING dès M0, roadmap publique, périmètre M0 volontairement petit |

## 9. Décisions actées et questions restantes

**Actées le 30 décembre 2026 :**

| Sujet | Décision |
|---|---|
| Usage | Produit open source public (pas un simple outil interne) |
| Déploiement | VPS unique → **SQLite** (section 4.3) ; Postgres/HA en option M2 pour les adopters cluster |
| Interface | **Dashboard complet cliquable dès M0** (CRUD via l'UI), en plus du TOML et de l'API |
| Licence | **MIT** |
| Pages de statut | Schéma multi-pages par groupes dès M0, UI d'édition en M1 |
| i18n | Infra branchée dès M0 (rust-i18n), anglais au lancement, français ensuite |
| Offre hébergée | Hors v1, porte ouverte : tout l'état en base, aucune dépendance filesystem hors DB |
| Nom du produit | **Illuin** (section 10) |
| Conteneurs | **Pas de Docker** : binaire statique exécuté directement, systemd en déploiement principal |

**Restent à trancher :**

1. Langues embarquées au lancement : anglais seul, ou anglais + français d'emblée.
2. Relecture finale du périmètre M0 avant lancement du développement.

## 10. Nom du produit : Illuin (décision actée)

**Décision : Illuin**, la Lampe du Nord des Valar (le Silmarillion). Avec Ormal, la Lampe du Sud, elle éclairait le monde au Printemps d'Arda avant les Arbres : un phare qui veille sur le monde, tombé avec sa chute naquit la mer de Helcar.

**Pourquoi ce nom :**

- **Le jeu de mots est le vrai argument** : « ill » en anglais, c'est « malade », et Illuin prévient justement quand vos services tombent malades. Tagline naturelle : *« Illuin knows when your services are ill. »*
- Court (6 lettres), prononçable en français comme en anglais (« il-lu-in »), binary `illuin`, crate `illuin`, repo `illuin`.
- Territoire Tolkien assumé, cohérent avec la culture self-hosted.

**Collision connue et assumée (décision du 30 déc. 2026) :** ILLUIN Technology, entreprise française d'IA (modèles ColPali/ColQwen, org GitHub `illuin-tech`). Domaine d'activité différent (monitoring vs IA documentaire), risque de confusion jugé acceptable. À documenter dans le README (mention « non affilié à ILLUIN Technology »).

**Contrôles à faire à la création (non vérifiables depuis l'environnement actuel) :**

1. Disponibilité de la crate `illuin` sur crates.io (sinon `illuin-monitor`).
2. Disponibilité du dépôt GitHub `illuin` (l'org `illuin-tech` est prise ; le nom seul probablement libre).
3. Domaines : `illuin.dev`, `illuin.io`, `illuin.sh`.
