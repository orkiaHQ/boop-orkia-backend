# Feuille de route — convergence Orkia × Riftr

## Décision d’architecture

Orkia reste le **système de référence** : PostgreSQL conserve les objets, les
révisions, l’audit, les observations GitHub brutes et les commandes métier.
GitHub reste le remote de code et de collaboration. NATS JetStream reste un
transport asynchrone, jamais une source de vérité.

Riftr apporte des capacités de lecture, de coordination et d’analyse. Nous ne
fusionnons donc pas les deux serveurs. Les capacités retenues deviennent des
projections et des workers Orkia alimentés par les observations déjà conservées
par Orkia.

```mermaid
flowchart LR
  GH["GitHub"] --> API["Serveur Orkia\nOAuth · webhooks · GraphQL"]
  API --> DB["PostgreSQL Orkia\nobservations · audit · versions · outbox"]
  DB --> NATS["JetStream"]
  NATS --> WORKER["Worker Orkia\nreconciliation · projections · réplication"]
  WORKER --> ANALYSIS["Capacités Riftr\nchange sets · scan · PR Shape · sessions agents"]
  ANALYSIS --> DB
  DB --> UI["GraphQL + SSE\nPublic · Workspace · Project Ops"]
```

Conséquence : aucun import direct du serveur Riftr, de son schéma ou de son
transport GraphQL/REST. Les dépendances GitHub sont exécutées dans le worker
Orkia, avec outbox transactionnelle, receipts consommateurs, reprise et DLQ.

## Référence source obligatoire

Toute lecture, copie ou adaptation Riftr doit partir de la branche **`next`**,
épinglée sur :

| Projet | Référence à utiliser | Rôle |
|---|---:|---|
| `riftr-backend` | `origin/next@b62dca3` | fonctionnalités produit et backend |
| `riftr-scan` | `origin/next@0d09fd4` | analyse de code et dépendances |
| `riftr-cli` | `origin/next@d0ecc68` | sessions, attribution et capture agent |
| `riftr-runtime` | `origin/next@671fcac` | uniquement si l’observabilité runtime entre dans le périmètre |

Le worktree backend local `next` était à `e31068b`, six commits derrière
`origin/next`, et contenait des changements CI non commités. Il ne constitue pas
une source d’import. Avant chaque lot, vérifier que la référence distante est
toujours celle décidée ou documenter explicitement le nouveau SHA.

## Ce que Riftr apporte à Orkia

### À reprendre presque tel quel

| Brique | Source | Décision | Intégration Orkia |
|---|---|---|---|
| PR Shape engine | `riftr-backend/crates/pr-shape-engine` | Reprendre comme crate isolé | Crate `orkia-pr-shape` ou dépendance interne ; projection liée au PR Orkia, à son SHA et aux observations source |
| Algorithmes de change sets | `services/change_sets/{collision,graph,links,suppression}.rs` et V2 | Reprendre puis adapter les types | Les fonctions pures restent pures ; persistance et autorisation deviennent Orkia |
| Scan de code | `riftr-scan` | Reprendre graduellement | Extraction de symboles, liens et dépendances ; jobs asynchrones, jamais dans le serveur HTTP |
| Politique d’accès | `access/{roles,policy,subject}.rs` | Reprendre la logique, pas le crate | Traduire org/team/repository vers namespace, rôles locaux et responsabilités Orkia |
| Contrats de sessions agents | `riftr-cli` + `agent_session` | Reprendre le protocole utile | Provenance, agent, modèle, sessions, fichiers, tests, usage et attribution |

Le crate PR Shape est le candidat le plus simple : il ne dépend ni de la base,
ni de GitHub, ni d’un LLM. Il expose des contrats versionnés, des preuves,
des données manquantes explicites et des hashes de contenu. Ses 73 tests ont
été exécutés avec succès sur la révision dont il dérive.

### À adapter aux invariants Orkia

| Capacité Riftr | Valeur produit | Adaptation indispensable |
|---|---|---|
| Change Sets V2 | Regrouper des PR/issues liés, signaler coordination et collisions | Faire des objets Orkia liés aux UUID internes, aux `external_bindings`, à la provenance et aux permissions locales |
| Inbox V2 / notifications | Réduire le bruit et concentrer les actions requises | Alimenter `inbox_items` Orkia, conserver les règles de priorité comme projection explicable |
| Collecte PR, checks, commentaires, historique | Obtenir une évidence de revue riche | Réutiliser les observations GitHub déjà archivées par Orkia ; ne pas créer un second pipeline de synchronisation |
| Graphes de PR et collisions de symboles/fichiers | Anticiper les conflits entre humains et agents | Déclencher sur les événements d’hydratation ; persister le SHA, le hash des entrées et la version de l’analyse |
| Sessions agents live et historiques | Rendre l’assistance visible et attribuable | Persister le minimum durable ; diffuser les battements live via SSE ; séparer clairement les faits, les inférences et les coûts |
| Credentials fournisseurs LLM | Clés par organisation, journal d’accès, rotation | À intégrer seulement si Orkia héberge réellement des appels LLM pour un projet |

### À différer ou exclure

| Élément | Décision | Raison |
|---|---|---|
| `riftr-server`, GraphQL, REST et migrations | Exclure | Couplés au modèle Riftr et incompatibles avec le control plane Orkia |
| Auth magic-link/password Riftr | Exclure | Orkia possède déjà OAuth GitHub et les sessions nécessaires |
| Runtime ClickHouse | Différer | Produit distinct ; ajouter seulement après décision explicite sur l’observabilité runtime |
| Démo Riftr | Exclure | Ne représente pas des données de produit |
| Runner LLM sémantique PR Shape | Différer | Coût, confidentialité, politique fournisseur et évaluation doivent précéder son activation |
| Visual Recap généré | Différer | Peut enrichir les PR, mais n’est pas requis pour la première boucle de coordination |
| Analytics CTO | Différer / évaluer séparément | Ne doit pas imposer une logique de scoring ou une visibilité organisationnelle contraire à Orkia |

## Invariants à préserver

1. **Une écriture Orkia est durable avant toute réplication GitHub.** Toute
   commande crée sa version/audit et son message outbox dans la même transaction.
2. **Toute consommation est idempotente.** Les consommateurs utilisent les
   `consumer_receipts` et les projections ont une clé stable : objet Orkia,
   version de l’algorithme et hash des entrées.
3. **Une projection ne remplace jamais une observation.** Les objets Riftr
   dérivés conservent les références aux observations GitHub, PR/issue internes,
   SHA et versions de contrats qui ont produit leur résultat.
4. **Les droits sont contrôlés dans l’application et la requête de données.**
   Les résultats multi-repository ne doivent jamais être accessibles simplement
   parce qu’un utilisateur appartient au même espace général.
5. **Pas de score de confiance global.** Les signaux Riftr deviennent des
   preuves locales, des états, des collisions ou des recommandations expliquées.
6. **Les agents sont visibles et attribués.** Une session agent doit expliciter
   sa source, son agent, son modèle, ses effets connus, ses limites et son lien
   avec un projet, sans prétendre inférer ce qui n’a pas été observé.
7. **Le serveur HTTP reste léger.** Les clones, parsings, modèles et calculs
   coûteux sont des commandes worker bornées, rejouables et observables.

## Roadmap d’implémentation

### Lot 0 — Figer les sources et préparer le portage

- Consigner les quatre SHA de référence ci-dessus dans la documentation et les
  messages de version des nouveaux crates.
- Ajouter les notices de licence MIT Riftr aux éléments repris. Le projet Orkia
  reste sous AGPL-3.0-only ; les notices et copyrights d’origine sont conservés.
- Ne jamais copier les migrations Riftr. Chaque nouvelle capacité reçoit une
  migration Orkia propre, basée sur les UUID et conventions existants.
- Ajouter des fixtures minimales extraites des observations GitHub Orkia : PR,
  fichiers, commits, checks, discussions et reviews.

**Sortie attendue :** une dépendance de source explicite, des fixtures et une
stratégie de licences ; aucune fonctionnalité utilisateur encore exposée.

### Lot 1 — PR Shape comme première projection

**État au 1er août 2026 : en cours.** Le moteur pur a été porté dans
`crates/pr-shape-engine` depuis `origin/next@b62dca3`, avec ses 73 tests. Une
migration crée `pull_request_shapes`; l’hydratation de fichiers, reviews ou
checks recalcule maintenant la projection et la requête GraphQL
`pullRequestShape(pullRequestId: ID!)` expose son dernier résultat autorisé.
Les preuves encore absentes restent explicitement partielles ou inconnues.
Les commits de PR sont désormais hydratés et versionnés par `head_sha` ; leur
preuve ne devient complète que lorsque leur nombre correspond au total annoncé
par GitHub.

- Créer `crates/pr-shape` ou `crates/analysis-pr-shape` dans le workspace Orkia.
- Importer le moteur pur et ses tests, sans son adaptateur Riftr à SeaORM.
- Ajouter des tables Orkia pour le résultat : PR, `head_sha`, version de contrat,
  hash des preuves, axes, statut, provenance, date de calcul et erreur éventuelle.
- Ajouter le sujet worker `orkia.analysis.pr_shape.compute` ; il est publié par
  la fin d’hydratation détaillée d’un PR.
- Construire les preuves uniquement depuis les objets normalisés et les
  observations archivées par Orkia. Une information absente est `unknown` ou
  `partial`, jamais une valeur inventée.
- Exposer le résultat dans Project Ops, d’abord comme aide de revue en lecture
  seule. Aucune décision automatique.

**Critères d’acceptation :** rejouabilité sur un même SHA, absence de doublon,
invalidation au changement des preuves, UI capable d’expliquer l’origine de
chaque axe.

### Lot 2 — Change Sets V2 et coordination locale

**État au 1er août 2026 : intégré.** Le détecteur pur V2 de
`riftr-backend@origin/next@b62dca3` est importé dans
`crates/change-set-engine` avec ses tests. La migration crée
`change_set_runs`, `change_sets`, `change_set_members` et `change_set_edges`.
Chaque hydratation détaillée de PR recalcule la projection au niveau du
namespace ; les membres sont des UUID Orkia et les groupes ne sont retournés
que si le lecteur a accès à tous leurs dépôts. Les signaux, preuves, métriques
et relations restent persistés et exposés par
`repositoryChangeSets(repositoryId:)`.

- Porter les algorithmes purs de liens, groupes, collisions et suppressions de
  `next`, y compris les raisons de suppression et les niveaux de confiance.
- Créer les projections Orkia `change_sets`, `change_set_members`,
  `change_set_edges` et `change_set_runs` ; tous les membres référencent des
  objets Orkia et leurs bindings externes.
- Déclencher le calcul après toute hydratation de PR/issue ou changement de PR.
  Le calcul se fait par repository/namespace autorisé, jamais globalement.
- Préserver le principe de Riftr : un titre similaire seul ne publie pas un
  groupe ; les signaux et preuves restent visibles.
- Afficher les change sets dans Project Ops et dans l’Inbox lorsqu’une action
  est réellement demandée.

**Critères d’acceptation :** convergence concurrente, provenance complète,
isolation entre espaces et explication de chaque regroupement/suppression.

### Lot 3 — Intelligence de code et impact des changements

**État au 1er août 2026 : intégré au worker.** Les neuf crates
`riftr-scan-*` ont été reprises depuis
`origin/next@0d09fd42b1863ee0a32ffc2ca5b799bd671fd47b` : modèle de graphe,
extracteurs Rust/Go/TypeScript/JavaScript/Python, accès Git durci, cache,
moteur, orchestrateur, linker inter-dépôts et CLI. Leur provenance est décrite
dans `crates/riftr-scan/SOURCE.md`; les manifests conservent leur licence MIT.
Leur suite complète est verte (212 tests). Lorsque `ORKIA_SCAN_ROOT` est
configuré, le worker scanne le clone local en lecture seule
`<root>/<repository_uuid>` après l'hydratation et persiste `analysis_runs`,
noeuds, arêtes, couverture, fichiers refusés, appels non résolus, hash et
erreurs. `repositoryAnalysis(repositoryId:)` retourne la dernière projection
autorisée. Le provisionnement et l'isolation physique des clones restent une
responsabilité d'infrastructure, hors du serveur HTTP et sans token dans une
commande Git.

- Portage depuis `riftr-scan@0d09fd4`, en commençant par les modèles, les
  extracteurs et le linker ; activer les dépendances HTTP inter-repositories
  après validation sur des fixtures Orkia.
- Encapsuler tout accès Git dans le worker : timeouts, limite de taille, dépôt
  temporaire isolé, nettoyage garanti et credentials jamais présents dans les
  arguments d’un processus.
- Persister `analysis_run`, graphes, nœuds, arêtes, version extracteur, hash de
  contenu et erreurs. Les résultats sont des projections remplaçables.
- Alimenter ensuite les collisions de change sets et le reach PR Shape.

**Critères d’acceptation :** échec Git explicite (jamais un graphe vide),
reproductibilité par SHA, absence de fuite de token et budget d’exécution borné.

### Lot 4 — Inbox réellement actionnable

- Adapter le classement Riftr Inbox V2 : demandes de review, mentions,
  assignations, PR bloquées, changements de state et archivage.
- Utiliser les objets `inbox_items` et `inbox_threads` Orkia existants ; les
  règles de priorité deviennent une projection versionnée et testée.
- Ajouter des liens vers les conflits de sync, gates, change sets, PR Shape et
  travaux d’agents uniquement lorsqu’ils impliquent une action humaine.
- Conserver le Feed comme journal condensé et l’Inbox comme liste de travail.

**Critères d’acceptation :** chaque item expose sa raison, son origine et une
action ; un refresh GitHub ne crée pas de doublon ni ne rouvre un item clôturé.

### Lot 5 — Sessions et attribution des agents

- Définir un protocole de capture compatible avec la partie utile de
  `riftr-cli@d0ecc68` : session, mode de capture, agent, modèle, repository,
  branche, touches de fichiers, tests, usage et liens de commit/PR.
- Créer les tables Orkia pour sessions historiques et l’état live. Les
  heartbeats expirent ; les faits finaux sont append-only/audités.
- Ajouter les détections de collisions fichier/symbole et les rattacher aux
  change sets plutôt que de créer un score global d’agent.
- Exposer dans le profil et Project Ops : qui travaille, sur quoi, depuis quand,
  avec quelles preuves et quelles zones de chevauchement.

**Critères d’acceptation :** attribution explicite, retrys idempotents,
aucun contenu sensible inutilement capturé, isolation par projet.

### Lot 6 — Capacités assistées optionnelles

- Évaluer le runner sémantique PR Shape avec un protocole d’évaluation et une
  limite de coût avant son intégration.
- Si les LLM sont hébergés par Orkia, adapter la gestion de credentials Riftr :
  enveloppes chiffrées par organisation, rotation, journal d’accès et contrôle
  d’autorisation avant déchiffrement.
- Évaluer Visual Recap comme artefact de PR distinct, asynchrone et traçable.
- Ne lancer Runtime/ClickHouse qu’après un ADR produit spécifique.

## Risques et garde-fous

| Risque | Garde-fou |
|---|---|
| Deux synchronisations GitHub concurrentes | Orkia est le seul connecteur ; Riftr ne fournit que des projections |
| Régression multi-tenant | Autorisation dans les services, scopes explicites, tests d’isolation par namespace/repository |
| Analyse lente ou coûteuse | Worker, timeouts, quotas, cache par SHA/hash/version et DLQ |
| Résultat algorithmique présenté comme certitude | États `unknown`/`partial`, raisons et preuves visibles, aucune décision automatique |
| Fuite de credentials GitHub | Chiffrement existant, process sans token dans l’argv, logs nettoyés, accès de moindre privilège |
| Projections non rejouables | Version de l’algorithme + hash des entrées + observations sources conservées |
| Portage impossible à cause de SeaORM 1.1 | Ne copier que les algorithmes purs ; écrire les adaptateurs sur SeaORM 2 côté Orkia |

## Ordre de valeur

1. PR Shape, preuves de revue et change sets : coordination immédiate et
   explicable.
2. Scan de code et collisions : anticipation des conflits humain-agent.
3. Inbox actionnable : réduction du bruit au quotidien.
4. Sessions agents : attribution et collaboration visible.
5. LLM, visual recap et runtime : options différées et évaluées.

## Décisions à prendre avant les lots 3 et 6

- Quelle isolation retenons-nous pour le clonage/analyse de dépôt : processus,
  conteneur jetable ou runner dédié ?
- Les providers LLM sont-ils gérés par l’organisation, par l’utilisateur ou pas
  du tout dans V1 ?
- Quel niveau de détail d’une session agent peut être stocké durablement sans
  conserver de contenu sensible inutile ?
- Le graphe de dépendances doit-il être recalculé pour tous les repos importés
  ou seulement pour les repos explicitement activés dans Project Ops ?

## Références locales

- Backend Orkia : `backend/README.md`, `crates/infrastructure/src/store.rs`,
  `crates/infrastructure/src/nats.rs`.
- Backend Riftr : `riftr-backend` branche `origin/next`.
- Scanner Riftr : `riftr-scan` branche `origin/next`.
- CLI Riftr : `riftr-cli` branche `origin/next`.
