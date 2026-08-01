# Provenance — riftr-scan

Les crates `riftr-scan-*` voisines de ce fichier sont importées depuis
`riftr-scan`, référence `origin/next@0d09fd42b1863ee0a32ffc2ca5b799bd671fd47b`.

L'import reprend intégralement les neuf crates source (bibliothèques, CLI et
tests) afin de conserver les comportements vérifiés du scanner : appels Git
en lecture seule durcis, limites de ressources, extraction Tree-sitter,
graphe de dépendances, cache incrémental et liens inter-dépôts.

Les manifestes source déclarent la licence MIT. Chaque crate conservée le
déclare explicitement, plutôt que d'hériter de la licence AGPL du workspace
Orkia.

Compatibilité locale : les deux crates qui calculent des identifiants de graphe
ou de cache utilisent leur `sha2` 0.10 source sous l'alias
`riftr-scan-sha2`, séparé du `sha2` 0.11 déjà employé par Orkia. Cela préserve
les hashes et évite de modifier les dépendances cryptographiques existantes.

L'import ne déclenche aucun scan dans le serveur HTTP. L'exécution doit être
faite par un worker Orkia sur un clone temporaire, avec persistance du SHA,
des limites et des résultats comme projection remplaçable.
