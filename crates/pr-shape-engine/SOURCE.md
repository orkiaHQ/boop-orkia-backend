# Provenance

Ce crate provient de `riftr-backend/crates/pr-shape-engine` à la révision
`origin/next@b62dca3` de Riftr. Cette source est déclarée sous licence MIT dans
son manifeste Cargo ; le crate conserve donc cette licence au sein du workspace
Orkia, lui-même sous AGPL-3.0-only.

L’intégration Orkia conserve le moteur et ses tests. Une seule adaptation de
compatibilité est appliquée : l’encodage hexadécimal du SHA-256 utilise `hex`
afin de fonctionner avec `sha2 0.11` déjà retenu par Orkia. Le contrat et la
valeur du hash restent identiques.
