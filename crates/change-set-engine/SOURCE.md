# Provenance — Change Set Detector V2

Cette crate reprend les modules algorithmiques purs de
`riftr-backend@origin/next@b62dca3` : `collision`, `graph`, `links`, `metrics`,
`suppression`, `title` et `v2`.

Les couches Riftr de persistance, lecture et service ne sont pas importées :
Orkia conserve ses UUID, ses autorisations, ses observations et ses
transactions PostgreSQL. La crate contient donc strictement le détecteur
déterministe et ses types d'entrée/sortie.

La licence du package source est MIT ; elle est déclarée explicitement ici.
