# TP DevSecOps — Parties 1, 2, 3, 5, 6 et 8

Dépôt de rendu. Un workflow par scanner dans `.github/workflows/` :

```text
.github/workflows/
├── gitleaks.yml
├── trufflehog.yml
├── semgrep.yml
└── trivy.yml
```

| Partie | Contenu | Où |
| --- | --- | --- |
| 1 | Détection et vérification de secrets (TruffleHog) | `docs/part1-*.txt` |
| 2 | TruffleHog en CI (`--only-verified --fail`) | `.github/workflows/trufflehog.yml` |
| 3 | Purge d'historique `git-filter-repo` | `part3/run_part3.sh`, `docs/part3-scan-after.txt` |
| 5 | SCA Trivy | `.github/workflows/trivy.yml` + fork `python-insecure-app` |
| 6 | SAST Semgrep | `.github/workflows/semgrep.yml`, PR `feature/user-api` |
| 7 | Durcissement Dockerfile + Trivy Image | repo `tp-trivy-sca`, PR #2, `docs/part7-hardened-evidence.txt` |
| 8 | Moteur de triage P0 à P4 | `triage_engine.py`, `docs/triage_output.txt` |

## Liens

* Hub (workflows, triage, réponses) : https://github.com/Kiryn47/tp-devsecops
* Partie 6, PR Semgrep rouge puis verte : https://github.com/Kiryn47/tp-devsecops/pull/1 (preuve des alertes : `docs/semgrep-pr-failure.txt` sur la branche `feature/user-api`)
* Partie 5, copie neuve de `python-insecure-app` : https://github.com/Kiryn47/tp-trivy-sca, PR Trivy rouge (7 CVE `urllib3`) puis verte : https://github.com/Kiryn47/tp-trivy-sca/pull/1

## Écarts par rapport aux énoncés

* TruffleHog : l'action ajoute déjà `--fail`. Le `extra_args: --only-verified --fail` de l'énoncé échoue avec `flag 'fail' cannot be repeated`. Le workflow utilise donc `--only-verified`.
* Les actions sont épinglées à un SHA de commit : Semgrep bloque les tags mutables (`github-actions-mutable-action-tag`), et `trivy-action@master` est remplacé par la dernière release.
* Semgrep : `--sarif-output` à la place de `--sarif --output`, pour garder les alertes lisibles dans les logs. Les ids `nosemgrep` sont ceux des règles réellement déclenchées, car `python.lang.security.injection.os-system` n'existe plus dans le registre.
* Trivy : `CVE-2021-33503` n'affecte pas `urllib3==1.26.5` (corrigée en 1.26.5). Elle est donc utilisée seulement pour montrer le format de `.trivyignore` (avec `exp:`). Les 7 CVE réelles sont corrigées par la mise à jour vers `urllib3==2.8.0`.
* Partie 2 : aucun secret actif n'a été poussé sur GitHub. Le workflow TruffleHog est vert sur `main` et sur la PR.

## Limites assumées

* Aucun PAT GitHub réel n'a été créé : GitHub n'expose pas d'API pour créer un PAT classic. Le lab de la partie 1 utilise un faux `ghp_…` aléatoire. TruffleHog le détecte (`unverified`) mais ne peut pas le vérifier : le résultat `verified = 0` est donc obtenu sans révocation. Pour obtenir le cas `Verified`, remplacer le faux jeton par un vrai PAT sans permission, puis le supprimer.
* La partie 3 a été jouée sur un remote local (dépôt bare) plutôt que sur un dépôt GitHub public contenant des chaînes ressemblant à des secrets. Les commandes sont identiques (`git remote add origin`, `git push --force --all`).

## Partie 1 — réponses

1. Le scan trouve 1 secret (le jeton `ghp_…`) alors que `.env` a disparu du dossier : il reste dans le commit `feat: add initial configuration`. La fausse clé AWS `…EXAMPLEKEY` n'est pas remontée : TruffleHog exige un couple identifiant + secret pour son détecteur AWS.
2. Le jeton GitHub est affiché `Found unverified result 🐷🔑❓` ici (`Found verified result 🐷🔑` pour un jeton actif). Un secret vérifié a été confirmé actif par appel à l'API du fournisseur.
3. `--only-verified` filtre les résultats exploitables.
4. Sur des centaines de dépôts hérités, la majorité des détections sont des exemples, des clés mortes ou des chaînes aléatoires. Ne traiter que les secrets confirmés actifs fait passer la file de tri de milliers de lignes à une courte liste d'urgences réelles.

Révocation > réécriture : toute personne ayant cloné ou forké le dépôt, tout cache et tout mirror garde l'ancien historique, donc le secret reste lisible. Seule la révocation invalide la clé partout. La réécriture (`git filter-repo` / BFG) ne fait qu'assainir le dépôt. Elle vient après la rotation, jamais à la place.

## Partie 2 — réponses

1. Le pipeline repasse au vert car `--only-verified` ne retient que les secrets confirmés actifs par l'API du fournisseur. Après révocation, la clé est inactive (`verified = false`), même si le commit fautif reste dans l'historique de la branche.
2. Un secret sans vérificateur (mot de passe de base interne) n'est jamais `verified` : `--only-verified` le laisse passer. Gitleaks (regex et entropie, tout est détecté, sans vérification) couvre ce trou, mais produit des faux positifs. Stratégie : Gitleaks en pre-commit et en CI pour tout bloquer à bas coût, TruffleHog `--only-verified` pour prioriser les fuites actives, révocation immédiate, push protection GitHub en amont.

## Partie 3 — résultat

Avant : `.env` (jeton) dans le premier commit et `API_KEY` en clair dans `app.py`. Après `--replace-text` puis `--invert-paths --path .env` : `app.py` contient `***REDACTED_SECRET***`, `.env` n'existe plus dans aucun commit, TruffleHog ne trouve plus rien (`docs/part3-scan-after.txt`). Le premier commit, devenu vide, est supprimé par filter-repo.

Rotation obligatoire et coffre-fort : stocker la nouvelle clé dans un gestionnaire de secrets (GitHub Actions Secrets, Vault, Bitwarden) et la lire par variable d'environnement.

## Partie 5 — réponses

1. Une dépendance directe est déclarée dans `requirements/common.in` ou `requirements.txt`. Une dépendance transitive est tirée par une autre (ex. FastAPI tire Starlette, Pydantic, etc.). Les failles critiques s'y nichent car personne ne les a choisies ni ne les surveille, la profondeur de l'arbre est grande, et le code vulnérable est chargé sans que l'équipe le sache (Log4Shell dans des bibliothèques de journalisation embarquées).
2. `--ignore-unfixed` évite de bloquer une livraison pour une faille sans correctif : l'équipe ne peut rien faire. Le bloquant CI doit rester actionnable. Le tableau de bord hebdomadaire doit tout montrer, car la dette non corrigée reste un risque à suivre, à mitiger (WAF, désactivation de fonction) et à surveiller jusqu'à la publication du correctif.
3. La Reachability Analysis détermine si le code applicatif appelle réellement la fonction vulnérable. Si elle n'est jamais exécutée, l'exploitation est impossible dans ce contexte : le risque réel est faible malgré le CVSS. Requalifier P0 en P3 est légitime à condition de le tracer (justification, date d'expiration, revue) et de revérifier à chaque évolution du code.

## Partie 6 — réponses

1. Dans `/user` : Source = `request.args.get("id")` (variable `user_id`). Sink = `cursor.execute(query)`. Sans Sanitizer (requête paramétrée ou validation), `user_id` entre dans le texte SQL : `1' OR '1'='1` modifie la requête.
2. Un fichier par scanner isole les échecs et les temps d'exécution, permet des droits et des déclencheurs propres, s'exécute en parallèle, se relance seul et reste lisible. Un `security.yml` séquentiel bloquerait tous les scanners derrière le premier échec, et l'historique serait difficile à lire.
3. `nosemgrep` supprime une alerte sans corriger la cause. Sans audit (`semgrep --show-suppressed`), des exceptions injustifiées ou périmées s'accumulent. Un Security Champion valide la justification, la traçabilité et l'expiration.

## Partie 7 — durcissement Docker

PR : https://github.com/Kiryn47/tp-trivy-sca/pull/2 (rouge avec `Dockerfile.vulnerable`, verte avec `Dockerfile.hardened`).

| | `vulnerable` (python:3.13) | `hardened` (multi-stage + distroless) |
| --- | --- | --- |
| Taille | 1,91 Go | 211 Mo |
| Utilisateur | root (UID 0) | nonroot (UID 65532) |
| Shell / curl / wget / gcc / nc | tous présents | aucun (`/bin/sh` introuvable) |
| CVE HIGH + CRITICAL (tout) | 497 (OS 492 + Python 5) | 38 |
| CVE HIGH + CRITICAL avec correctif (`--ignore-unfixed`) | 173 (OS 168 + Python 5) | 0 |

Écart avec l'énoncé : le venv `/opt/venv` copié dans distroless a un `python3` cassé (lien vers `/usr/local`). Le Dockerfile installe donc avec `pip install --target=/opt/site-packages`, avec `PYTHONPATH` et le `/usr/bin/python3` de distroless. Le conteneur démarre (Uvicorn). `/` répond 500 aussi sur l'image vulnérable : le problème vient de l'application. `.dockerignore` excluait `*.txt`, d'où l'ajout de `!requirements.txt`.

1. En root, une RCE donne un shell UID 0 dans le conteneur. L'attaquant peut installer des outils, modifier le système de fichiers, lire tous les secrets montés et utiliser les capabilities. Les namespaces ne sont qu'une barrière : une faille noyau, un socket Docker monté ou un conteneur privilégié permet de passer de root-conteneur à root-hôte. En non-root, il reste cantonné à un utilisateur sans droits.
2. Sans shell ni `curl`/`wget`/`gcc`, l'attaquant ne peut ni télécharger un malware, ni compiler, ni enchaîner des commandes, ni installer de paquet. Il doit apporter ses propres binaires, ce qui est plus visible. Les SRE diagnostiquent par logs structurés, métriques Prometheus, traces, ou `kubectl debug` avec un conteneur éphémère (image de debug attachée au pod sans modifier l'image de prod).
3. `trivy fs` ne voit que les manifestes du dépôt (dépendances Python). Seul `trivy image` voit les couches de l'image : paquets et bibliothèques de l'OS (Debian : 492 CVE ici), l'interpréteur Python, les binaires embarqués, les dépendances installées hors manifeste, les secrets laissés dans une couche et les erreurs de configuration du Dockerfile.

## Partie 8 — réponses

1. `CVE-2023-35116` est classée P4 (score 0) car son exploitabilité est `UNREACHABLE` : le multiplicateur 0 annule contexte et sévérité. La fonction vulnérable n'est jamais appelée, donc la faille n'est pas exploitable ici. Se baser sur le CVSS 9.8 brut déclencherait une astreinte, un patch d'urgence et un gel de release inutiles : coût humain et business sans réduction de risque, et une fatigue d'alertes qui fait ignorer les vraies urgences.
2. CISA KEV recense les failles dont l'exploitation active est avérée. La probabilité d'attaque passe de théorique à observée, donc le délai avant compromission est court. Dans la finance et pour les OIV, la réglementation (DORA, NIS2) et le risque systémique imposent de corriger avant d'être visé : un SLA de 24 à 48 h se justifie à lui seul.
3. Le script en fin de job Trivy donne aux développeurs une priorité, un SLA et une action dans le même log que le build, sans tableur ni réunion du lundi. Les règles sont écrites une fois, appliquées à chaque commit, et discutées en code review. AppSec ne trie plus, et les développeurs ne contestent plus une note.

## Utilisation du moteur de triage

```bash
python3 triage_engine.py
trivy fs --format json --output trivy-report.json .
python3 triage_engine.py --json trivy-report.json --asset api --context INTERNET_FACING_CRITICAL --fail-on P1
python3 triage_engine.py --sarif trivy-results.sarif --kev known_exploited_vulnerabilities.json
```
