# JARVIS · Passation pour la revue du plan du 22 décembre 2026

**Décision en attente.** Le prochain livrable est le plan révisé. Cette note ne donne aucune autorisation de développer, fusionner, déployer ou relancer une recette. Elle se trouve sur une branche documentaire privée, séparée des branches techniques. Les deux dépôts conservent leurs références de travail.

## 1. Point de départ vérifié

| Source | Référence à comparer au moment de la reprise |
| --- | --- |
| [JARVIS, main](https://github.com/fahimahmedb/JARVIS/tree/59367f6c6a3cadddf992d74905106cf8aca771a3) | `59367f6c6a3cadddf992d74905106cf8aca771a3` |
| [JARVIS-recette, Claude](https://github.com/fahimahmedb/JARVIS-recette/tree/f828e52d07d083bbd8ca9479cc34516cb68b5ab8) | `f828e52d07d083bbd8ca9479cc34516cb68b5ab8` |
| [Socle #140](https://github.com/fahimahmedb/JARVIS/pull/140) | `08f6084c76c850e5b5ac51eb7944b4ba33822401` |
| [Deux projets #144](https://github.com/fahimahmedb/JARVIS/pull/144) | `e766966ca12333346d853585741f1c267c17659b` |
| [Révision exacte #143](https://github.com/fahimahmedb/JARVIS/pull/143) | `21271964c766a040b64952b0cc80b383a0c21dcf` |

Vérifier les têtes courantes. Si une référence évolue, isoler le delta et actualiser les conclusions qui en dépendent. Une comparaison de branches avec main ne remplace jamais leur comparaison directe.

### Inventaire Mac

Quatre répertoires Git accessibles et contrôlés. Aucun changement indexé, modifié ou non suivi hors exclusions dans les quatre. Aucun stash. Une cinquième inscription de worktree, delivery, pointe vers un répertoire temporaire absent. Sa branche est publiée. Aucune suppression effectuée.

| Référence locale | Commit retrouvé sur GitHub | Interprétation |
| --- | --- | --- |
| main | `14f663062c3fbe3deb01330ad0488bdfccf958cc` | Ancêtre de main, en retard de 1 006 commits lors du contrôle. Ne pas l'utiliser comme base. |
| builder/hermes-guards-20261212 | `237cb03c510ee33847c6260817452dc48b95ed72` | Identique à la branche distante |
| qa/hermes-resume-20261212 | `eab56e7c9a10d6342f6f0d9a2566fdacacfd3443` | Identique à la branche distante |
| park/l09b-local-control | `557215285db6a63d44e09d8c08ece16baf4cb2d9` | Identique à la branche distante |
| park/m03-gptoss-cutover | `17c4878b8f12b02d7d9e55777a046e93bef0b749` | Identique à la branche distante. Ne pas réactiver. |
| Travail détaché de coordination Hermès | `b63eac0376848ea99876c6d290ecd2b7a98c111d` | Accessible par SHA |
| Travail détaché de coordination PR | `eafdbd1e240412d11aaa8c398919b83d169e128f` | Accessible par SHA |

Aucun code produit inédit identifié dans ces copies. Les anciennes boucles de relance Dott hors dépôt, les caches, les bases locales, les journaux et les profils générés restent hors transfert. Ne pas reconstruire ces relances. Oracle, les dossiers Mac inaccessibles et les autres espaces d’agents non inspectés restent inconnus. L'absence de preuve locale ne justifie aucune reconstruction.

## 2. Corrections à appliquer au plan

### P0.1 · Réconcilier trois versions et leurs dépendances

[Comparaison #140 vers #144](https://github.com/fahimahmedb/JARVIS/compare/08f6084c76c850e5b5ac51eb7944b4ba33822401...e766966ca12333346d853585741f1c267c17659b) et [sens inverse](https://github.com/fahimahmedb/JARVIS/compare/e766966ca12333346d853585741f1c267c17659b...08f6084c76c850e5b5ac51eb7944b4ba33822401). Ancêtre commun `8090572a9d7f7f0e52e3ca686df2f7e46fd30499`. Les deux têtes ont divergé, avec 3 commits propres à #140 et 9 à #144. La différence de 6 ne mesure pas les apports à reprendre.

- Conserver les protections de retrait de #140, notamment `jarvis/authorized_advice_readback.py`, `jarvis/authorized_documents.py` et `tests/test_m03_document_withdrawal.py`. Comparer les changements propres à #144 dans `jarvis/authorized_advice_wake.py` et les scénarios multi-projets de `dev/m04/`. Prévoir un test combiné de retrait d'un seul projet avec compteurs identiques et préservation de l'autre.
- Revoir séparément les trois fichiers de #143 et le refus d'une révision hors périmètre avant lecture. Démontrer la compatibilité dans le plan de tests, sans déduire une intégration d'un statut de fusion.
- Sur main à la référence indiquée, l'arbre ne contient aucun fichier dans `dev/`. Parmi les 21 fichiers produit et les 26 fichiers de tests modifiés ou ajoutés par la comparaison main…#140, les 13 fichiers ci-dessous contiennent des imports Python directs vers `dev`. Certains imports sont conditionnels. Recenser aussi les dépendances transitives et les données de test avant de choisir quoi extraire. La copie de `jarvis/` et `tests/` seuls est insuffisante.

| Fichier dans #140 | Modules ou paquets importés directement |
| --- | --- |
| [jarvis/authorized_advice_readback.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/jarvis/authorized_advice_readback.py) | `dev.m04.bound_advice_checkpoint`, `dev.m04.bound_tool_advice` |
| [jarvis/authorized_advice_wake.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/jarvis/authorized_advice_wake.py) | `dev.m04.bound_advice_checkpoint`, `dev.m04.bound_tool_advice`, `dev.m04.textual_evidence_cards` |
| [jarvis/document_service.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/jarvis/document_service.py) | `dev.m05.render_brief` |
| [tests/test_document_service.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_document_service.py) | `dev.m05` |
| [tests/test_m03_authorized_advice_readback.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_advice_readback.py) | `dev.m02.l06_tool_judgment`, `dev.m04` |
| [tests/test_m03_authorized_advice_wake.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_advice_wake.py) | `dev.m04`, `dev.m04.git_document_fixture` |
| [tests/test_m03_authorized_documents.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_documents.py) | `dev.m01.document_ed25519`, `dev.m04.git_document_fixture`, `dev.m04.l06_representative_fixture` |
| [tests/test_m03_authorized_schedule.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_schedule.py) | `dev.m01.document_ed25519`, `dev.m04.git_document_fixture` |
| [tests/test_m03_authorized_textual_profile.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_textual_profile.py) | `dev.m04`, `dev.m04.bound_tool_advice`, `dev.m04.l06_representative_fixture`, `dev.m04.l06_tool_advice`, `dev.m04.run_dossier`, `dev.m04.textual_evidence_cards` |
| [tests/test_m03_authorized_worker_process_exit.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_authorized_worker_process_exit.py) | `dev.m04.l06_representative_fixture` |
| [tests/test_m03_document_withdrawal.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_document_withdrawal.py) | `dev.m03` |
| [tests/test_m03_scoped_proposal_ipc.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_scoped_proposal_ipc.py) | `dev.m03` |
| [tests/test_m03_scoped_signed_question.py](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/tests/test_m03_scoped_signed_question.py) | `dev.m02`, `dev.m03`, `dev.m04` |

La présence d'un import ne prouve pas son exécution. Le futur essai devra partir d'un environnement propre, sans autre checkout dans le chemin Python. Prouver la découverte des tests et distinguer réussites, erreurs, échecs et tests ignorés. Les 440 réussites et 12 tests ignorés rapportés par l'audit initial sont un repère à reproduire. Le test Hermès natif reste distinct.

### P0.2 et P0.3 · Protéger les effets et la restitution

- [Expiration dans #140](https://github.com/fahimahmedb/JARVIS/blob/08f6084c76c850e5b5ac51eb7944b4ba33822401/jarvis/core.py#L519-L533). Le traitement documentaire et D04 est spécifique. Une tâche ordinaire peut revenir à PENDING. Distinguer une répétition démontrée sans effet d'une opération à effet incertain. Éprouver STOP, reprise, expiration et révocation, en particulier après effet et avant reçu.
- Requisite conserve une dépendance envers Quant. Distinguer prévention du démarrage implicite et autonomie complète. Vérifier les chemins de démarrage, de préparation et de réparation, ainsi que le modèle réellement utilisé. Ne rien démarrer.
- Sur un même SHA produit et une même base, prévoir un dépôt inédit par A, fermeture du client, poursuite autonome, lecture par B sous droits actuels de la demande d'origine, du résultat, du reçu et des citations. Une tentative, zéro recalcul. Tester aussi le refus d'un avis substitué ou périmé, y compris CALQUE. Distinguer test local, qualification réelle Hermès–Qwen et recette physique Oracle–iPhone.
- Établir la durée d'inférence et l'autorité du bail. Aucun effet après expiration. Le plafond de 24 576 octets n’est pas validé. Prévoir des mesures distinctes des octets JSON, des caractères et des tokens, avec échappements et Unicode.

### J1 · Conserver l'état inconnu

Sur les 14 exécutions Actions visibles au contrôle, 1 précontrôle ARM réussi, 4 échecs Chromium, 5 échecs et 1 exécution ignorée pour Firefox A, 3 échecs du diagnostic Firefox sans envoi. Un contrôle préalable réussi ne valide pas J1. Le nombre d'exécutions Actions n'est pas le nombre de demandes soumises.

| Run / job vérifié | SHA de recette | Conclusion |
| --- | --- | --- |
| [50926750074 / 157208670063](https://github.com/fahimahmedb/JARVIS-recette/actions/runs/50926750074/job/157208670063) | `8de9b214f4205816d1818ea944d153e399ec4aeb` | Échec de la recette A |
| [50931339976 / 157224220916](https://github.com/fahimahmedb/JARVIS-recette/actions/runs/50931339976/job/157224220916) | `f828e52d07d083bbd8ca9479cc34516cb68b5ab8` | Échec du diagnostic sans envoi |

Les deux journaux contiennent `OUTCOME_UNKNOWN_NO_RESUBMIT` et `SUPERVISOR_FIREFOX_PAYLOAD_SERVICE_FAILED`. Ne conclure ni à un envoi ni à son absence. Aucun rejeu, même du diagnostic. Prévoir d'abord la réconciliation en lecture seule des traces et reçus existants. Ne jamais agréger deux recettes, deux bases ou deux versions en une preuve de bout en bout.

## 3. Mandat du prochain tour Antigravity

Rends un **plan complet révisé, en lecture seule**, à partir de ton travail précédent et des écarts vérifiés ici. Utilise AGENTS.md, MANDAT.md, ROADMAP.md, les sections utiles d'ETAT.md et les preuves ciblées des deux dépôts. Ne relis pas toutes les archives. Rattache chaque exigence à sa source et distingue les intitulés officiels de ta synthèse des trois finalités.

1. Confirme ou corrige les écarts ci-dessus sur les sources primaires. Donne les SHA, les résultats des deux comparaisons, les dépendances nécessaires, les deux conclusions J1 et ce qui reste inconnu.
2. Couvre L00 à L12, les trois finalités et INT01 à INT07. Pour chaque lot, indique acquis réutilisables, écart, dépendance, responsable fonctionnel, risque, test décisif, contre-exemple et critère de sortie. Sépare développement, qualification, intégration, activation et usage constaté. Pas de pourcentage tiré du nombre de commits.
3. Propose l'ordre des travaux, le chemin critique, les axes réellement indépendants et les conditions de retour arrière. Détaille le premier changement minimal, les fichiers à conserver ou adapter, les preuves à produire et les conditions d'arrêt. Ne ferme aucune PR sur présomption de doublon.
4. Après les jalons, intègre maintenance, endurance, restauration, qualité du jugement, non-régression et transfert sur cas inédits. Pour les écarts importants, prévoir une comparaison ponctuelle obligatoire avec un résultat fourni par l'Owner depuis sa session ChatGPT, selon des critères explicites. N'utiliser que la réponse observable. Tester les adaptations avant adoption et conserver l'autonomie du système.
5. Termine par une décision motivée pour P0.1 et les conditions de lancement. Aucun changement de fichier, commit, push, fusion, workflow, déploiement, accès Oracle ou activation Quant. Aucun coût additionnel. Attends la validation explicite du plan avant exécution.
