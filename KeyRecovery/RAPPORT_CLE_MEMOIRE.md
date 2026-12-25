# Black Ledger : récupération de la clé de chiffrement en mémoire

**Analyse :** 22 décembre 2026, 20:42 à 20:51 UTC
**Source :** `Analysis/Memory/WS07_RAM_01.mem`, SHA-256 `0035FF50331D4AC5F3EA70294107ADFA7E1FBC932F9AD88FABB0861C07733EEB`, identique avant et après l'analyse
**Outils :** Volatility 3 (2.28.2), Python et bibliothèque `cryptography`. Le malware n'a pas été exécuté.

## Résultat

| Élément | Valeur |
|---|---|
| Phrase secrète retrouvée | `AtlasFinance_BlackLedger_2024!` |
| Dérivation | SHA-256 |
| Clé AES-256 | `1538f27f31d3b6e574ec9c8ca9204168b3b7767cb103987af355d0bee7c55383` |
| Algorithme et format | AES-256-GCM, nonce (12 octets), données, tag (16 octets) |
| Validation | 30 fichiers sur 30 déchiffrés, 30 SHA-256 conformes au manifeste T0 |

## Démarche et constats

| Étape | Constat | Preuve |
|---|---|---|
| 1. Processus | 28 `a.exe` actifs. Même SHA-256 (`E57C562A...BEFDF`) que le PID 4948, qui a chiffré AtlasData. PID, parent et heure concordent entre mémoire et Sysmon. | `captures/01`, `logs/01` |
| 2. Extraction | Segments mémoire des 28 processus (`windows.vadinfo --dump`). | `captures/02`, `logs/02` |
| 3. Chaînes | 151 648 chaînes distinctes, ASCII et UTF-16, de 8 à 64 caractères. | `captures/03`, `candidates.txt.gz` |
| 4. Test | 2 444 246 essais sur `doc_1.txt.blackledger`, **un seul succès**. | `captures/04`, `resultat_cle.json` |
| 5. Validation | 30 tags valides et 30 empreintes conformes à T0. | `captures/05`, `validation_30.csv` |
| 6. Localisation | Une occurrence dans chacun des 14 processus enfants `a.exe`, en mémoire privée `PAGE_READWRITE`. Aucune dans les 14 processus parents. | `captures/06`, `localisation.csv` |
| Contrôle | 0 occurrence avant l'incident, 14 après. | `captures/07` |

Les 14 occurrences de l'image complète sont donc toutes attribuées à un PID.

## Interprétation

- **Fait :** la phrase présente dans la mémoire des `a.exe` permet de déchiffrer les 30 fichiers.
- **Fait :** ces processus exécutent le même binaire que le PID 4948.
- **Déduction :** le PID 4948 a utilisé cette même phrase. Il n'est plus listé en mémoire, ce qui empêche de l'y observer directement.
- **Explication :** Bulk Extractor cherche des clés AES. La clé dérivée n'a pas été retrouvée en mémoire, seule la phrase l'a été.

## Nature des captures

Les captures montrent une vraie fenêtre de console, avec l'heure UTC du poste d'analyse. Les étapes 1, 4, 5, 6, le contrôle et l'intégrité y sont **réexécutés en direct**. Les étapes 2 et 3 affichent le **journal** de la passe d'origine. L'heure dépend de l'horloge du poste : ce n'est pas un horodatage certifié.

## Reproduire

Depuis `D:\BlackLedger`, dans cet ordre :

```
Tools\volatility-env\Scripts\vol.exe -q --offline -f Analysis\Memory\WS07_RAM_01.mem windows.pslist
python -I -B Analysis\Memory\KeyRecovery\scripts\01_processus.py Analysis\Memory\KeyRecovery\logs\pslist.txt
Tools\volatility-env\Scripts\vol.exe -q --offline -o <dossier du PID> -f Analysis\Memory\WS07_RAM_01.mem windows.vadinfo --pid <PID> --dump
python -I -B Analysis\Memory\KeyRecovery\scripts\03_chaines.py
python -I -B Analysis\Memory\KeyRecovery\scripts\04_test_cles.py
python -I -B Analysis\Memory\KeyRecovery\scripts\06_validation_30.py
python -I -B Analysis\Memory\KeyRecovery\scripts\05_localisation.py
python -I -B Analysis\Memory\KeyRecovery\scripts\07_controle.py
```

`SHA256SUMS.txt` couvre tous les fichiers de ce dossier, sauf lui-même.
