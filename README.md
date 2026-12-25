# Operation Black Ledger — Preuves et artefacts d'investigation (DFIR)

Projet de fin de module de cybersécurité (EMSI, 5e année). Investigation forensique d'un
incident de rançongiciel **simulé dans un laboratoire isolé** contre l'entreprise **fictive**
AtlasFinance. Toutes les données (documents, identifiants, « secrets », clés) sont **fictives**
et produites pour l'exercice ; aucune information réelle n'est présente.

Ce dépôt réunit les **preuves**, les **empreintes (SHA-256)** et les **résultats d'investigation**.
Les supports bruts volumineux (images disque VMDK/E01, mémoire vive, dumps mémoire, exécutables
d'outils) ne sont volontairement **pas** versionnés — seules leurs empreintes le sont, pour la
traçabilité.

## Structure

| Dossier | Contenu |
|---|---|
| `ChainOfCustody/` | Registre des preuves et journal de manipulation (chaîne de possession). |
| `Baseline/` | État de référence T0 du poste (configuration, politique d'audit, Sysmon) et empreintes SHA-256 des données AtlasData. |
| `Evidence/` | Empreintes et métadonnées des preuves acquises (disque, mémoire, réseau, journaux serveur, C2 Caldera). |
| `Analysis/` | Résultats d'investigation : mémoire (Volatility 3), super timeline, chronologie des événements clés, analyse WMI, analyse cryptographique, manifestes et empreintes. |
| `Validation/` | Contrôles d'intégrité : empreintes disque/mémoire/réseau et résultats de validation (KAPE). |
| `KeyRecovery/` | Recouvrement de la clé de chiffrement : scripts, journaux VAD, captures, clé recouvrée et rapport. |

## Empreintes (intégrité)

Chaque support preuve est accompagné de son empreinte SHA-256 (`*SHA256*.csv`, `SHA256SUMS`).
Les originaux restent scellés hors dépôt ; les empreintes versionnées permettent d'en vérifier
l'intégrité.

## Chaîne d'outils (non versionnée)

FTK Imager, KAPE, Arsenal Image Mounter, EZ Tools, Registry Explorer, Timeline Explorer,
Volatility 3, Wireshark, Bulk Extractor.
