# Rapport d'Incident de Sécurité

**Organisation :** BankSecure Africa (scénario fictif)
**Référence incident :** INC-2026-02-03-001
**Classification :** Confidentiel — Usage interne
**Date de l'incident :** 03 février 2026
**Date du rapport :** 23 juillet 2026
**Analyste :** Caleb GBACADA — Analyste SOC
**Statut :** Clôturé — post-analyse forensique

---

## 1. Résumé exécutif

Le 03 février 2026, un poste de travail interne (`tyler-DESKTOP-W7F98GR`) a été compromis suite à l'ouverture d'une pièce jointe malveillante reçue par courriel de phishing. L'analyse du trafic réseau capturé confirme l'exécution d'un chargeur de type **GuLoader**, ayant déployé un maliciel de la famille **AgentTesla** (infostealer). Ce dernier a exfiltré des identifiants de connexion et un carnet de contacts vers un serveur FTP externe, via le protocole FTP en clair.

Aucune preuve de propagation latérale n'a été identifiée dans la capture disponible. L'incident est classé comme **compromission de poste isolée avec exfiltration de données confirmée**, de sévérité **élevée** compte tenu de la nature bancaire du contexte (BankSecure Africa) et du risque de compromission d'identifiants pouvant faciliter un accès ultérieur à des systèmes internes.

---

## 2. Chronologie de l'incident

Horodatage relatif au début de la capture réseau (T0 = 00:00:00) :

| Heure relative | Événement |
|---|---|
| T0 + 0.07s | Requête DNS vers `drive.google.com` — début de la phase de récupération du payload |
| T0 + 0.34s | Requête DNS vers `drive.usercontent.google.com` — téléchargement du contenu hébergé sur Google Drive |
| T0 + 9.40s | Requête DNS vers `ip-api.com` — vérification de géolocalisation par le maliciel (reconnaissance de l'environnement) |
| T0 + 11.10s | Ouverture de connexion FTP vers `162.241.123.75` (port 21) |
| T0 + 11.27s | Authentification FTP avec les identifiants `edunis@corvineagles.com` |
| T0 + 11.90s | Transfert (`STOR`) du fichier `PW_tyler-DESKTOP-W7F98GR_2026_02_03_16_13_59.html` — données d'identifiants volées |
| T0 + 12.15s | Confirmation serveur : transfert réussi |
| T0 + 12.31s | Transfert (`STOR`) du fichier `Contacts_Thunderbird.txt_tyler-DESKTOP-W7F98GR_2026_02_03_16_14_02.txt` — contacts exfiltrés |
| T0 + 12.50s | Confirmation serveur : transfert réussi |
| T0 + 16.92s | Requête DNS vers `ftp.corvineagles.com`, confirmant la résolution du domaine utilisé pour l'exfiltration |

---

## 3. Analyse technique détaillée

### 3.1 Vecteur d'accès initial
L'infection trouve son origine dans un courriel de phishing usurpant un document d'expédition commercial (objet : *"SHIPPING DOC || INVOICE NO. USF/23-26/072"*), contenant une pièce jointe archive (`.rar`) dissimulant un exécutable de type Nullsoft Installer identifié comme GuLoader.

### 3.2 Récupération du payload — abus de services cloud légitimes
L'analyse du trafic DNS et HTTP révèle que GuLoader n'a pas récupéré son payload final depuis une infrastructure malveillante dédiée, mais depuis **Google Drive** (`drive.google.com`, résolu en `142.250.115.138`, puis `drive.usercontent.google.com`, résolu en `142.251.186.132`). Cette technique d'abus de service cloud légitime permet au trafic de se fondre dans les flux réseau normaux et de contourner les listes de blocage basées sur la réputation d'IP/domaine.

### 3.3 Reconnaissance de l'environnement
Une requête vers le service public `ip-api.com` (résolu en `208.95.112.1`) a été observée avant la phase d'exfiltration. Ce comportement est cohérent avec une vérification de géolocalisation IP par le maliciel, technique fréquemment utilisée pour adapter le comportement du programme selon le pays de la victime ou détecter un environnement d'analyse (sandbox).

### 3.4 Exfiltration de données
Le maliciel a établi une connexion FTP en clair vers `162.241.123.75` (domaine associé : `ftp.corvineagles.com`, CNAME de `corvineagles.com`), authentifiée avec les identifiants `edunis@corvineagles.com` / `cCycu=9Ivup7`. Deux fichiers ont été transférés avec succès :

- Un fichier HTML contenant vraisemblablement des identifiants et mots de passe collectés sur le poste (navigateurs, clients de messagerie)
- Un export du carnet de contacts Thunderbird de la victime

Le protocole FTP utilisé n'étant pas chiffré, l'ensemble des échanges — y compris les identifiants de connexion au serveur d'exfiltration lui-même — a pu être observé en clair dans la capture.

---

## 4. Indicateurs de compromission (IOC)

| Type | Valeur | Rôle |
|---|---|---|
| Adresse IP | `162.241.123.75` | Serveur FTP de destination de l'exfiltration |
| Adresse IP | `208.95.112.1` | Service de géolocalisation utilisé en reconnaissance |
| Domaine | `ftp.corvineagles.com` | Nom d'hôte du serveur d'exfiltration |
| Domaine | `corvineagles.com` | Domaine parent (CNAME) |
| Domaine | `ip-api.com` | Service de géolocalisation |
| Identifiant FTP | `edunis@corvineagles.com` | Compte utilisé pour l'authentification au serveur d'exfiltration |
| Nom d'hôte victime | `tyler-DESKTOP-W7F98GR` | Poste de travail compromis |
| Fichier exfiltré | `PW_tyler-DESKTOP-W7F98GR_2026_02_03_16_13_59.html` | Identifiants/mots de passe volés |
| Fichier exfiltré | `Contacts_Thunderbird.txt_tyler-DESKTOP-W7F98GR_2026_02_03_16_14_02.txt` | Carnet de contacts exfiltré |

---

## 5. Mapping MITRE ATT&CK

| Tactique | Technique | ID | Observation |
|---|---|---|---|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 | Courriel avec pièce jointe `.rar` malveillante |
| Execution | User Execution: Malicious File | T1204.002 | Exécution de l'installeur GuLoader par l'utilisateur |
| Command and Control | Web Service | T1102 | Récupération du payload via Google Drive |
| Discovery | System Location Discovery | T1614 | Requête vers `ip-api.com` |
| Credential Access | Credentials from Password Stores | T1555 | Exfiltration d'un fichier de mots de passe collectés |
| Collection | Data from Local System | T1005 | Collecte du carnet de contacts local |
| Exfiltration | Exfiltration Over Unencrypted Protocol (FTP) | T1048.003 | Transfert des données via FTP en clair |

---

## 6. Évaluation de l'impact et des risques

Conformément aux principes de gestion des incidents de sécurité (**ISO/IEC 27035**), l'impact de cet incident est évalué comme suit :

- **Confidentialité : Impact élevé** — exfiltration confirmée d'identifiants et de données personnelles (contacts)
- **Intégrité : Impact faible** — aucune modification de système observée dans la capture
- **Disponibilité : Impact nul** — aucune interruption de service constatée

**Risque résiduel principal :** les identifiants exfiltrés (navigateurs, messagerie) peuvent permettre un accès non autorisé à d'autres comptes ou systèmes si des identifiants professionnels ou bancaires étaient stockés sur le poste compromis, ouvrant la voie à un mouvement latéral ou une fraude ultérieure.

---

## 7. Recommandations

1. **Confinement immédiat** — isoler le poste `tyler-DESKTOP-W7F98GR` du réseau et procéder à une réinstallation complète après investigation forensique locale
2. **Rotation des identifiants** — forcer le changement de tous les mots de passe potentiellement stockés sur le poste compromis (messagerie, VPN, applications internes)
3. **Blocage des IOC** — ajouter les IP et domaines identifiés aux listes de blocage du pare-feu/proxy (`162.241.123.75`, `corvineagles.com`, `ip-api.com` si non requis pour des usages légitimes)
4. **Contrôle des services cloud** — envisager une inspection applicative (proxy avec inspection SSL) capable de détecter les téléchargements suspects depuis des services cloud légitimes comme Google Drive
5. **Sensibilisation** — renforcer la formation anti-phishing des employés, en particulier sur les courriels de type "documents d'expédition/facture"
6. **Détection FTP sortant** — mettre en place une règle de détection pour tout trafic FTP sortant non autorisé vers Internet, ce protocole n'étant pas censé être utilisé en sortie sur le réseau de BankSecure Africa

---

## 8. Annexes

Les captures d'écran justificatives de l'analyse (environnement VM, hiérarchie des protocoles, trafic FTP filtré, conversations réseau, résolutions DNS, détail du paquet d'authentification) sont intégrées et annotées dans la version PDF de ce rapport : voir [`rapport-incident.pdf`](./rapport-incident.pdf).

**Source de la capture réseau :** malware-traffic-analysis.net — exercice du 03 février 2026, *"GuLoader for AgentTesla style malware with FTP data exfiltration"*
