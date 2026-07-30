# 🔍 Projet 1 — Analyse d'un Incident Réseau avec Wireshark

**Scénario :** Analyste SOC chez *BankSecure Africa* (organisation fictive) — investigation d'un trafic réseau suspect suite à une alerte de sécurité.

## 🎯 Contexte

Une capture réseau (PCAP) révèle la compromission d'un poste de travail par un chargeur de type **GuLoader**, déployant un maliciel de la famille **AgentTesla**. L'analyse retrace la chaîne d'infection complète : de la réception d'un email de phishing jusqu'à l'exfiltration de données sensibles (identifiants et contacts) vers un serveur FTP externe.

Point technique notable : le malware utilise **Google Drive comme vecteur de livraison** de son payload — une technique d'abus de service cloud légitime qui contourne les protections réseau basées sur la réputation d'IP/domaine.

## 🛠️ Ce qui a été fait

- Mise en place d'un environnement d'analyse isolé (VM Ubuntu sous VirtualBox)
- Analyse du trafic réseau avec **Wireshark** : hiérarchie des protocoles, filtres FTP/DNS, analyse des conversations réseau
- Reconstitution de la chronologie complète de l'incident à partir des horodatages de la capture
- Identification des indicateurs de compromission (IOC) : IP, domaines, identifiants, fichiers exfiltrés
- Mapping de l'incident sur le référentiel **MITRE ATT&CK** (7 techniques identifiées, de l'accès initial à l'exfiltration)
- Rédaction d'un rapport d'incident complet façon RSSI, référencé **ISO/IEC 27035**, incluant une évaluation des risques et un plan de recommandations priorisé par horizon temporel

## 📄 Livrable

Le rapport complet est disponible dans ce repo :
- [`rapport-incident.md`](./rapport-incident.md) — version source (Markdown)
- [`rapport-incident.pdf`](./rapport-incident.pdf) — version présentable, avec captures d'écran annotées

## 🗂️ Structure du repo

```
projet-2-wireshark-analyse-incident/
├── README.md
├── screenshots/              # captures d'écran de l'analyse (8)
├── rapport-incident.md       # rapport d'incident complet (source de vérité)
└── rapport-incident.pdf      # export présentable du rapport
```

## 🧰 Outils utilisés

- **Wireshark** — analyse de trafic réseau
- **VirtualBox** — environnement d'analyse isolé
- **Source du cas** : [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) — exercice du 03 février 2026 (*GuLoader for AgentTesla style malware with FTP data exfiltration*)

## 📚 Référentiels appliqués

- **MITRE ATT&CK** — mapping des tactiques et techniques observées
- **ISO/IEC 27035** — gestion des incidents de sécurité de l'information
