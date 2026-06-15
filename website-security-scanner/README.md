# webscan — Scanner de vulnérabilités web (audit défensif autorisé)

`webscan` est un script Bash autonome qui orchestre des outils open source
standards pour **auditer en profondeur la sécurité d'un site web que vous
possédez** (ou pour lequel vous avez une autorisation écrite). Il installe ses
dépendances automatiquement et sait se packager en `.deb` autonome.

> ⚠️ **Avertissement légal** — Le scan actif d'un système sans autorisation est
> **illégal** dans la plupart des pays. N'utilisez `webscan` que sur des actifs
> qui **vous appartiennent** ou pour lesquels vous disposez d'une autorisation
> écrite du propriétaire. Vous êtes seul responsable de son usage.

## Ce qu'il fait

Le scan enchaîne 9 modules, chacun produisant un fichier de résultats, plus un
`RAPPORT.md` de synthèse :

| # | Module | Outil | Détecte |
|---|--------|-------|---------|
| 01 | Reconnaissance | `dig` / `whois` | DNS, MX, NS, TXT, propriétaire |
| 02 | En-têtes HTTP | `curl` | HSTS, CSP, X-Frame-Options, cookies non sécurisés… |
| 03 | Empreinte | `whatweb` | CMS, frameworks, versions logicielles |
| 04 | Détection WAF | `wafw00f` | Pare-feu applicatif présent |
| 05 | Ports & services | `nmap` (+ NSE `vuln`) | ports ouverts, services, CVE connues |
| 06 | TLS/SSL | `testssl.sh` | protocoles faibles, chiffrements, certificat |
| 07 | Serveur web | `nikto` | fichiers/config dangereux, en-têtes |
| 08 | Vulnérabilités | `nuclei` | CVE, mauvaises configs (templates à jour) |
| 09 | Application web | `wapiti` | XSS, SQLi, CSRF, SSRF, XXE, traversée… |

## Installation

```bash
# 1. Installer les dépendances (Debian / Ubuntu / Kali)
./webscan.sh install
```

Cela installe via `apt` : `nmap`, `nikto`, `whatweb`, `wapiti`, `sqlmap`,
`dnsutils`, `whois`, `curl`, `jq`, `openssl`… puis récupère `nuclei`,
`testssl.sh` et `wafw00f` (hors dépôts apt) dans `~/.local/share/webscan`.

## Utilisation

```bash
# Audit complet (demande une confirmation d'autorisation interactive)
./webscan.sh scan https://mon-site.example

# Mode non interactif (CI, cron) — confirme explicitement l'autorisation
WEBSCAN_AUTHORIZED=yes ./webscan.sh scan https://mon-site.example
```

Les rapports sont écrits dans `~/webscan-reports/<hôte>_<horodatage>/` :
- `RAPPORT.md` — synthèse lisible avec les constats remontés automatiquement ;
- `00-session.log` … `09-wapiti.txt` — sorties brutes par module.

## Construire un `.deb` autonome

```bash
./webscan.sh build-deb
# → webscan_1.0.0_all.deb

# Installation (apt gère les dépendances) :
sudo apt install ./webscan_1.0.0_all.deb
```

Le paquet déclare toutes ses dépendances apt dans son champ `Depends`, et son
script `postinst` lance `webscan install` pour récupérer `nuclei`/`testssl.sh`.
Après installation, la commande `webscan` est disponible globalement.

## Variables d'environnement

| Variable | Effet | Défaut |
|----------|-------|--------|
| `WEBSCAN_AUTHORIZED=yes` | Confirme l'autorisation (mode non interactif) | (vide) |
| `WEBSCAN_REPORTS` | Répertoire des rapports | `~/webscan-reports` |
| `WEBSCAN_HOME` | Répertoire de données/outils | `~/.local/share/webscan` |
| `WEBSCAN_DEB_OUT` | Répertoire de sortie du `.deb` | `$PWD` |

## Conception responsable

- **Garde-fou d'autorisation** : confirmation explicite (`OUI`) requise avant
  tout scan actif ; refus en mode non interactif sans `WEBSCAN_AUTHORIZED=yes`.
- **Cible unique** : le scan est limité à l'hôte fourni.
- **Débit modéré** : limites de débit et de durée par défaut pour rester poli.
- **Robustesse** : l'absence d'un outil n'interrompt pas l'audit, le module est
  simplement marqué « ignoré ».

## Étape suivante (à venir)

Un second script, construit sur les rapports de celui-ci, proposera des
**remédiations** (correctifs d'en-têtes, durcissement TLS, conseils de
configuration) pour combler les failles identifiées.

## Prérequis

- Debian / Ubuntu / Kali Linux (utilise `apt`)
- `bash` ≥ 4, accès `sudo` pour l'installation des paquets
