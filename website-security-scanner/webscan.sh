#!/usr/bin/env bash
#
# webscan — Scanner de vulnérabilités web (audit défensif autorisé)
#
# Orchestrateur d'outils open source standards (nmap, nikto, nuclei, wapiti,
# testssl.sh, whatweb, wafw00f, sqlmap...) pour auditer EN PROFONDEUR un site
# web dont VOUS êtes propriétaire ou pour lequel vous disposez d'une
# autorisation écrite.
#
# Sous-commandes :
#   webscan install            Installe toutes les dépendances
#   webscan scan <url>         Lance un audit complet sur une cible
#   webscan build-deb          Construit un paquet .deb autonome
#   webscan version            Affiche la version
#   webscan help               Affiche l'aide
#
# AVERTISSEMENT LÉGAL
#   Scanner un système sans autorisation explicite est ILLÉGAL dans la
#   plupart des juridictions. N'utilisez cet outil que sur des actifs qui
#   VOUS APPARTIENNENT ou pour lesquels vous avez une autorisation écrite.
#   Vous êtes seul responsable de l'usage que vous en faites.
#
set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------
readonly WEBSCAN_VERSION="1.0.0"
readonly WEBSCAN_NAME="webscan"

# Répertoires de travail (surchargés par les variables d'environnement)
WEBSCAN_HOME="${WEBSCAN_HOME:-$HOME/.local/share/webscan}"
WEBSCAN_TOOLS="${WEBSCAN_TOOLS:-$WEBSCAN_HOME/tools}"
WEBSCAN_REPORTS="${WEBSCAN_REPORTS:-$HOME/webscan-reports}"

# Couleurs (désactivées si la sortie n'est pas un terminal)
if [[ -t 1 ]]; then
  C_RED=$'\033[1;31m'; C_GRN=$'\033[1;32m'; C_YLW=$'\033[1;33m'
  C_BLU=$'\033[1;34m'; C_CYN=$'\033[1;36m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_CYN=""; C_DIM=""; C_RST=""
fi

# ---------------------------------------------------------------------------
# Journalisation
# ---------------------------------------------------------------------------
log()   { printf '%s[*]%s %s\n' "$C_BLU" "$C_RST" "$*"; }
ok()    { printf '%s[+]%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn()  { printf '%s[!]%s %s\n' "$C_YLW" "$C_RST" "$*" >&2; }
err()   { printf '%s[x]%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
die()   { err "$*"; exit 1; }
step()  { printf '\n%s==>%s %s%s%s\n' "$C_CYN" "$C_RST" "$C_CYN" "$*" "$C_RST"; }

trap 'err "Erreur ligne $LINENO (code $?). Abandon."' ERR

# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }

# Exécute en root si nécessaire (via sudo si disponible)
as_root() {
  if is_root; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    die "Cette opération nécessite les droits root et 'sudo' est introuvable."
  fi
}

# ---------------------------------------------------------------------------
# Installation des dépendances
# ---------------------------------------------------------------------------

# Paquets installables via apt
APT_PACKAGES=(
  curl wget git jq ca-certificates
  dnsutils whois
  nmap nikto whatweb wapiti sqlmap
  python3 python3-pip python3-venv
  openssl
)

cmd_install() {
  step "Installation des dépendances de $WEBSCAN_NAME"

  if ! have apt-get; then
    die "apt-get introuvable. Ce script cible Debian/Ubuntu/Kali. Installez les outils manuellement sur les autres distributions."
  fi

  log "Mise à jour des index de paquets..."
  as_root apt-get update -y

  log "Installation des paquets système (${#APT_PACKAGES[@]} paquets)..."
  # On installe paquet par paquet pour ne pas tout faire échouer si un seul
  # paquet est absent des dépôts.
  local pkg
  for pkg in "${APT_PACKAGES[@]}"; do
    if as_root apt-get install -y --no-install-recommends "$pkg" >/dev/null 2>&1; then
      ok "installé : $pkg"
    else
      warn "paquet indisponible (ignoré) : $pkg"
    fi
  done

  mkdir -p "$WEBSCAN_TOOLS"

  install_nuclei
  install_testssl
  install_wafw00f
  install_nuclei_templates

  ok "Installation terminée."
  log "Outils auxiliaires dans : $WEBSCAN_TOOLS"
}

# nuclei — scanner de vulnérabilités à base de templates (Go, binaire statique)
install_nuclei() {
  if have nuclei; then ok "nuclei déjà présent"; return; fi
  log "Téléchargement de nuclei..."
  local arch tag url tmp
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    armv7l) arch="armv6" ;;
    *) warn "Architecture $(uname -m) non gérée pour nuclei, ignoré"; return ;;
  esac
  tag="$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
          | jq -r '.tag_name' 2>/dev/null | sed 's/^v//')" || tag=""
  [[ -z "$tag" || "$tag" == "null" ]] && { warn "Version nuclei indéterminée, ignoré"; return; }
  url="https://github.com/projectdiscovery/nuclei/releases/download/v${tag}/nuclei_${tag}_linux_${arch}.zip"
  tmp="$(mktemp -d)"
  if curl -fsSL "$url" -o "$tmp/nuclei.zip" && have unzip; then
    unzip -o -q "$tmp/nuclei.zip" -d "$tmp"
    as_root install -m 0755 "$tmp/nuclei" /usr/local/bin/nuclei
    ok "nuclei v$tag installé"
  elif ! have unzip; then
    as_root apt-get install -y unzip >/dev/null 2>&1 && install_nuclei
  else
    warn "Échec du téléchargement de nuclei (ignoré)"
  fi
  rm -rf "$tmp"
}

install_nuclei_templates() {
  if have nuclei; then
    log "Mise à jour des templates nuclei..."
    nuclei -update-templates >/dev/null 2>&1 || warn "Mise à jour des templates nuclei échouée (ignoré)"
  fi
}

# testssl.sh — audit complet de la configuration TLS/SSL
install_testssl() {
  if have testssl.sh || [[ -x "$WEBSCAN_TOOLS/testssl.sh/testssl.sh" ]]; then
    ok "testssl.sh déjà présent"; return
  fi
  log "Téléchargement de testssl.sh..."
  if git clone --depth 1 https://github.com/drwetter/testssl.sh.git \
       "$WEBSCAN_TOOLS/testssl.sh" >/dev/null 2>&1; then
    ok "testssl.sh installé"
  else
    warn "Échec du clonage de testssl.sh (ignoré)"
  fi
}

# wafw00f — détection de pare-feu applicatif (WAF)
install_wafw00f() {
  if have wafw00f; then ok "wafw00f déjà présent"; return; fi
  log "Installation de wafw00f (pip)..."
  if pip3 install --quiet --break-system-packages wafw00f >/dev/null 2>&1 \
     || pip3 install --quiet wafw00f >/dev/null 2>&1; then
    ok "wafw00f installé"
  else
    warn "Échec de l'installation de wafw00f (ignoré)"
  fi
}

# Localise testssl.sh quel que soit son mode d'installation
testssl_bin() {
  if have testssl.sh; then command -v testssl.sh
  elif [[ -x "$WEBSCAN_TOOLS/testssl.sh/testssl.sh" ]]; then echo "$WEBSCAN_TOOLS/testssl.sh/testssl.sh"
  else return 1; fi
}

# ---------------------------------------------------------------------------
# Garde-fou d'autorisation
# ---------------------------------------------------------------------------

# Vérifie que l'utilisateur confirme être autorisé à scanner la cible.
# Contournable de façon non interactive avec : WEBSCAN_AUTHORIZED=yes
authorization_gate() {
  local target="$1"

  if [[ "${WEBSCAN_AUTHORIZED:-}" == "yes" ]]; then
    warn "Autorisation confirmée via WEBSCAN_AUTHORIZED=yes pour : $target"
    return 0
  fi

  cat <<EOF

${C_YLW}========================= AVERTISSEMENT LÉGAL =========================${C_RST}
Vous êtes sur le point de scanner activement :

    ${C_CYN}$target${C_RST}

Le scan actif d'un système sans autorisation est ILLÉGAL dans la plupart
des pays. Ne continuez QUE si :

  • ce site VOUS APPARTIENT, ou
  • vous disposez d'une AUTORISATION ÉCRITE du propriétaire.

Vous êtes seul responsable de l'usage de cet outil.
${C_YLW}======================================================================${C_RST}

EOF

  if [[ ! -t 0 ]]; then
    die "Confirmation requise mais entrée non interactive. Relancez avec WEBSCAN_AUTHORIZED=yes si vous êtes autorisé."
  fi

  local answer
  read -r -p "Confirmez-vous être autorisé à tester cette cible ? (tapez OUI) : " answer
  [[ "$answer" == "OUI" ]] || die "Autorisation non confirmée. Abandon."
}

# ---------------------------------------------------------------------------
# Analyse de l'URL cible
# ---------------------------------------------------------------------------
TARGET_URL=""; TARGET_HOST=""; TARGET_SCHEME=""; TARGET_PORT=""

parse_target() {
  local raw="$1"
  # Ajoute un schéma par défaut si absent
  [[ "$raw" =~ ^https?:// ]] || raw="https://$raw"
  TARGET_URL="$raw"
  TARGET_SCHEME="${raw%%://*}"
  local rest="${raw#*://}"
  rest="${rest%%/*}"          # retire le chemin
  rest="${rest%%\?*}"         # retire la query
  TARGET_HOST="${rest%%:*}"   # hôte sans port
  if [[ "$rest" == *:* ]]; then
    TARGET_PORT="${rest##*:}"
  else
    [[ "$TARGET_SCHEME" == "https" ]] && TARGET_PORT="443" || TARGET_PORT="80"
  fi
  [[ -n "$TARGET_HOST" ]] || die "Impossible d'extraire l'hôte depuis : $1"
}

# ---------------------------------------------------------------------------
# Modules de scan
# ---------------------------------------------------------------------------
OUTDIR=""   # défini par cmd_scan

run_module() {
  # run_module <nom> <fichier-sortie> <commande...>
  local name="$1" outfile="$2"; shift 2
  step "Module : $name"
  if [[ ! -x "$(command -v "$1" 2>/dev/null)" && ! -x "$1" ]]; then
    warn "$1 introuvable — module '$name' ignoré (lancez 'webscan install')"
    echo "[ignoré : outil absent]" > "$outfile"
    return 0
  fi
  log "Commande : ${C_DIM}$*${C_RST}"
  # On ne fait jamais échouer le scan global si un module échoue.
  if "$@" >"$outfile" 2>&1; then
    ok "$name terminé → $(basename "$outfile")"
  else
    warn "$name a renvoyé un code non nul (voir $(basename "$outfile"))"
  fi
}

# 1. Résolution DNS et WHOIS
module_recon() {
  step "Module : Reconnaissance (DNS / WHOIS)"
  {
    echo "### Résolution DNS"
    if have dig; then
      dig +short A "$TARGET_HOST"; dig +short AAAA "$TARGET_HOST"
      echo; echo "### Enregistrements MX"; dig +short MX "$TARGET_HOST"
      echo; echo "### Enregistrements TXT"; dig +short TXT "$TARGET_HOST"
      echo; echo "### Serveurs de noms"; dig +short NS "$TARGET_HOST"
    else
      getent hosts "$TARGET_HOST" || true
    fi
    echo; echo "### WHOIS"
    have whois && whois "$TARGET_HOST" 2>/dev/null | head -n 60 || echo "whois indisponible"
  } > "$OUTDIR/01-recon.txt" 2>&1
  ok "Reconnaissance terminée → 01-recon.txt"
}

# 2. En-têtes HTTP de sécurité
module_headers() {
  step "Module : En-têtes de sécurité HTTP"
  local hdr="$OUTDIR/02-headers.txt"
  {
    echo "### En-têtes bruts ($TARGET_URL)"
    curl -sSIL --max-time 30 -A "webscan/$WEBSCAN_VERSION" "$TARGET_URL" || true
    echo; echo "### Analyse des en-têtes de sécurité"
    local headers; headers="$(curl -sSIL --max-time 30 -A "webscan/$WEBSCAN_VERSION" "$TARGET_URL" 2>/dev/null || true)"
    local h
    for h in "Strict-Transport-Security" "Content-Security-Policy" \
             "X-Frame-Options" "X-Content-Type-Options" \
             "Referrer-Policy" "Permissions-Policy" \
             "X-XSS-Protection" "Cross-Origin-Opener-Policy"; do
      if grep -qi "^$h:" <<<"$headers"; then
        echo "[OK]      $h présent"
      else
        echo "[MANQUE]  $h absent"
      fi
    done
    echo; echo "### Cookies — drapeaux de sécurité"
    if grep -qi "^set-cookie:" <<<"$headers"; then
      grep -i "^set-cookie:" <<<"$headers" | while IFS= read -r line; do
        grep -qi "Secure"   <<<"$line" || echo "[!] Cookie sans 'Secure'   : $line"
        grep -qi "HttpOnly" <<<"$line" || echo "[!] Cookie sans 'HttpOnly' : $line"
        grep -qi "SameSite" <<<"$line" || echo "[!] Cookie sans 'SameSite' : $line"
      done
    else
      echo "Aucun cookie défini."
    fi
  } > "$hdr" 2>&1
  ok "En-têtes analysés → 02-headers.txt"
}

# 3. Empreinte technologique
module_fingerprint() {
  run_module "Empreinte (whatweb)" "$OUTDIR/03-whatweb.txt" \
    whatweb -a 3 --color never "$TARGET_URL"
}

# 4. Détection de WAF
module_waf() {
  run_module "Détection WAF (wafw00f)" "$OUTDIR/04-waf.txt" \
    wafw00f "$TARGET_URL"
}

# 5. Ports et services
module_nmap() {
  run_module "Ports & services (nmap)" "$OUTDIR/05-nmap.txt" \
    nmap -Pn -sV -T3 --top-ports 1000 \
    --script "default,vuln,http-enum,http-headers,ssl-enum-ciphers" \
    "$TARGET_HOST"
}

# 6. Configuration TLS/SSL
module_tls() {
  step "Module : Configuration TLS/SSL (testssl.sh)"
  local bin
  if bin="$(testssl_bin)"; then
    log "Commande : ${C_DIM}$bin --quiet --color 0 ${TARGET_HOST}:${TARGET_PORT}${C_RST}"
    "$bin" --quiet --color 0 --severity LOW \
      "${TARGET_HOST}:${TARGET_PORT}" > "$OUTDIR/06-tls.txt" 2>&1 \
      || warn "testssl.sh a renvoyé un code non nul"
    ok "TLS analysé → 06-tls.txt"
  else
    warn "testssl.sh introuvable — module ignoré (lancez 'webscan install')"
    echo "[ignoré : testssl.sh absent]" > "$OUTDIR/06-tls.txt"
  fi
}

# 7. Scanner serveur web
module_nikto() {
  run_module "Scanner serveur (nikto)" "$OUTDIR/07-nikto.txt" \
    nikto -host "$TARGET_URL" -maxtime 600 -Tuning x
}

# 8. Vulnérabilités à base de templates
module_nuclei() {
  step "Module : Vulnérabilités (nuclei)"
  if have nuclei; then
    log "Commande : ${C_DIM}nuclei -u $TARGET_URL -severity low,medium,high,critical${C_RST}"
    nuclei -u "$TARGET_URL" -severity low,medium,high,critical \
      -rate-limit 50 -timeout 10 -no-color \
      -o "$OUTDIR/08-nuclei.txt" >/dev/null 2>&1 \
      || warn "nuclei a renvoyé un code non nul"
    [[ -s "$OUTDIR/08-nuclei.txt" ]] || echo "Aucune correspondance de template." > "$OUTDIR/08-nuclei.txt"
    ok "nuclei terminé → 08-nuclei.txt"
  else
    warn "nuclei introuvable — module ignoré (lancez 'webscan install')"
    echo "[ignoré : nuclei absent]" > "$OUTDIR/08-nuclei.txt"
  fi
}

# 9. Scanner d'application web (XSS, SQLi, traversée, etc.)
module_wapiti() {
  step "Module : Application web (wapiti)"
  if have wapiti; then
    log "Commande : ${C_DIM}wapiti -u $TARGET_URL (scope page, modules courants)${C_RST}"
    wapiti -u "$TARGET_URL" \
      --scope folder --max-scan-time 600 --flush-session \
      -m "backup,brute_login_form,cookieflags,csrf,exec,file,htaccess,http_headers,methods,permanentxss,redirect,sql,ssrf,xss,xxe" \
      -f txt -o "$OUTDIR/09-wapiti.txt" >/dev/null 2>&1 \
      || warn "wapiti a renvoyé un code non nul"
    [[ -f "$OUTDIR/09-wapiti.txt" ]] || echo "Aucun rapport généré." > "$OUTDIR/09-wapiti.txt"
    ok "wapiti terminé → 09-wapiti.txt"
  else
    warn "wapiti introuvable — module ignoré (lancez 'webscan install')"
    echo "[ignoré : wapiti absent]" > "$OUTDIR/09-wapiti.txt"
  fi
}

# ---------------------------------------------------------------------------
# Génération du rapport de synthèse
# ---------------------------------------------------------------------------
generate_report() {
  step "Génération du rapport de synthèse"
  local report="$OUTDIR/RAPPORT.md"
  {
    echo "# Rapport d'audit de sécurité web"
    echo
    echo "- **Cible** : \`$TARGET_URL\`"
    echo "- **Hôte** : \`$TARGET_HOST:$TARGET_PORT\`"
    echo "- **Date** : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "- **Outil** : $WEBSCAN_NAME v$WEBSCAN_VERSION"
    echo
    echo "> ⚠️ Audit réalisé sous la seule responsabilité de l'opérateur, qui"
    echo "> déclare être autorisé à tester cette cible."
    echo
    echo "## Constats remontés automatiquement"
    echo
    local findings=0
    # En-têtes manquants
    if grep -q "\[MANQUE\]" "$OUTDIR/02-headers.txt" 2>/dev/null; then
      echo "### En-têtes de sécurité manquants"; echo '```'
      grep "\[MANQUE\]" "$OUTDIR/02-headers.txt"; echo '```'; echo
      findings=$((findings+1))
    fi
    # Cookies non sécurisés
    if grep -q "Cookie sans" "$OUTDIR/02-headers.txt" 2>/dev/null; then
      echo "### Cookies sans drapeaux de sécurité"; echo '```'
      grep "Cookie sans" "$OUTDIR/02-headers.txt"; echo '```'; echo
      findings=$((findings+1))
    fi
    # nuclei
    if [[ -s "$OUTDIR/08-nuclei.txt" ]] && ! grep -q "Aucune correspondance" "$OUTDIR/08-nuclei.txt"; then
      echo "### Vulnérabilités nuclei"; echo '```'
      cat "$OUTDIR/08-nuclei.txt"; echo '```'; echo
      findings=$((findings+1))
    fi
    # wapiti — lignes de vulnérabilités
    if grep -qiE "vulnerab|injection|xss|found" "$OUTDIR/09-wapiti.txt" 2>/dev/null; then
      echo "### Constats wapiti (extrait)"; echo '```'
      grep -iE "vulnerab|injection|xss|csrf|sql|found" "$OUTDIR/09-wapiti.txt" | head -n 40; echo '```'; echo
      findings=$((findings+1))
    fi
    # nikto — lignes intéressantes
    if grep -qE "^\+ " "$OUTDIR/07-nikto.txt" 2>/dev/null; then
      echo "### Constats nikto (extrait)"; echo '```'
      grep -E "^\+ " "$OUTDIR/07-nikto.txt" | head -n 40; echo '```'; echo
      findings=$((findings+1))
    fi
    [[ "$findings" -eq 0 ]] && echo "_Aucun constat critique détecté automatiquement. Consultez les rapports détaillés ci-dessous._" && echo

    echo "## Rapports détaillés par module"
    echo
    echo "| # | Module | Fichier |"
    echo "|---|--------|---------|"
    echo "| 01 | Reconnaissance DNS/WHOIS | \`01-recon.txt\` |"
    echo "| 02 | En-têtes de sécurité | \`02-headers.txt\` |"
    echo "| 03 | Empreinte technologique | \`03-whatweb.txt\` |"
    echo "| 04 | Détection WAF | \`04-waf.txt\` |"
    echo "| 05 | Ports & services | \`05-nmap.txt\` |"
    echo "| 06 | Configuration TLS/SSL | \`06-tls.txt\` |"
    echo "| 07 | Scanner serveur | \`07-nikto.txt\` |"
    echo "| 08 | Vulnérabilités (nuclei) | \`08-nuclei.txt\` |"
    echo "| 09 | Application web (wapiti) | \`09-wapiti.txt\` |"
    echo
    echo "---"
    echo "_Généré par $WEBSCAN_NAME — gardez ce rapport confidentiel._"
  } > "$report"
  ok "Rapport de synthèse → $report"
}

# ---------------------------------------------------------------------------
# Commande : scan
# ---------------------------------------------------------------------------
cmd_scan() {
  local target="${1:-}"
  [[ -n "$target" ]] || die "Usage : $WEBSCAN_NAME scan <url>"

  parse_target "$target"
  authorization_gate "$TARGET_URL"

  local ts; ts="$(date '+%Y%m%d-%H%M%S')"
  OUTDIR="$WEBSCAN_REPORTS/${TARGET_HOST}_${ts}"
  mkdir -p "$OUTDIR"

  step "Démarrage de l'audit"
  log "Cible   : $TARGET_URL"
  log "Hôte    : $TARGET_HOST:$TARGET_PORT"
  log "Rapports: $OUTDIR"

  # Journal complet de la session
  exec > >(tee "$OUTDIR/00-session.log") 2>&1

  module_recon
  module_headers
  module_fingerprint
  module_waf
  module_nmap
  module_tls
  module_nikto
  module_nuclei
  module_wapiti

  generate_report

  step "Audit terminé"
  ok "Tous les résultats sont dans : $OUTDIR"
  ok "Synthèse : $OUTDIR/RAPPORT.md"
}

# ---------------------------------------------------------------------------
# Commande : build-deb — construit un paquet .deb autonome
# ---------------------------------------------------------------------------
cmd_build_deb() {
  step "Construction du paquet .deb autonome"

  local script_path
  script_path="$(readlink -f "${BASH_SOURCE[0]}")"

  local workdir pkgname pkgver arch
  pkgname="$WEBSCAN_NAME"
  pkgver="$WEBSCAN_VERSION"
  arch="all"
  workdir="$(mktemp -d)"
  local pkgroot="$workdir/${pkgname}_${pkgver}"

  log "Préparation de l'arborescence dans $pkgroot"
  mkdir -p "$pkgroot/DEBIAN" "$pkgroot/usr/bin" "$pkgroot/usr/share/doc/$pkgname"

  # Binaire
  install -m 0755 "$script_path" "$pkgroot/usr/bin/$pkgname"

  # Fichier de contrôle — les dépendances apt sont déclarées ici, ce qui rend
  # le paquet autonome : apt résoudra et installera nmap, nikto, etc.
  cat > "$pkgroot/DEBIAN/control" <<EOF
Package: $pkgname
Version: $pkgver
Section: utils
Priority: optional
Architecture: $arch
Depends: curl, wget, git, jq, ca-certificates, dnsutils, whois, nmap, nikto, whatweb, wapiti, sqlmap, python3, python3-pip, openssl, unzip
Recommends: golang-go
Maintainer: webscan <webscan@localhost>
Description: Scanner de vulnérabilités web pour audit défensif autorisé
 Orchestrateur d'outils open source (nmap, nikto, nuclei, wapiti,
 testssl.sh, whatweb, wafw00f, sqlmap) destiné à auditer en profondeur
 un site web dont l'utilisateur est propriétaire ou pour lequel il
 dispose d'une autorisation ecrite.
 .
 N'utilisez cet outil que sur des actifs vous appartenant. Le scan non
 autorise de systemes tiers est illegal.
EOF

  # Script post-installation : installe nuclei / testssl / wafw00f (hors apt)
  cat > "$pkgroot/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
echo "[webscan] Installation des outils auxiliaires (nuclei, testssl.sh, wafw00f)..."
if command -v webscan >/dev/null 2>&1; then
  webscan install || echo "[webscan] 'webscan install' a rencontre des avertissements (non bloquant)."
fi
echo "[webscan] Termine. Lancez : webscan scan https://votre-site.example"
exit 0
EOF
  chmod 0755 "$pkgroot/DEBIAN/postinst"

  # Documentation
  install -m 0644 "$script_path" "$pkgroot/usr/share/doc/$pkgname/webscan.sh"
  cat > "$pkgroot/usr/share/doc/$pkgname/copyright" <<EOF
Outil d'audit de securite defensif. Usage autorise uniquement.
EOF

  # Construction
  local outdeb="${WEBSCAN_DEB_OUT:-$PWD}/${pkgname}_${pkgver}_${arch}.deb"
  if have dpkg-deb; then
    dpkg-deb --build --root-owner-group "$pkgroot" "$outdeb" >/dev/null
    ok "Paquet construit : $outdeb"
    log "Installation : sudo apt install $outdeb   (recommandé, gère les dépendances)"
    log "          ou : sudo dpkg -i $outdeb && sudo apt -f install"
  else
    err "dpkg-deb introuvable. Installez 'dpkg-dev' : sudo apt install dpkg-dev"
    rm -rf "$workdir"
    return 1
  fi

  rm -rf "$workdir"
}

# ---------------------------------------------------------------------------
# Aide / version / routage
# ---------------------------------------------------------------------------
cmd_help() {
  cat <<EOF
${C_CYN}$WEBSCAN_NAME v$WEBSCAN_VERSION${C_RST} — scanner de vulnérabilités web (audit autorisé)

${C_YLW}USAGE${C_RST}
  $WEBSCAN_NAME install                Installe toutes les dépendances
  $WEBSCAN_NAME scan <url>             Lance un audit complet
  $WEBSCAN_NAME build-deb              Construit un paquet .deb autonome
  $WEBSCAN_NAME version                Affiche la version
  $WEBSCAN_NAME help                   Affiche cette aide

${C_YLW}EXEMPLES${C_RST}
  $WEBSCAN_NAME install
  $WEBSCAN_NAME scan https://mon-site.example
  WEBSCAN_AUTHORIZED=yes $WEBSCAN_NAME scan https://mon-site.example   # non interactif

${C_YLW}VARIABLES D'ENVIRONNEMENT${C_RST}
  WEBSCAN_AUTHORIZED=yes   Confirme l'autorisation (mode non interactif)
  WEBSCAN_REPORTS=<dir>    Répertoire des rapports (défaut: ~/webscan-reports)
  WEBSCAN_HOME=<dir>       Répertoire de données (défaut: ~/.local/share/webscan)

${C_YLW}MODULES DE SCAN${C_RST}
  Reconnaissance DNS/WHOIS · En-têtes HTTP · Empreinte (whatweb) ·
  Détection WAF (wafw00f) · Ports & services (nmap) · TLS/SSL (testssl.sh) ·
  Serveur web (nikto) · Vulnérabilités (nuclei) · Application web (wapiti)

${C_RED}AVERTISSEMENT${C_RST} : N'utilisez cet outil que sur des actifs vous
appartenant ou avec autorisation écrite. Le scan non autorisé est illégal.
EOF
}

cmd_version() { echo "$WEBSCAN_NAME v$WEBSCAN_VERSION"; }

main() {
  local sub="${1:-help}"
  case "$sub" in
    install)            shift; cmd_install "$@" ;;
    scan)               shift; cmd_scan "$@" ;;
    build-deb|builddeb) shift; cmd_build_deb "$@" ;;
    version|--version|-v) cmd_version ;;
    help|--help|-h)     cmd_help ;;
    *)                  err "Sous-commande inconnue : $sub"; echo; cmd_help; exit 1 ;;
  esac
}

main "$@"
