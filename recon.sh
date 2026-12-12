#!/usr/bin/env bash
#
# ctf-recon.sh — automated web recon pipeline for CTFs / authorized pentests
# ---------------------------------------------------------------------------
# Give it one target. It fingerprints, discovers content, crawls, template-scans,
# and probes params for SQLi — skipping any step whose tool isn't installed.
#
#   ./ctf-recon.sh http://10.10.11.23
#   ./ctf-recon.sh target.htb
#   WORDLIST=/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt ./ctf-recon.sh http://box:8080
#
# Flags:
#   -q   quick mode  (skip nikto + sqlmap, smaller wordlist, lighter nmap)
#   -o   output dir  (default: ./recon-<host>-<timestamp>)
#   -w   wordlist for content discovery
#   -t   threads     (default 40)
#   -h   help
#
# ONLY run this against machines you are authorised to test (CTF boxes, your own
# labs, systems you have written permission for). Unauthorised scanning is illegal.
# ---------------------------------------------------------------------------

set -uo pipefail

# ---------- defaults ----------
THREADS=40
QUICK=0
OUTDIR=""
WORDLIST="${WORDLIST:-}"

# ---------- colours ----------
if [[ -t 1 ]]; then
  R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[34m'; C=$'\e[36m'; W=$'\e[1m'; N=$'\e[0m'
else
  R=""; G=""; Y=""; B=""; C=""; W=""; N=""
fi
log()  { echo "${C}[*]${N} $*"; }
ok()   { echo "${G}[+]${N} $*"; }
warn() { echo "${Y}[!]${N} $*"; }
err()  { echo "${R}[-]${N} $*" >&2; }
hr()   { echo "${B}────────────────────────────────────────────────────────${N}"; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---------- parse args ----------
while getopts ":qo:w:t:h" opt; do
  case "$opt" in
    q) QUICK=1 ;;
    o) OUTDIR="$OPTARG" ;;
    w) WORDLIST="$OPTARG" ;;
    t) THREADS="$OPTARG" ;;
    h) usage ;;
    \?) err "unknown flag -$OPTARG"; exit 1 ;;
    :) err "-$OPTARG needs an argument"; exit 1 ;;
  esac
done
shift $((OPTIND - 1))

TARGET="${1:-}"
[[ -z "$TARGET" ]] && { err "no target given"; echo "usage: $0 [-q] [-o dir] [-w wordlist] <target>"; exit 1; }

# ---------- normalise target ----------
# Accept http(s)://host[:port][/path], host, or IP. Derive URL + bare host.
if [[ "$TARGET" =~ ^https?:// ]]; then
  URL="$TARGET"
else
  URL="http://$TARGET"
fi
# strip scheme/path to get host[:port], then host
HOSTPORT="${URL#*://}"; HOSTPORT="${HOSTPORT%%/*}"
HOST="${HOSTPORT%%:*}"
URL="${URL%/}"   # drop trailing slash

# ---------- output dir ----------
TS="$(date +%Y%m%d-%H%M%S)"
[[ -z "$OUTDIR" ]] && OUTDIR="./recon-${HOST}-${TS}"
mkdir -p "$OUTDIR"
SUMMARY="$OUTDIR/00-summary.txt"

# pick a wordlist if none supplied
pick_wordlist() {
  [[ -n "$WORDLIST" && -f "$WORDLIST" ]] && return
  local candidates=(
    /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt
    /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt
    /usr/share/seclists/Discovery/Web-Content/common.txt
    /usr/share/wordlists/dirb/common.txt
    /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt
  )
  if [[ $QUICK -eq 1 ]]; then
    candidates=(/usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/dirb/common.txt "${candidates[@]}")
  fi
  for w in "${candidates[@]}"; do
    [[ -f "$w" ]] && { WORDLIST="$w"; return; }
  done
}
pick_wordlist

# ---------- banner ----------
hr
echo "${W}  CTF web recon${N}   target: ${W}$URL${N}   host: ${W}$HOST${N}"
echo "  output: $OUTDIR   wordlist: ${WORDLIST:-<none found>}   quick: $QUICK"
hr
{
  echo "target : $URL"
  echo "host   : $HOST"
  echo "started: $(date)"
  echo "wordlist: ${WORDLIST:-none}"
  echo
} > "$SUMMARY"

# ===========================================================================
# 0. SUBDOMAINS  (subfinder) — only when target is a domain name, not an IP
# ===========================================================================
step_subs() {
  have subfinder || { warn "subfinder not installed — skipping subdomain enum"; return; }
  # skip for bare IPs and localhost — subdomain enum is meaningless there
  [[ "$HOST" =~ ^[0-9.]+$ || "$HOST" == localhost ]] && return
  # need a registrable domain (has a dot)
  [[ "$HOST" != *.* ]] && return
  log "subfinder: enumerating subdomains of $HOST"
  subfinder -d "$HOST" -silent -o "$OUTDIR/00-subdomains.txt" >/dev/null 2>&1
  local n; n=$(wc -l < "$OUTDIR/00-subdomains.txt" 2>/dev/null || echo 0)
  ok "subfinder done -> 00-subdomains.txt ($n subdomains)"
  [[ "$n" -gt 0 ]] && { echo "--- subdomains ($n) ---" >> "$SUMMARY"; head -n 30 "$OUTDIR/00-subdomains.txt" >> "$SUMMARY"; }
}

# ===========================================================================
# 1. PORT SCAN  (nmap) — useful when target is an IP / box, finds extra services
# ===========================================================================
step_nmap() {
  have nmap || { warn "nmap not installed — skipping port scan"; return; }
  log "nmap: scanning $HOST"
  if [[ $QUICK -eq 1 ]]; then
    nmap -T4 -F -sV "$HOST" -oN "$OUTDIR/01-nmap.txt" >/dev/null 2>&1
  else
    # full-port discovery then service/version + default scripts on open ports
    nmap -T4 -p- --min-rate 2000 "$HOST" -oG "$OUTDIR/01-nmap-ports.gnmap" >/dev/null 2>&1
    local ports
    ports=$(grep -oE '[0-9]+/open' "$OUTDIR/01-nmap-ports.gnmap" 2>/dev/null | cut -d/ -f1 | paste -sd, -)
    if [[ -n "$ports" ]]; then
      nmap -T4 -sV -sC -p"$ports" "$HOST" -oN "$OUTDIR/01-nmap.txt" >/dev/null 2>&1
    else
      nmap -T4 -sV "$HOST" -oN "$OUTDIR/01-nmap.txt" >/dev/null 2>&1
    fi
  fi
  ok "nmap done -> 01-nmap.txt"
  grep -E '/open|Nmap scan' "$OUTDIR/01-nmap.txt" 2>/dev/null | head -n 20 >> "$SUMMARY"
}

# ===========================================================================
# 2. TECH FINGERPRINT  (httpx / whatweb)
# ===========================================================================
step_fingerprint() {
  if have httpx; then
    log "httpx: fingerprinting"
    httpx -silent -title -tech-detect -status-code -server -ip -u "$URL" \
      > "$OUTDIR/02-httpx.txt" 2>/dev/null
    ok "httpx done -> 02-httpx.txt"; cat "$OUTDIR/02-httpx.txt" >> "$SUMMARY"
  elif have whatweb; then
    log "whatweb: fingerprinting"
    whatweb -a 3 "$URL" > "$OUTDIR/02-whatweb.txt" 2>/dev/null
    ok "whatweb done -> 02-whatweb.txt"; head -n 5 "$OUTDIR/02-whatweb.txt" >> "$SUMMARY"
  else
    warn "no httpx/whatweb — basic curl header grab"
    curl -skI "$URL" > "$OUTDIR/02-headers.txt" 2>/dev/null
  fi
  # always grab robots + headers, they're free hints
  curl -sk "$URL/robots.txt"  -o "$OUTDIR/02-robots.txt"  2>/dev/null
  curl -skI "$URL"            -o "$OUTDIR/02-headers.txt" 2>/dev/null
}

# ===========================================================================
# 3. CONTENT DISCOVERY  (ffuf > feroxbuster > gobuster)
# ===========================================================================
step_content() {
  [[ -z "$WORDLIST" ]] && { warn "no wordlist found — skipping content discovery (pass -w)"; return; }
  if have ffuf; then
    log "ffuf: fuzzing directories/files"
    ffuf -u "$URL/FUZZ" -w "$WORDLIST" -t "$THREADS" -mc 200,204,301,302,307,401,403,405 \
         -ac -o "$OUTDIR/03-ffuf.json" -of json >/dev/null 2>&1
    # readable list of hits
    if have jq && [[ -f "$OUTDIR/03-ffuf.json" ]]; then
      jq -r '.results[] | "\(.status)  \(.length)b  \(.url)"' "$OUTDIR/03-ffuf.json" \
        2>/dev/null | sort > "$OUTDIR/03-ffuf.txt"
    fi
    ok "ffuf done -> 03-ffuf.txt"; head -n 25 "$OUTDIR/03-ffuf.txt" 2>/dev/null >> "$SUMMARY"
  elif have feroxbuster; then
    log "feroxbuster: recursive discovery"
    feroxbuster -u "$URL" -w "$WORDLIST" -t "$THREADS" -q -o "$OUTDIR/03-ferox.txt" >/dev/null 2>&1
    ok "feroxbuster done -> 03-ferox.txt"
  elif have gobuster; then
    log "gobuster: dir brute"
    gobuster dir -u "$URL" -w "$WORDLIST" -t "$THREADS" -q -o "$OUTDIR/03-gobuster.txt" >/dev/null 2>&1
    ok "gobuster done -> 03-gobuster.txt"
  else
    warn "no ffuf/feroxbuster/gobuster — skipping content discovery"
  fi
}

# ===========================================================================
# 4. CRAWL  (katana) — collects URLs + params to feed sqlmap
# ===========================================================================
step_crawl() {
  have katana || { warn "katana not installed — skipping crawl"; return; }
  log "katana: crawling for URLs & params"
  katana -u "$URL" -d 3 -jc -silent -o "$OUTDIR/04-katana.txt" >/dev/null 2>&1
  # pull out URLs that carry query params (SQLi/XSS candidates)
  grep '?' "$OUTDIR/04-katana.txt" 2>/dev/null | sort -u > "$OUTDIR/04-params.txt"
  local n; n=$(wc -l < "$OUTDIR/04-params.txt" 2>/dev/null || echo 0)
  ok "katana done -> 04-katana.txt ($(wc -l < "$OUTDIR/04-katana.txt" 2>/dev/null || echo 0) urls, $n with params)"
  echo "crawled urls with params: $n" >> "$SUMMARY"
}

# ===========================================================================
# 5. TEMPLATE SCAN  (nuclei) — known CVEs, misconfigs, exposures
# ===========================================================================
step_nuclei() {
  have nuclei || { warn "nuclei not installed — skipping template scan"; return; }
  log "nuclei: template scan (uses your locally-updated templates)"
  nuclei -u "$URL" -silent -severity low,medium,high,critical \
         -o "$OUTDIR/05-nuclei.txt" >/dev/null 2>&1
  local n; n=$(wc -l < "$OUTDIR/05-nuclei.txt" 2>/dev/null || echo 0)
  ok "nuclei done -> 05-nuclei.txt ($n findings)"
  [[ "$n" -gt 0 ]] && { echo "--- nuclei findings ---" >> "$SUMMARY"; cat "$OUTDIR/05-nuclei.txt" >> "$SUMMARY"; }
}

# ===========================================================================
# 6. SQL INJECTION  (sqlmap) — on crawled params, batch/non-interactive
# ===========================================================================
step_sqlmap() {
  [[ $QUICK -eq 1 ]] && { warn "quick mode — skipping sqlmap"; return; }
  have sqlmap || { warn "sqlmap not installed — skipping SQLi"; return; }
  if [[ ! -s "$OUTDIR/04-params.txt" ]]; then
    warn "no parametrised URLs from crawl — skipping sqlmap (crawl first, or point it manually)"
    return
  fi
  log "sqlmap: testing $(wc -l < "$OUTDIR/04-params.txt") URL(s) — level 2, risk 1, batch"
  sqlmap -m "$OUTDIR/04-params.txt" --batch --level=2 --risk=1 \
         --random-agent --output-dir="$OUTDIR/06-sqlmap" >/dev/null 2>&1
  ok "sqlmap done -> 06-sqlmap/ (check log for injectable params)"
  grep -rniE "is vulnerable|parameter.*injectable|back-end DBMS" "$OUTDIR/06-sqlmap" 2>/dev/null \
    | head >> "$SUMMARY"
}

# ===========================================================================
# 7. NIKTO  (optional, noisy) — quick server misconfig sweep
# ===========================================================================
step_nikto() {
  [[ $QUICK -eq 1 ]] && return
  have nikto || return
  log "nikto: server misconfig sweep"
  nikto -h "$URL" -output "$OUTDIR/07-nikto.txt" -maxtime 180s >/dev/null 2>&1
  ok "nikto done -> 07-nikto.txt"
}

# ---------- run ----------
step_subs
step_nmap
step_fingerprint
step_content
step_crawl
step_nuclei
step_sqlmap
step_nikto

echo "finished: $(date)" >> "$SUMMARY"
hr
ok "ALL DONE"
echo "  Results : ${W}$OUTDIR${N}"
echo "  Summary : ${W}$SUMMARY${N}"
hr
echo "${Y}Next steps by hand:${N}"
echo "  • read 00-summary.txt first, then any 05-nuclei / 06-sqlmap hits"
echo "  • check 02-robots.txt + 03-ffuf.txt for hidden paths (admin, backup, .git, api)"
echo "  • for interesting params: sqlmap -u '<url>' --batch --dbs  /  manual XSS"
echo "  • if you found .git -> git-dumper ; if LFI -> try php://filter, /etc/passwd"
