#!/usr/bin/env bash
#
# triage.sh — automated first-pass triage for a CTF file or directory
# ---------------------------------------------------------------------------
# Give it one file (image, binary, pcap, archive, blob) or a directory. It runs
# the "opening moves" every category starts with — identify, metadata, strings,
# embedded-file carve, stego sweep — and greps everything for flag patterns.
# Any tool that isn't installed is skipped, not fatal.
#
#   ./triage.sh suspicious.png
#   ./triage.sh ./challenge_files/
#   FLAG='HTB|flag' ./triage.sh dump.bin      # custom flag regex
#
# Read 00-summary.txt first. Nothing here modifies the input file.
# ---------------------------------------------------------------------------
set -uo pipefail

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

TARGET="${1:-}"
[[ -z "$TARGET" ]] && { err "no file/dir given"; echo "usage: $0 <file-or-dir>"; exit 1; }
[[ -e "$TARGET" ]] || { err "not found: $TARGET"; exit 1; }

# flag patterns to grep for everywhere (override with $FLAG)
FLAG="${FLAG:-flag\{|ctf\{|picoctf\{|htb\{|[A-Za-z0-9_]{3,}\{[^}]{3,}\}}"

TS="$(date +%Y%m%d-%H%M%S)"
BASE="$(basename "$TARGET")"
OUTDIR="./triage-${BASE}-${TS}"
mkdir -p "$OUTDIR"
SUMMARY="$OUTDIR/00-summary.txt"

hr
echo "${W}  CTF file triage${N}   target: ${W}$TARGET${N}"
echo "  output: $OUTDIR"
hr
{ echo "target : $TARGET"; echo "started: $(date)"; echo; } > "$SUMMARY"

# ---------- flag grep: runs against anything, cheap, do it first & last ----------
flaggrep() { # flaggrep <path> <label>
  local path="$1" label="$2" hits
  hits=$(grep -rniaE "$FLAG" "$path" 2>/dev/null | head -n 40)
  if [[ -n "$hits" ]]; then
    ok "possible flag(s) in $label:"
    echo "$hits" | sed 's/^/    /'
    { echo "--- flag grep: $label ---"; echo "$hits"; echo; } >> "$SUMMARY"
  fi
}

# ===========================================================================
# DIRECTORY MODE — grep the whole tree, then triage each regular file
# ===========================================================================
if [[ -d "$TARGET" ]]; then
  log "directory mode: grepping tree for flags"
  flaggrep "$TARGET" "directory tree"
  log "listing files"
  find "$TARGET" -type f -exec file {} \; | tee "$OUTDIR/01-files.txt" | head -n 50
  echo
  warn "per-file triage: re-run ${W}$0 <one-file>${N} on the interesting ones above."
  echo "finished: $(date)" >> "$SUMMARY"
  hr; ok "DONE — results in $OUTDIR"; exit 0
fi

# ===========================================================================
# FILE MODE
# ===========================================================================
# 1. identify
log "file: identifying type"
file "$TARGET" | tee "$OUTDIR/01-file.txt" >> "$SUMMARY"

# 2. metadata
if have exiftool; then
  log "exiftool: metadata"
  exiftool "$TARGET" > "$OUTDIR/02-exiftool.txt" 2>/dev/null
  ok "exiftool done -> 02-exiftool.txt"
  grep -iE 'comment|author|gps|software|title|description' "$OUTDIR/02-exiftool.txt" 2>/dev/null >> "$SUMMARY"
else
  warn "exiftool not installed — skipping metadata"
fi

# 3. strings (ascii + utf-16le, which hides a lot of flags)
log "strings: extracting (ascii + utf-16)"
{ strings -n 6 "$TARGET"; strings -n 6 -e l "$TARGET"; } > "$OUTDIR/03-strings.txt" 2>/dev/null
ok "strings done -> 03-strings.txt ($(wc -l < "$OUTDIR/03-strings.txt") lines)"
flaggrep "$OUTDIR/03-strings.txt" "strings"

# 4. embedded files (binwalk) — extremely common in stego/forensics
if have binwalk; then
  log "binwalk: scanning for embedded files"
  binwalk "$TARGET" > "$OUTDIR/04-binwalk.txt" 2>/dev/null
  cat "$OUTDIR/04-binwalk.txt" >> "$SUMMARY"
  # auto-extract if binwalk saw more than just the outer file
  if [[ $(wc -l < "$OUTDIR/04-binwalk.txt") -gt 4 ]]; then
    log "binwalk: extracting embedded data"
    ( cd "$OUTDIR" && binwalk -e --directory=binwalk-extract "$OLDPWD/$TARGET" >/dev/null 2>&1 \
      || binwalk -e "$OLDPWD/$TARGET" -C binwalk-extract >/dev/null 2>&1 ) || true
    [[ -d "$OUTDIR/binwalk-extract" ]] && { ok "extracted -> binwalk-extract/"; flaggrep "$OUTDIR/binwalk-extract" "binwalk-extract"; }
  fi
  ok "binwalk done -> 04-binwalk.txt"
else
  warn "binwalk not installed — skipping embedded-file scan"
fi

# 5. carve by signature (foremost) — recovers files binwalk sometimes misses
if have foremost; then
  log "foremost: carving by signature"
  foremost -i "$TARGET" -o "$OUTDIR/05-foremost" >/dev/null 2>&1 || true
  if [[ -d "$OUTDIR/05-foremost" ]] && find "$OUTDIR/05-foremost" -type f ! -name audit.txt | grep -q .; then
    ok "foremost carved files -> 05-foremost/"
    flaggrep "$OUTDIR/05-foremost" "foremost-carved"
  fi
fi

# 6. image stego sweep — only for image types
TYPE=$(file -b "$TARGET" 2>/dev/null)
if echo "$TYPE" | grep -qiE 'image|bitmap|PNG|JPEG|GIF'; then
  log "image detected — stego sweep"
  if have zsteg && echo "$TYPE" | grep -qiE 'PNG|bitmap|BMP'; then
    zsteg -a "$TARGET" > "$OUTDIR/06-zsteg.txt" 2>/dev/null || true
    ok "zsteg done -> 06-zsteg.txt"; flaggrep "$OUTDIR/06-zsteg.txt" "zsteg"
  fi
  if have steghide && echo "$TYPE" | grep -qiE 'JPEG|JPG'; then
    # try empty passphrase; stegseek-vs-rockyou is a manual follow-up
    steghide extract -sf "$TARGET" -p "" -xf "$OUTDIR/06-steghide.out" >/dev/null 2>&1 \
      && { ok "steghide extracted with blank pass -> 06-steghide.out"; flaggrep "$OUTDIR/06-steghide.out" "steghide"; } \
      || warn "steghide: blank pass failed — try: stegseek $TARGET rockyou.txt"
  fi
fi

# 7. final whole-output grep
flaggrep "$OUTDIR" "all triage output"

echo "finished: $(date)" >> "$SUMMARY"
hr
ok "DONE"
echo "  Results : ${W}$OUTDIR${N}"
echo "  Summary : ${W}$SUMMARY${N}"
hr
echo "${Y}Next by hand:${N}"
echo "  • read 00-summary.txt; check 03-strings.txt and any carved/extracted files"
echo "  • JPG + no blank-pass hit  -> stegseek '$TARGET' /usr/share/wordlists/rockyou.txt"
echo "  • audio file               -> open in Sonic Visualiser, add a spectrogram layer"
echo "  • still nothing            -> Stegsolve bit-planes, or mask a colour channel"
