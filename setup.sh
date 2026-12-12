#!/usr/bin/env bash
#
# setup.sh — one-shot CTF toolkit installer for Kali (apt) AND Omarchy/Arch (pacman)
# ---------------------------------------------------------------------------
# Run this TONIGHT, with internet. It detects your package manager, installs the
# core arsenal, the pip/go/gem tools (same on every distro), and clones the
# offline reference repos you'll need when the venue blocks the internet.
#
#   chmod +x setup.sh
#   ./setup.sh            # full install
#   ./setup.sh --min      # core tools only, skip the big optional stuff
#   ./setup.sh --refs     # only clone/download the offline reference stash
#
# On Arch/Omarchy it can enable the BlackArch repo (thousands of CTF tools via
# pacman) — it will ASK before touching your system repos.
# ---------------------------------------------------------------------------
set -uo pipefail

R=$'\e[31m';G=$'\e[32m';Y=$'\e[33m';C=$'\e[36m';W=$'\e[1m';N=$'\e[0m'
log(){ echo "${C}[*]${N} $*";}; ok(){ echo "${G}[+]${N} $*";}
warn(){ echo "${Y}[!]${N} $*";}; err(){ echo "${R}[-]${N} $*" >&2;}
have(){ command -v "$1" >/dev/null 2>&1;}
ask(){ read -rp "${Y}[?]${N} $* [y/N] " a; [[ "$a" =~ ^[Yy]$ ]];}

MIN=0; REFS_ONLY=0
for a in "$@"; do case "$a" in --min)MIN=1;; --refs)REFS_ONLY=1;; esac; done

REFDIR="${CTF_REFS:-$HOME/ctf-refs}"

# ---------- detect package manager ----------
PM=""; AUR=""
if   have apt-get; then PM="apt"
elif have pacman;  then PM="pacman"
else err "no apt or pacman found — unsupported distro. Install tools manually."; PM="none"; fi

SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"

if [[ "$PM" == "pacman" ]]; then
  for h in yay paru; do have "$h" && { AUR="$h"; break; }; done
  [[ -z "$AUR" ]] && warn "no AUR helper (yay/paru) — AUR-only tools will be skipped. Install yay for full coverage."
fi
log "package manager: ${W}$PM${N}  ${AUR:+(AUR: $AUR)}"

# ---------- helpers ----------
pm_install(){  # pm_install <pkg...>
  case "$PM" in
    apt)    $SUDO apt-get install -y "$@" 2>/dev/null ;;
    pacman) $SUDO pacman -S --needed --noconfirm "$@" 2>/dev/null ;;
  esac
}
aur_install(){ [[ -n "$AUR" ]] && "$AUR" -S --needed --noconfirm "$@" 2>/dev/null || return 1; }

# install one logical tool, trying native repo then AUR, by distro-specific name
# usage: tool <display> <apt_pkg> <pacman_pkg> [aur_pkg]
tool(){
  local disp="$1" aptp="$2" pacp="$3" aurp="${4:-}"
  have "${disp}" && { ok "$disp (already present)"; return; }
  case "$PM" in
    apt)    [[ -n "$aptp" ]] && pm_install $aptp && { ok "$disp"; return; } ;;
    pacman) [[ -n "$pacp" ]] && pm_install $pacp && { ok "$disp"; return; }
            [[ -n "$aurp" ]] && aur_install $aurp && { ok "$disp (AUR)"; return; } ;;
  esac
  warn "$disp — not installed automatically (try BlackArch, or install by hand)"
}

# ===========================================================================
if [[ $REFS_ONLY -eq 0 && "$PM" != "none" ]]; then
log "updating package index"
[[ "$PM" == "apt" ]] && $SUDO apt-get update -y >/dev/null 2>&1

hdr(){ echo; echo "${W}── $* ──${N}"; }

hdr "Recon / web"
#    display        apt                 pacman              aur
tool nmap           nmap                nmap
tool ffuf           ffuf                ffuf                ffuf
tool gobuster       gobuster            gobuster            gobuster
tool feroxbuster    feroxbuster         feroxbuster         feroxbuster
tool nikto          nikto               ""                  nikto
tool whatweb        whatweb             ""                  whatweb
tool sqlmap         sqlmap              sqlmap              sqlmap
tool wfuzz          wfuzz               ""                  wfuzz
tool dirsearch      dirsearch           ""                  dirsearch

hdr "Forensics"
tool exiftool       libimage-exiftool-perl  perl-image-exiftool
tool binwalk        binwalk             binwalk
tool foremost       foremost            ""                  foremost
tool scalpel        scalpel             ""                  scalpel
tool tshark         tshark              wireshark-cli
tool wireshark      wireshark           wireshark-qt
tool bulk_extractor bulk-extractor      ""                  bulk-extractor

hdr "Stego"
tool steghide       steghide            ""                  steghide
tool zsteg          ""                  ""                  ""      # gem, below
tool outguess       outguess            ""                  outguess
tool stegseek       ""                  ""                  stegseek

hdr "Crypto / cracking"
tool john           john                john
tool hashcat        hashcat             hashcat
tool hydra          hydra               ""                  hydra
tool hashid         hashid              ""                  hashid

hdr "Reversing / pwn"
tool gdb            gdb                 gdb
tool radare2        radare2             radare2
tool ltrace         ltrace              ""                  ltrace
tool strace         strace              strace
tool gcc            gcc                 gcc
tool ropper         ""                  ""                  ""      # pip, below

hdr "Wordlists"
tool seclists       seclists            ""                  seclists

# ---------- language-manager tools (SAME on every distro) ----------
hdr "pip tools (cross-distro)"
have pip3 || tool pip python3-pip python-pip
PIPX="pip3 install --user"
have pipx && PIPX="pipx install"
for p in pwntools ropper hashid droopescan; do
  $PIPX "$p" >/dev/null 2>&1 && ok "pip:$p" || warn "pip:$p failed"
done
# RsaCtfTool: clone (its deps are heavy, pip name varies)

hdr "go tools — ProjectDiscovery (cross-distro)"
if have go; then
  export PATH="$PATH:$(go env GOPATH)/bin"
  for g in \
    "github.com/projectdiscovery/httpx/cmd/httpx@latest" \
    "github.com/projectdiscovery/katana/cmd/katana@latest" \
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" \
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" ; do
    go install "$g" >/dev/null 2>&1 && ok "go:${g##*/}" || warn "go:${g%%@*} failed"
  done
else
  warn "go not installed — installing"; tool go golang-go go
fi

hdr "gem tools (cross-distro)"
if have gem; then
  $SUDO gem install zsteg >/dev/null 2>&1 && ok "gem:zsteg" || warn "gem:zsteg failed"
else
  tool ruby ruby ruby && $SUDO gem install zsteg >/dev/null 2>&1 && ok "gem:zsteg"
fi

# ---------- rockyou ----------
for rk in /usr/share/wordlists/rockyou.txt.gz /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz; do
  [[ -f "$rk" ]] && { gunzip -k "$rk" 2>/dev/null || tar xf "$rk" -C "${rk%/*}" 2>/dev/null; ok "rockyou extracted"; break; }
done

# ---------- BlackArch (Arch long-tail) ----------
if [[ "$PM" == "pacman" && $MIN -eq 0 ]]; then
  hdr "BlackArch repo (optional, big)"
  if pacman -Sl blackarch >/dev/null 2>&1; then
    ok "BlackArch repo already enabled"
  elif ask "Enable the BlackArch repo? (adds 2800+ security tools via pacman)"; then
    log "fetching strap.sh (verify checksum per blackarch.org/downloads.html)"
    curl -fsSL https://blackarch.org/strap.sh -o /tmp/strap.sh \
      && $SUDO bash /tmp/strap.sh \
      && $SUDO pacman -Syu --noconfirm \
      && ok "BlackArch enabled — now: sudo pacman -S <tool>, or 'pacman -Sgg | grep blackarch'" \
      || warn "BlackArch strap failed — do it manually from blackarch.org"
  fi
fi
fi  # end install block

# ===========================================================================
# Offline reference stash — the part that saves you when the venue blocks net
# ===========================================================================
hdr(){ echo; echo "${W}── $* ──${N}"; }
hdr "Offline reference stash  ->  $REFDIR"
mkdir -p "$REFDIR"
clone(){ # clone <url> <dir>
  local u="$1" d="$REFDIR/$2"
  if [[ -d "$d/.git" ]]; then (cd "$d" && git pull -q) && ok "updated $2";
  else git clone --depth 1 -q "$u" "$d" && ok "cloned $2" || warn "clone failed: $2 (link GitHub / check net)"; fi
}
clone https://github.com/swisskyrepo/PayloadsAllTheThings PayloadsAllTheThings
clone https://github.com/danielmiessler/SecLists          SecLists
clone https://github.com/carlospolop/PEASS-ng             PEASS-ng
clone https://github.com/GTFOBins/GTFOBins.github.io      GTFOBins
clone https://github.com/RsaCtfTool/RsaCtfTool            RsaCtfTool

echo
log "CyberChef (offline crypto/encoding): download the standalone .html from"
log "  https://github.com/gchq/CyberChef/releases  ->  put CyberChef_vX.html in $REFDIR"

# ---------- nuclei templates (must be online) ----------
if have nuclei; then
  hdr "nuclei templates (MUST update online)"
  nuclei -update-templates >/dev/null 2>&1 && ok "nuclei templates updated" || warn "nuclei template update failed"
fi

echo
ok "${W}Setup finished.${N}"
echo "  • Arsenal installed via $PM ${AUR:+/ $AUR}"
echo "  • Offline refs in: ${W}$REFDIR${N}"
echo "  • Sanity test:  ./recon.sh http://scanme.nmap.org -q   (you must be allowed to scan it)"
echo "  • Anything marked ${Y}[!]${N} above = install that one by hand before the CTF."
