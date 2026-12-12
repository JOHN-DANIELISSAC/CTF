# CTF Field Kit

An offline, all-in-one toolkit for CTFs on restricted/no-internet venues. One installer, one
searchable arsenal page, and target-driven runners that auto-run the right tools for you.

Built for **Kali (apt)** and **Omarchy/Arch (pacman + AUR + BlackArch)**. Catalog folded in from
[zardus/awesome-ctf](https://github.com/apsdehal/awesome-ctf).

## Files

| File | What it is |
|---|---|
| `setup.sh` | Cross-distro installer. Detects apt vs pacman, installs the arsenal + pip/go/gem tools, clones the offline reference repos, updates nuclei templates. **Run tonight, with internet.** |
| `ctf-toolkit.html` | Searchable arsenal + command cheats, 100% offline. Type a target and it fills into every command; **▶ Run** buttons execute the scripts live (needs `server.py`). |
| `server.py` | Optional local runner (Python stdlib only). Serves the page and streams `recon.sh` / `triage.sh` output into a terminal pane. localhost + per-run token, argv not shell. |
| `recon.sh` | Automated recon chain for a host/URL: subfinder → nmap → httpx/whatweb → ffuf → katana → nuclei → sqlmap → nikto. Skips any missing tool. |
| `triage.sh` | Automated first-pass for a file/dir: file → exiftool → strings → binwalk → foremost → zsteg/steghide, grepping everything for flags. |
| `ctf-cheatsheet.md` | The same arsenal + cheats in Markdown. |

## Quick start

```bash
chmod +x setup.sh recon.sh triage.sh server.py
./setup.sh                      # tonight, with internet

# at the CTF, from the terminal:
./recon.sh http://10.10.11.23   # host / URL
./triage.sh suspicious.png      # forensics / stego file

# ...or 1-click from the page:
./server.py                     # open the printed http://127.0.0.1 URL, type a target, hit ▶
```

Open `ctf-toolkit.html` on a second screen during the event. Press `/` to search.

## Security note

`server.py` runs local tools as you. It binds `127.0.0.1` only, requires the random token it
prints on startup, rejects non-localhost hosts, and launches only the two whitelisted runners as
argv lists (so a target value can't inject commands). Don't expose it beyond localhost.

**Only test systems you are authorised to test** — CTF boxes, your own labs, or targets you have
written permission for. `scanme.nmap.org` is explicitly OK for a smoke test.
