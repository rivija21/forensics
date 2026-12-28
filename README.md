# forensic-audit

The project is inspired by a personal situation I was in with a particular grading system that I came by. It really taught me how dangerous our day to day decisions and material/ media we link with them can be at times. The final deliverable is exposing these footprints and being pedagogical about how careful we must be with our digital media. 

A modular digital forensics toolkit and empirical study on metadata that we humans are usually unaware of or are usually careless about,

1. **Static Files:** PDF, PNG, JPG, HEIC, DOCX, PPTX, ZIP, TAR, GZ, MP4, EXE, DMG, PYC, STEP, STL, LNK
2. **Passive Web & Browser:** HTTP headers, DNS records, TLS/CT logs, browser-to-site leakage, cookies, SQLite caches
3. **Network Traffic:** mDNS (`.local`), SSDP, NetBIOS, DHCP, Wi-Fi probe requests, BLE advertisements
4. **Version Control:** Git commit metadata and history artifacts
5. **Host, Disk & Memory:** Windows Registry/Prefetch/Amcache/ShellBags, Linux `systemd`/shell artifacts, unallocated disk recovery, volatile RAM analysis

## Ethical Scope
All testing is conducted strictly on isolated synthetic fixtures, self-owned lab environments, and public-domain forensic corpora.
