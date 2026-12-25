# forensic-audit

A modular digital forensics toolkit and empirical study examining unintentional metadata, structural residuals, and passive information leakage across five domains:

1. **Static Files:** PDF, PNG, JPG, HEIC, DOCX, PPTX, ZIP, TAR, GZ, MP4, EXE, DMG, PYC, STEP, STL, LNK
2. **Passive Web & Browser:** HTTP headers, DNS records, TLS/CT logs, browser-to-site leakage, cookies, SQLite caches
3. **Network Traffic:** mDNS (`.local`), SSDP, NetBIOS, DHCP, Wi-Fi probe requests, BLE advertisements
4. **Version Control:** Git commit metadata and history artifacts
5. **Host, Disk & Memory:** Windows Registry/Prefetch/Amcache/ShellBags, Linux `systemd`/shell artifacts, unallocated disk recovery, volatile RAM analysis

## Ethical Scope
All testing is conducted strictly on isolated synthetic fixtures, self-owned lab environments, and public-domain forensic corpora.
