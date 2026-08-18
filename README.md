# MacScanner

A dependency-light security and malware triage scanner for macOS. Double-click it, get a
report. Everything runs locally — **nothing is ever uploaded anywhere.**

MacScanner is a single POSIX shell script plus a thin `.app` wrapper. No agents, no daemons,
no kernel extensions, nothing that keeps running after the scan is over.

> It was written after a real incident: an app installed from a legitimate vendor had its
> Apple Developer ID certificate **revoked** after installation. Nothing on the machine
> surfaced that fact until macOS refused to launch it and quarantined it as malware.
> `spctl` knew all along. MacScanner is the check that would have caught it a month earlier.

---

## What it checks

| # | Area | What it looks for |
|---|------|-------------------|
| 1 | **System protections** | SIP, Gatekeeper, XProtect signature version, FileVault, application firewall |
| 2 | **Installed app signatures** | Every app in `/Applications` and `~/Applications` run through `spctl`. Flags **revoked certificates** (`CSSMERR_TP_CERT_REVOKED`) and unverifiable signatures |
| 3 | **Running processes** | Code-signature authority of every running binary; unsigned processes outside package managers |
| 4 | **Persistence** | Launch agents & daemons in all three locations, login items, crontab, `/etc/sudoers.d`. Flags `com.apple.*` items in third-party directories — Apple never installs there, so it is a strong malware indicator |
| 5 | **System integrity** | `/etc/hosts` tampering, DNS servers, `curl \| sh` / `base64 -d` injections in shell profiles, enforced configuration profiles |
| 6 | **Browser extensions** | Brave, Chrome, Edge, Vivaldi. Resolves real extension names and flags high-risk permissions — `debugger` and `nativeMessaging` can drive any page, read every cookie, or talk to native binaries |
| 7 | **Network exposure** | Ports listening on `0.0.0.0` (reachable from your LAN) vs. loopback-only services |
| 8 | **Known malware traces** | Hidden directories and filename patterns used by common macOS malware families |
| 9 | **ClamAV** | Optional signature scan of high-risk directories (`--full` mode) |

Findings are graded **critical / warning / pass**, printed to the terminal as the scan runs and
written to a self-contained HTML report that respects your light/dark theme.

## Install

```sh
git clone https://github.com/bugraayancom/MacScanner.git
cd MacScanner
./install.sh
```

This builds `~/Applications/MacScanner.app`. Launch it from Launchpad, Spotlight, or Finder.
You will be asked for **Quick Scan** (~1 minute) or **Full Scan** (adds ClamAV, several minutes).

For the ClamAV stage:

```sh
brew install clamav
```

## Use it from the terminal

The `.app` is only a wrapper — the scanner is a normal script and works standalone:

```sh
./macscanner.sh                       # quick scan, opens the HTML report
./macscanner.sh --full                # include the ClamAV signature scan
./macscanner.sh --lang tr             # Turkish output (auto-detected from your locale)
./macscanner.sh --no-open -o /tmp/r.html
./macscanner.sh --help
```

**Exit codes** — useful in a cron job or CI:

| Code | Meaning |
|------|---------|
| `0` | Clean |
| `1` | Warnings found |
| `2` | Critical findings |

Reports are saved to `~/Library/Logs/MacScanner/`.

## Sample output

```
  MacScanner 1.0.0 - macOS security scan
  mode: quick   14:22:07
  --------------------------------------------------------

> System protections
  + System Integrity Protection (SIP) enabled
  + Gatekeeper enabled
  + XProtect signature version: 5355
  ! FileVault is OFF  - Disk is unencrypted.

> Installed application signatures
  X REVOKED CERTIFICATE: SomeApp.app  - Apple revoked this signing certificate.
  + 24 applications checked

> Browser extensions
  ! Chrome/Default: Some Automation Helper (v0.4.2) - VERY HIGH privilege
      Risky permissions: cookies,debugger   Host access: <all_urls>

  --------------------------------------------------------
  THREATS FOUND  1 critical - 2 warnings - 26 passed
  Report: ~/Library/Logs/MacScanner/report-20260101-142207.html
```

A [rendered example report](docs/sample-report.html) is included (synthetic data).

## Privacy

This is the whole point, so it is worth being explicit:

- No network calls, except `freshclam` fetching ClamAV signatures in `--full` mode.
- No telemetry, no analytics, no crash reporting, no auto-update check.
- Reports are written only to `~/Library/Logs/MacScanner/` and opened in your local browser.
- `.gitignore` excludes report files so you cannot commit one by accident.

Read [`macscanner.sh`](macscanner.sh) — it is one readable file, and that is deliberate.

## Limitations

Be realistic about what a shell script can and cannot do:

- **It is triage, not a verdict.** It surfaces things worth a human look. A clean report is not
  proof a machine is uncompromised.
- **No kernel or real-time protection.** It is a point-in-time snapshot, not an EDR agent.
- Some checks need privileges the app does not ask for. `profiles list` needs root and
  `~/.Trash` needs Full Disk Access, so those are reported as *not checked* rather than *clean*.
- The ClamAV stage only covers high-risk directories, not the whole disk.
- macOS's own XProtect and Gatekeeper remain your primary defence. MacScanner shows you their
  state; it does not replace them.

## Uninstall

```sh
./uninstall.sh
```

Removes `~/Applications/MacScanner.app` and optionally the saved reports. Nothing else is
touched, because nothing else was ever installed.

## Requirements

macOS 12 or later. Uses only tools that ship with macOS (`spctl`, `codesign`, `csrutil`,
`lsof`, `python3`) plus optional `clamscan`.

## Contributing

Detection ideas are especially welcome — new persistence locations, malware path patterns, or
extension permission combinations worth flagging. Keep it dependency-free and readable.

## License

MIT — see [LICENSE](LICENSE).

---

<a name="turkce"></a>

## Türkçe

**MacScanner**, macOS için hafif bir güvenlik ve zararlı yazılım tarama aracıdır. Çift tıklarsınız,
raporu alırsınız. Her şey yerelde çalışır — **hiçbir veri dışarı gönderilmez.**

Arayüz dili sistem diliniz Türkçe ise otomatik olarak Türkçe olur (`--lang tr` ile zorlayabilirsiniz).

**Kurulum**

```sh
git clone https://github.com/bugraayancom/MacScanner.git
cd MacScanner && ./install.sh
```

`~/Applications/MacScanner.app` oluşur; Launchpad'den açıp **Hızlı** veya **Tam** tarama seçersiniz.
ClamAV aşaması için: `brew install clamav`

**Ne kontrol eder:** sistem korumaları (SIP, Gatekeeper, XProtect, FileVault, güvenlik duvarı) ·
kurulu uygulamaların imza doğrulaması (**iptal edilmiş sertifikaları yakalar**) · çalışan süreç
imzaları · kalıcılık mekanizmaları · `/etc/hosts`, DNS ve kabuk profili bütünlüğü · tarayıcı
uzantılarının riskli izinleri · yerel ağa açık portlar · bilinen zararlı yazılım izleri · ClamAV.

**Sınırları:** Bu bir ön eleme aracıdır, kesin hüküm değil. Gerçek zamanlı koruma sağlamaz;
temiz rapor "bu makine kesinlikle temiz" anlamına gelmez. Bazı kontroller root veya Tam Disk
Erişimi gerektirdiği için "kontrol edilemedi" olarak raporlanır — "temiz" olarak değil.

**Kaldırma:** `./uninstall.sh`
