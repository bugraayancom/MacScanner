#!/bin/bash
#
# MacScanner — a dependency-light macOS security & malware triage scanner.
# https://github.com/bugraayancom/MacScanner
#
# Runs entirely on your machine. Nothing is uploaded anywhere.
#
# Usage: ./macscanner.sh [--quick|--full] [--lang en|tr] [--no-open] [-o FILE] [-h]
#
# Exit codes: 0 = clean, 1 = warnings found, 2 = critical findings
#
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin

VERSION="1.0.0"
MODE="quick"
OPEN_REPORT=1
REPORT=""
LANGCODE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --quick) MODE="quick";;
    --full)  MODE="full";;
    --lang)  LANGCODE="${2:-en}"; shift;;
    --no-open) OPEN_REPORT=0;;
    -o|--output) REPORT="${2:-}"; shift;;
    -v|--version) echo "MacScanner $VERSION"; exit 0;;
    -h|--help)
      sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
      exit 0;;
    *) echo "unknown option: $1" >&2; exit 64;;
  esac
  shift
done

# --- language: auto-detect Turkish, default English -------------------------
if [ -z "$LANGCODE" ]; then
  case "$(defaults read -g AppleLocale 2>/dev/null)" in tr*) LANGCODE=tr;; *) LANGCODE=en;; esac
fi
L() { if [ "$LANGCODE" = "tr" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

TS=$(date +%Y%m%d-%H%M%S)
LOGDIR="$HOME/Library/Logs/MacScanner"; mkdir -p "$LOGDIR"
[ -z "$REPORT" ] && REPORT="$LOGDIR/report-$TS.html"
ROWS=$(mktemp); trap 'rm -f "$ROWS"' EXIT

R=$'\033[0;31m'; Y=$'\033[0;33m'; G=$'\033[0;32m'; C=$'\033[0;36m'; B=$'\033[1m'; N=$'\033[0m'
CRIT=0; WARN=0; PASS=0

esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

sec() {
  printf "\n${B}${C}> %s${N}\n" "$1"
  printf '<tr class="sec"><td colspan="3">%s</td></tr>\n' "$(printf '%s' "$1" | esc)" >> "$ROWS"
}

add() { # add LEVEL TITLE DETAIL
  lv="$1"; t="$2"; d="$3"
  case "$lv" in
    crit) sym="X"; col="$R"; CRIT=$((CRIT+1));;
    warn) sym="!"; col="$Y"; WARN=$((WARN+1));;
    *)    sym="+"; col="$G"; PASS=$((PASS+1)); lv="ok";;
  esac
  printf "  ${col}%s${N} %s" "$sym" "$t"
  [ -n "$d" ] && printf "${col}  - ${N}%s" "$(printf '%s' "$d" | head -c 260 | tr '\n' ' ')"
  printf "\n"
  printf '<tr class="%s"><td class="s">%s</td><td class="t">%s</td><td class="d"><pre>%s</pre></td></tr>\n' \
    "$lv" "$sym" "$(printf '%s' "$t" | esc)" "$(printf '%s' "$d" | esc)" >> "$ROWS"
}

printf "${B}  MacScanner %s${N} - %s\n" "$VERSION" "$(L 'macOS security scan' 'macOS güvenlik taraması')"
printf "  %s: ${B}%s${N}   %s\n" "$(L mode mod)" "$MODE" "$(date '+%H:%M:%S')"
printf "  --------------------------------------------------------\n"

############################ 1. SYSTEM PROTECTIONS ############################
sec "$(L 'System protections' 'Sistem korumaları')"

if csrutil status 2>/dev/null | grep -q enabled; then
  add ok "$(L 'System Integrity Protection (SIP) enabled' 'Sistem Bütünlüğü Koruması (SIP) açık')" ""
else
  add crit "$(L 'SIP IS DISABLED' 'SIP KAPALI')" "$(L 'Boot to Recovery and run: csrutil enable' 'Kurtarma modunda: csrutil enable')"
fi

case "$(spctl --status 2>/dev/null)" in
  *enabled*) add ok "$(L 'Gatekeeper enabled' 'Gatekeeper açık')" "";;
  *) add crit "$(L 'GATEKEEPER IS DISABLED' 'GATEKEEPER KAPALI')" "sudo spctl --master-enable";;
esac

xp=$(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString 2>/dev/null)
if [ -n "$xp" ]; then add ok "$(L 'XProtect signature version' 'XProtect imza sürümü'): $xp" ""
else add warn "$(L 'Could not read XProtect version' 'XProtect sürümü okunamadı')" ""; fi

case "$(fdesetup status 2>/dev/null)" in
  *On*) add ok "$(L 'FileVault disk encryption is on' 'FileVault disk şifrelemesi açık')" "";;
  *) add warn "$(L 'FileVault is OFF' 'FileVault KAPALI')" "$(L 'Disk is unencrypted. System Settings > Privacy & Security > FileVault' 'Disk şifresiz. Sistem Ayarları > Gizlilik ve Güvenlik > FileVault')";;
esac

fwr=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)
case "$fwr" in
  *enabled*)  add ok "$(L 'Application firewall enabled' 'Uygulama güvenlik duvarı açık')" "";;
  *disabled*) add warn "$(L 'Application firewall is OFF' 'Uygulama güvenlik duvarı KAPALI')" "$(L 'System Settings > Network > Firewall' 'Sistem Ayarları > Ağ > Güvenlik Duvarı')";;
  *) add ok "$(L 'Firewall state not readable (needs permission)' 'Güvenlik duvarı durumu okunamadı (izin gerekli)')" "";;
esac

######################## 2. INSTALLED APP SIGNATURES ##########################
sec "$(L 'Installed application signatures' 'Kurulu uygulama imzaları')"
napp=0
while IFS= read -r app; do
  [ -d "$app" ] || continue
  name=$(basename "$app")
  [ "$name" = "MacScanner.app" ] && continue
  napp=$((napp+1))
  out=$(spctl -a -vv "$app" 2>&1)
  org=$(printf '%s' "$out" | grep '^origin=' | sed 's/^origin=//')
  case "$out" in
    *CSSMERR_TP_CERT_REVOKED*)
      add crit "$(L 'REVOKED CERTIFICATE' 'SERTİFİKASI İPTAL EDİLMİŞ'): $name" \
"$(L 'Apple revoked this signing certificate. Gatekeeper treats this app as malware.' 'Apple bu imza sertifikasını geri çekmiş. Gatekeeper bunu zararlı sayar.')
$(L Path Konum): $app
$(L Signature İmza): $org
$(L 'ACTION: delete it and reinstall only from the official source.' 'YAPILACAK: silin ve yalnızca resmi kaynaktan yeniden kurun.')";;
    *rejected*)
      if printf '%s' "$out" | grep -q 'iPhone OS Application Signing'; then
        add ok "$name $(L '(iOS App Store app)' '(iOS App Store uygulaması)')" ""
      else
        add warn "$(L 'Signature not verifiable' 'İmza doğrulanamadı'): $name" "$out
$(L Path Konum): $app"
      fi;;
  esac
done < <(find /Applications "$HOME/Applications" -maxdepth 1 -name '*.app' 2>/dev/null)
add ok "$napp $(L 'applications checked' 'uygulama tarandı')" ""

######################## 3. RUNNING PROCESS SIGNATURES ########################
sec "$(L 'Running process code signatures' 'Çalışan süreç imzaları')"
UNS=$(mktemp)
ps -axo comm= | sort -u | while IFS= read -r p; do
  case "$p" in /*) ;; *) continue;; esac
  [ -f "$p" ] || continue
  # NOTE: --verbose=2 is required; plain `codesign -dv` never prints Authority=
  codesign -dv --verbose=2 "$p" 2>&1 | grep -q '^Authority=' || printf '%s\n' "$p"
done > "$UNS"
PKG='^/(opt/homebrew|usr/local|nix|opt/local)'
brewn=$(grep -cE "$PKG" "$UNS" 2>/dev/null || true); brewn=${brewn:-0}
susp=$(grep -vE "$PKG" "$UNS" 2>/dev/null || true)
[ "$brewn" -gt 0 ] && add ok "$brewn $(L 'unsigned package-manager builds (expected)' 'imzasız paket yöneticisi derlemesi (beklenen)')" "$(grep -E "$PKG" "$UNS")"
if [ -n "$susp" ]; then
  add warn "$(printf '%s\n' "$susp" | wc -l | tr -d ' ') $(L 'unsigned processes outside package managers - review these' 'paket yöneticisi dışında imzasız süreç - inceleyin')" "$susp"
else
  add ok "$(L 'No unsigned processes outside package managers' 'Paket yöneticisi dışında imzasız süreç yok')" ""
fi
rm -f "$UNS"

############################### 4. PERSISTENCE ################################
sec "$(L 'Persistence mechanisms' 'Kalıcılık mekanizmaları')"
for d in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
  [ -d "$d" ] || continue
  lst=$(ls -1 "$d" 2>/dev/null | grep '\.plist$')
  n=$(printf '%s' "$lst" | grep -c . || true)
  fake=$(printf '%s' "$lst" | grep -E '^com\.apple\.' || true)
  if [ -n "$fake" ]; then
    add crit "$(L 'Apple-impersonating launch item in' 'Apple taklidi launch item'): $d" \
"$fake
$(L 'Apple does not install its own items here - a strong malware indicator.' 'Apple kendi öğelerini buraya koymaz - güçlü zararlı yazılım göstergesi.')"
  else
    add ok "$d - $n $(L 'items, no Apple impersonation' 'öğe, Apple taklidi yok')" "$lst"
  fi
done
li=$(osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null)
add ok "$(L 'Login items' 'Giriş öğeleri'): ${li:-$(L none yok)}" ""
ct=$(crontab -l 2>/dev/null | grep -vE '^[[:space:]]*#|^[[:space:]]*$' || true)
[ -n "$ct" ] && add warn "$(L 'crontab entries present' 'crontab girdisi var')" "$ct" || add ok "$(L 'crontab is empty' 'crontab boş')" ""
sd=$(ls -1 /etc/sudoers.d 2>/dev/null | grep -v '^\.' || true)
[ -n "$sd" ] && add warn "$(L 'files in /etc/sudoers.d' '/etc/sudoers.d içinde dosya var')" "$sd" || add ok "/etc/sudoers.d $(L empty boş)" ""

############################ 5. SYSTEM INTEGRITY ##############################
sec "$(L 'System integrity' 'Sistem bütünlüğü')"
h=$(grep -vE '^[[:space:]]*#|^[[:space:]]*$|^127\.0\.0\.1[[:space:]]+localhost|^255\.255\.255\.255|^::1|^fe80::1%lo0|broadcasthost' /etc/hosts 2>/dev/null || true)
[ -n "$h" ] && add warn "/etc/hosts $(L 'has been modified' 'değiştirilmiş')" "$h" || add ok "/etc/hosts $(L clean temiz)" ""
dns=$(scutil --dns 2>/dev/null | grep 'nameserver\[' | awk '{print $3}' | sort -u | tr '\n' ' ')
add ok "$(L 'DNS servers' 'DNS sunucuları'): $dns" ""
inj=$(grep -nEi 'curl .*\|[[:space:]]*(ba)?sh|wget .*\|[[:space:]]*(ba)?sh|base64[[:space:]]+-[dD]' \
      "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.zprofile" "$HOME/.bash_profile" "$HOME/.profile" 2>/dev/null || true)
[ -n "$inj" ] && add crit "$(L 'Suspicious code in shell profile' 'Kabuk profilinde şüpheli kod')" "$inj" \
               || add ok "$(L 'Shell profiles clean' 'Kabuk profil dosyaları temiz')" ""
pr=$(profiles list -all 2>&1 | grep -v 'There are no configuration profiles' || true)
case "$pr" in
  *"requires root"*) add ok "$(L 'Configuration profiles not checked (needs root)' 'Yapılandırma profilleri kontrol edilemedi (root gerekli)')" "";;
  "") add ok "$(L 'No enforced configuration profiles' 'Zorlanmış yapılandırma profili yok')" "";;
  *) add warn "$(L 'Configuration profile installed' 'Yapılandırma profili kurulu')" "$pr";;
esac

########################### 6. BROWSER EXTENSIONS #############################
sec "$(L 'Browser extensions' 'Tarayıcı uzantıları')"
for base in "$HOME/Library/Application Support/BraveSoftware/Brave-Browser" \
            "$HOME/Library/Application Support/Google/Chrome" \
            "$HOME/Library/Application Support/Microsoft Edge" \
            "$HOME/Library/Application Support/Vivaldi"; do
  [ -d "$base" ] || continue
  bn=$(basename "$base")
  for prof in "$base"/*/Extensions; do
    [ -d "$prof" ] || continue
    pn=$(basename "$(dirname "$prof")")
    for ext in "$prof"/*/; do
      [ -d "$ext" ] || continue
      id=$(basename "$ext")
      m=$(find "$ext" -maxdepth 2 -name manifest.json 2>/dev/null | head -1)
      [ -f "$m" ] || continue
      info=$(python3 - "$m" <<'PY' 2>/dev/null
import json,sys,os
try: d=json.load(open(sys.argv[1]))
except Exception: sys.exit(0)
n=d.get('name','?')
if n.startswith('__MSG_'):
    key=n[6:-2]; base=os.path.dirname(sys.argv[1])
    for loc in ('en','en_US','en_GB','tr'):
        p=os.path.join(base,'_locales',loc,'messages.json')
        if os.path.exists(p):
            try: msgs=json.load(open(p))
            except Exception: break
            for k,v in msgs.items():
                if k.lower()==key.lower(): n=v.get('message',n); break
            break
perms=set(d.get('permissions',[]))|set(d.get('optional_permissions',[]))
hosts=d.get('host_permissions',[])
risky=sorted(perms & {'debugger','cookies','webRequest','nativeMessaging','proxy',
                      'privacy','management','history','downloads','clipboardRead'})
print(n+'|'+str(d.get('version','?'))+'|'+','.join(risky)+'|'+','.join(hosts[:4]))
PY
)
      [ -z "$info" ] && continue
      name=$(printf '%s' "$info" | cut -d'|' -f1); ver=$(printf '%s' "$info" | cut -d'|' -f2)
      risky=$(printf '%s' "$info" | cut -d'|' -f3); hosts=$(printf '%s' "$info" | cut -d'|' -f4)
      [ -z "$name" ] && name="$id"
      if printf '%s' "$risky" | grep -q 'debugger\|nativeMessaging'; then
        add warn "$bn/$pn: $name (v$ver) - $(L 'VERY HIGH privilege' 'ÇOK YÜKSEK yetki')" \
"ID: $id
$(L 'Risky permissions' 'Riskli izinler'): $risky
$(L 'Host access' 'Host erişimi'): $hosts
$(L 'debugger/nativeMessaging can drive any page, read every cookie, or talk to native binaries.' 'debugger/nativeMessaging her sayfayı sürebilir, tüm çerezleri okuyabilir veya yerel programlarla konuşabilir.')"
      else
        add ok "$bn/$pn: $name (v$ver)" "ID: $id${risky:+ - $risky}"
      fi
    done
  done
done

############################# 7. NETWORK EXPOSURE #############################
sec "$(L 'Network exposure' 'Ağ maruziyeti')"
ext=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1 && $9 ~ /^\*:/ {print $1" -> "$9}' | sort -u)
[ -n "$ext" ] && add warn "$(L 'Ports listening on all interfaces (reachable from your LAN)' 'Tüm arayüzlere açık portlar (yerel ağdan erişilebilir)')" "$ext" \
              || add ok "$(L 'No externally reachable listening ports' 'Dışa açık dinleyen port yok')" ""
loc=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1 && $9 ~ /127\.0\.0\.1|\[::1\]/ {print $1" -> "$9}' | sort -u)
add ok "$(L 'Loopback-only services' 'Yalnızca localhost servisleri')" "$loc"

########################### 8. KNOWN MALWARE TRACES ###########################
sec "$(L 'Known malware traces' 'Bilinen zararlı yazılım izleri')"
hits=""
for g in "$HOME/Library/Application Support/.??*" "$HOME/.local/bin/mdworker"* \
         "/Library/Application Support/JavaW"* "$HOME/Library/Containers/.dat"* \
         "/private/tmp/.??*.sh" "$HOME/Library/LaunchAgents/com.apple."??*; do
  [ -e "$g" ] && hits="$hits$g
"
done
[ -n "$hits" ] && add warn "$(L 'Paths worth inspecting' 'Kontrol edilmeli')" "$hits" \
               || add ok "$(L 'No known malware paths found' 'Bilinen zararlı yazılım yolu bulunamadı')" ""

################################# 9. CLAMAV ###################################
sec "$(L 'ClamAV signature scan' 'ClamAV imza taraması')"
if [ "$MODE" = "full" ]; then
  if command -v clamscan >/dev/null 2>&1; then
    printf "  ${C}%s${N}\n" "$(L 'updating signature database...' 'imza veritabanı güncelleniyor...')"
    freshclam --quiet 2>/dev/null || true
    printf "  ${C}%s${N}\n" "$(L 'scanning, this can take several minutes...' 'taranıyor, birkaç dakika sürebilir...')"
    cs=$(clamscan -r -i --stdout --exclude-dir='node_modules' --exclude-dir='\.git' \
         --exclude-dir='Library/Caches' --exclude-dir='\.venv' \
         "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents" "$HOME/Library/LaunchAgents" \
         "$HOME/Library/Application Support" /Applications /Library/LaunchAgents /Library/LaunchDaemons 2>&1)
    found=$(printf '%s' "$cs" | grep 'FOUND$' || true)
    n=$(printf '%s' "$cs" | awk '/^Infected files:/{print $3}')
    if [ -n "$found" ]; then
      add crit "$(L 'ClamAV found' 'ClamAV bulundu') ${n:-?} $(L 'infected file(s)' 'zararlı dosya')" "$found"
    else
      add ok "$(L 'ClamAV: no infected files' 'ClamAV: zararlı dosya yok')" "$(printf '%s' "$cs" | grep -E '^(Scanned files|Known viruses|Time):')"
    fi
  else
    add warn "$(L 'clamscan not installed' 'clamscan kurulu değil')" "brew install clamav"
  fi
else
  add ok "$(L 'Skipped in quick mode' 'Hızlı modda atlandı')" "$(L 'Run with --full (or choose Full Scan in the app) to include it.' 'Dahil etmek için --full ile çalıştırın (veya uygulamada Tam Tarama seçin).')"
fi

################################# REPORT ######################################
if   [ "$CRIT" -gt 0 ]; then VERDICT="$(L 'THREATS FOUND' 'TEHDİT BULUNDU')"; VC=crit; RC=2
elif [ "$WARN" -gt 0 ]; then VERDICT="$(L 'NEEDS ATTENTION' 'DİKKAT GEREKTİRİYOR')"; VC=warn; RC=1
else VERDICT="$(L CLEAN TEMİZ)"; VC=ok; RC=0; fi

{
cat <<HEAD
<!doctype html><html lang="$LANGCODE"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MacScanner</title><style>
:root{--bg:#fbfbfd;--fg:#1d1d1f;--mut:#6e6e73;--card:#fff;--bd:#e3e3e8;
--ok:#1c7c3c;--okb:#eaf7ee;--warn:#8a5a00;--warnb:#fff6e5;--crit:#b3261e;--critb:#fdecea}
@media(prefers-color-scheme:dark){:root{--bg:#0e0e11;--fg:#f2f2f7;--mut:#98989f;--card:#17171c;--bd:#2c2c34;
--ok:#5ed67f;--okb:#12291a;--warn:#f0b429;--warnb:#2b2109;--crit:#ff6b5e;--critb:#2e1210}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Text",Segoe UI,sans-serif}
.wrap{max-width:1000px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.02em}
.meta{color:var(--mut);font-size:13px;margin-bottom:28px}
.verdict{border-radius:14px;padding:20px 24px;margin-bottom:28px;border:1px solid var(--bd)}
.verdict.ok{background:var(--okb);border-color:var(--ok)}
.verdict.warn{background:var(--warnb);border-color:var(--warn)}
.verdict.crit{background:var(--critb);border-color:var(--crit)}
.verdict b{font-size:20px;display:block;letter-spacing:-.01em}
.counts{display:flex;gap:10px;margin-top:12px;flex-wrap:wrap}
.chip{font-size:13px;padding:5px 12px;border-radius:999px;border:1px solid var(--bd);background:var(--card)}
.chip.c{color:var(--crit);border-color:var(--crit)}.chip.w{color:var(--warn);border-color:var(--warn)}
.chip.o{color:var(--ok);border-color:var(--ok)}
.tw{overflow-x:auto}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);border-radius:14px;overflow:hidden}
td{padding:11px 14px;border-top:1px solid var(--bd);vertical-align:top}
tr.sec td{background:var(--bg);font-weight:650;font-size:13px;letter-spacing:.04em;text-transform:uppercase;color:var(--mut)}
td.s{width:26px;font-weight:700}td.t{width:38%;font-weight:550}
tr.ok td.s{color:var(--ok)}tr.warn td.s{color:var(--warn)}tr.crit td.s{color:var(--crit)}
tr.crit td.t{color:var(--crit);font-weight:700}tr.warn td.t{color:var(--warn)}
pre{margin:0;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut);
white-space:pre-wrap;word-break:break-word;max-height:260px;overflow:auto}
footer{margin-top:24px;color:var(--mut);font-size:12px}
</style></head><body><div class="wrap">
<h1>MacScanner</h1>
<div class="meta">macOS $(sw_vers -productVersion) &middot; $(date '+%Y-%m-%d %H:%M') &middot; $(L mode mod): $MODE &middot; v$VERSION</div>
<div class="verdict $VC"><b>$VERDICT</b>
<div class="counts"><span class="chip c">$CRIT $(L critical kritik)</span><span class="chip w">$WARN $(L warnings uyarı)</span><span class="chip o">$PASS $(L passed geçti)</span></div></div>
<div class="tw"><table>
HEAD
cat "$ROWS"
cat <<FOOT
</table></div><footer>MacScanner v$VERSION &middot; $(L 'This report never leaves your machine.' 'Bu rapor bilgisayarınızdan asla çıkmaz.')</footer></div></body></html>
FOOT
} > "$REPORT"

printf "\n  --------------------------------------------------------\n"
case "$VC" in
  crit) printf "  ${R}${B}%s${N}  " "$VERDICT";;
  warn) printf "  ${Y}${B}%s${N}  " "$VERDICT";;
  *)    printf "  ${G}${B}%s${N}  " "$VERDICT";;
esac
printf "${R}%d %s${N} - ${Y}%d %s${N} - ${G}%d %s${N}\n" \
  "$CRIT" "$(L critical kritik)" "$WARN" "$(L warnings uyarı)" "$PASS" "$(L passed geçti)"
printf "  %s: %s\n\n" "$(L Report Rapor)" "$REPORT"
[ "$OPEN_REPORT" -eq 1 ] && open "$REPORT" 2>/dev/null
exit $RC
