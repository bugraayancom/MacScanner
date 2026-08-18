#!/bin/bash
# MacScanner.app launcher: asks for a scan mode, then runs the scanner in Terminal.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
RES="$(cd "$(dirname "$0")/../Resources" && pwd)"

case "$(defaults read -g AppleLocale 2>/dev/null)" in
  tr*) MSG="Bilgisayarınızda güvenlik ve zararlı yazılım taraması yapılacak.

• Hızlı  — sistem korumaları, uygulama imzaları, kalıcılık, uzantılar, ağ (~1 dk)
• Tam    — hepsi + ClamAV imza taraması (birkaç dakika)

Hiçbir veri bilgisayarınızdan dışarı çıkmaz."
       BQ="Hızlı Tarama"; BF="Tam Tarama"; BC="İptal";;
  *)   MSG="MacScanner will run a security and malware check on this Mac.

• Quick — system protections, app signatures, persistence, extensions, network (~1 min)
• Full  — everything above plus a ClamAV signature scan (several minutes)

Nothing ever leaves your machine."
       BQ="Quick Scan"; BF="Full Scan"; BC="Cancel";;
esac

CH=$(osascript <<AS 2>/dev/null
tell application "System Events"
  activate
  set r to button returned of (display dialog "$MSG" with title "MacScanner" ¬
    buttons {"$BC", "$BF", "$BQ"} default button "$BQ" with icon note)
end tell
return r
AS
)
case "$CH" in
  "$BF") MODE=full ;;
  "$BQ") MODE=quick ;;
  *) exit 0 ;;
esac

RUN="/private/tmp/macscanner-$MODE.command"
printf '#!/bin/bash\nexec "%s" --%s\n' "$RES/macscanner.sh" "$MODE" > "$RUN"
chmod +x "$RUN"
open -a Terminal "$RUN"
