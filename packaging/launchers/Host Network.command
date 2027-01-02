#!/bin/bash
# Double-click in Finder. First time: right-click > Open (the app is not Apple-signed).
cd "$(dirname "$0")" || exit 1
xattr -dr com.apple.quarantine . 2>/dev/null   # let the bundled tor, i2pd, yggstack + latens run
chmod +x latens tor-*/tor/tor tor-*/tor/pluggable_transports/* i2p/i2pd* yggdrasil/yggstack-* 2>/dev/null
# macOS kills a bundled program whose code signature does not check out ("Killed: 9" / SIGKILL), which showed up
# as "Tor not reachable". Give any such file a local ad-hoc signature (safe to repeat; skips files that are fine).
for f in tor-*/tor/tor tor-*/tor/*.dylib tor-*/tor/pluggable_transports/* i2p/i2pd* yggdrasil/yggstack-*; do
  [ -f "$f" ] && case "$f" in *.md|*.json) ;; *) codesign --verify "$f" >/dev/null 2>&1 || codesign --force --sign - "$f" >/dev/null 2>&1 ;; esac
done
./latens quickstart host "$@"
read -r -p "Press Enter to close." _
