#!/bin/bash
# Double-click me. Builds the Latens wallet and puts a ready-to-run copy in ~/Desktop/Latens-App
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
APP="$HOME/Desktop/Latens-App"
OLD="$HOME/Desktop/Latens-Old"
echo "== Building the wallet (a few minutes the first time)"
cargo build --release 2>&1 | tail -5 || exit 1
[ -x target/release/latens ] || { echo "Build failed. Tell Claude."; read -n 1 -s -r -p "Press any key"; exit 1; }
if [ -e "$APP" ]; then
  # Update in place: swap ONLY the program. Your wallet keys and data (host-secrets, latens-data) are never touched.
  echo "$APP exists: updating the program only (your wallet data stays)."
  cp "$APP/latens" "$APP/latens.previous" 2>/dev/null
  cp target/release/latens "$APP/latens.new" && chmod +x "$APP/latens.new" && mv -f "$APP/latens.new" "$APP/latens"
  xattr -dr com.apple.quarantine "$APP" 2>/dev/null
  echo "Done. Quit Host Network and the wallet, then start them again."
  read -n 1 -s -r -p "Press any key to close"; exit 0
fi
mkdir -p "$APP"
cp target/release/latens "$APP/"
for d in i2p tor-aarch64 tor-x86_64 yggdrasil; do
  if [ -d "$OLD/$d" ]; then cp -R "$OLD/$d" "$APP/"; else echo "(missing $OLD/$d)"; fi
done
cp "packaging/launchers/Start Latens.command" "packaging/launchers/Host Network.command" "$APP/"
chmod +x "$APP/latens" "$APP/"*.command 2>/dev/null
xattr -dr com.apple.quarantine "$APP" 2>/dev/null
echo
echo "Done. Your wallet app folder is: $APP"
echo "Next: double-click 'Host Network.command' there (first time: right-click > Open), then 'Start Latens.command'."
read -n 1 -s -r -p "Press any key to close"
