#!/bin/sh
cd "$(dirname "$0")" && chmod +x latens tor/tor tor/pluggable_transports/* i2p/i2pd yggdrasil/yggstack 2>/dev/null; exec ./latens quickstart host "$@"
