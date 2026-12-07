# Latens LoRa gateway bridge (phase 2, UNTESTED on real radios)

`lora_bridge.py` joins the Latens LAN multicast group (239.255.79.83:9736) to a Reticulum (RNS) LoRa
link, so small relay frames can hop between two Latens networks over radio when the internet is not
available. It changes no consensus rules and no circuit (fingerprint 3c965283...dd33 is unaffected).

Status
- `python3 lora_bridge.py --selftest` passes (frame helpers, chunking and reassembly, two bridges joined
  by a fake radio, hop limit, rate limits, LAN source filter).
- The real radio class (ReticulumRadio) has NEVER run on hardware. Treat it as a bench experiment.

What it does
- Strips padding, sends the compact frame (8-byte header + body) over the radio, restores padding on the far side.
- Hop counter +1 per radio crossing, MAX_HOPS 6; duplicates dropped by sha256(body without hops byte).
- Rate limits: radio 6 per minute, LAN 60 per minute. Only private-IPv4 LAN senders are accepted.

Bench-test plan (in this order)
1. `python3 lora_bridge.py --selftest`
2. `python3 lora_bridge.py --dry-run` on one Mac next to a running Latens node: watch the log, nothing is transmitted.
3. Two RNode radios (or any Reticulum-supported LoRa device), two computers, each with a Latens node and the bridge.
   Send one payment relay frame, confirm it arrives once, not twice, and the hop count goes up by one.
4. Only then think about a real-world test. Check your local radio rules (frequency, power, duty cycle) first.
