#!/usr/bin/env python3
"""Makes and checks the wallet zips. Only the Python standard library is used.

  package_tool.py zip   FOLDER OUT.zip          FOLDER is .../Latens
  package_tool.py check PLATFORM FILE.zip       PLATFORM = linux-x64 | windows-x64 | macos

`zip` writes the files in a fixed order with one fixed date and only two kinds of permission (program / plain
file), so the zip says nothing about the computer or account that made it.
`check` stops the build when the zip has a file that is not on the list below, misses one that must be there,
holds something secret-like, or when a program or text of ours contains a folder name of the build computer.
The same folder names inside other projects' files are listed but allowed: those come from their builders.
"""
import os
import re
import stat
import sys
import time
import zipfile

TOP = "Latens"
COMMON = ["README-FIRST.txt", "LICENSE-MIT", "LICENSE-APACHE", "COPYRIGHT",
          "network/genesis.json", "network/peers.txt", "network/chain-snapshot.bin"]
CERTS = r"i2p/certificates/(family|reseed)/[A-Za-z0-9_.@-]+\.crt"


def tor(prefix, exe=""):
    must = [f"{prefix}tor/tor{exe}", f"{prefix}tor/pluggable_transports/lyrebird{exe}",
            f"{prefix}data/geoip", f"{prefix}data/geoip6", f"{prefix}docs/tor.txt"]
    may = [rf"{re.escape(prefix)}tor/(pluggable_transports/)?[A-Za-z0-9_.-]+",
           rf"{re.escape(prefix)}data/(geoip|geoip6|torrc-defaults)",
           rf"{re.escape(prefix)}docs/[A-Za-z0-9_.-]+\.txt"]
    return must, may


def rules(platform):
    """(files that must be there, patterns of other files that may be there)"""
    if platform == "linux-x64":
        must, may = tor("")
        must += ["latens", "start-latens.sh", "host-network.sh", "i2p/i2pd", "yggdrasil/yggstack"]
        may += [CERTS]
    elif platform == "windows-x64":  # Tor only: no i2pd and no yggstack
        must, may = tor("", ".exe")
        must += ["latens.exe", "Start Latens.bat"]
    elif platform == "macos":
        must, may = [], [CERTS]
        for arch in ("aarch64", "x86_64"):
            a, b = tor(f"tor-{arch}/")
            must += a + [f"i2p/i2pd-{arch}", f"yggdrasil/yggstack-{arch}"]
            may += b
        must += ["latens", "Start Latens.command", "Host Network.command"]
    else:
        sys.exit(f"unknown platform {platform}")
    return must + COMMON, may


SECRET_NAME = re.compile(
    r"(^|/)(host-secrets|latens-data|network-secrets)(/|$)|\.(key|wallet|pem|plain-backup|enc-tmp-[0-9a-f]+)$"
    r"|(^|/)(signed_slot|yggdrasil\.json|i2p-host\.dat|swap\.env|\.env|\.DS_Store|__MACOSX)(/|$)|(^|/)\._")
SECRET_TEXT = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
# Folder names of a build computer: macOS, Linux and Windows accounts, GitHub's runners, temporary folders.
BUILD_PATH = re.compile(
    rb"/Users/|/home/[A-Za-z0-9_.-]+/|/home/runner|/root/|/var/folders/|/tmp/tmp\.|/github/(workspace|home)"
    rb"|hostedtoolcache|[A-Za-z]:[\\/]{1,2}(Users|a|_temp|hostedtoolcache)[\\/]|/[cd]/(a|Users)/", re.I)
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")  # Windows programs also store text with two bytes per letter
THIRD_PARTY = re.compile(r"^(tor(-aarch64|-x86_64)?/|data/|docs/|i2p/certificates/|yggdrasil/)")
PROGRAM = re.compile(
    r"^(latens|.*\.sh|.*\.command|i2p/i2pd.*|yggdrasil/yggstack.*|(tor-[a-z0-9_]+/)?tor/tor"
    r"|(tor-[a-z0-9_]+/)?tor/pluggable_transports/(?!.*\.(json|md)$).*)$")


def make_zip(folder, out):
    folder = os.path.abspath(folder)
    if os.path.basename(folder) != TOP:
        sys.exit(f"STOP: the folder must be called {TOP}")
    when = max(int(os.environ.get("SOURCE_DATE_EPOCH", "0")), 315532800)
    date = time.gmtime(when)[:6]
    names = []
    for base, dirs, files in os.walk(folder):
        for n in dirs + files:
            if os.path.islink(os.path.join(base, n)):
                sys.exit(f"STOP: link in the package: {n}")
        names += [os.path.relpath(os.path.join(base, n), folder).replace(os.sep, "/") for n in files]
    if os.path.exists(out):
        os.remove(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(names):
            info = zipfile.ZipInfo(f"{TOP}/{n}", date)
            info.create_system = 3  # Unix, so that unzip restores the permissions
            info.external_attr = (stat.S_IFREG | (0o755 if PROGRAM.match(n) else 0o644)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(os.path.join(folder, n), "rb") as f:
                z.writestr(info, f.read())
    print(f"{out}: {len(names)} files")


def find_paths(data, extra):
    """Folder names of a build computer inside data."""
    hits = []
    for text in [data] + [m.group().replace(b"\0", b"") for m in WIDE.finditer(data)]:
        for m in BUILD_PATH.finditer(text):
            hits.append(text[max(0, m.start() - 10):m.end() + 50])
        for e in extra:
            if e in text:
                hits.append(e)
    return hits


def check_zip(platform, path):
    must, may = rules(platform)
    may = [re.compile(p) for p in may]
    # The real folders of this computer too, in case they look like none of the patterns.
    extra = {os.environ.get(k, "") for k in ("HOME", "USERPROFILE", "GITHUB_WORKSPACE", "RUNNER_TEMP",
                                             "CARGO_HOME", "RUSTUP_HOME")}
    extra = [e.encode() for e in extra if len(e) > 5]
    bad, theirs, seen, dates = [], [], set(), set()
    with zipfile.ZipFile(path) as z:
        if z.comment:
            bad.append("the zip has a comment")
        for i in z.infolist():
            name = i.filename
            if not name.startswith(TOP + "/") or ".." in name.split("/") or "\\" in name:
                bad.append(f"outside {TOP}/: {name}")
                continue
            n = name[len(TOP) + 1:]
            if n in seen:
                bad.append(f"twice in the zip: {n}")
            seen.add(n)
            dates.add(i.date_time)
            mode = i.external_attr >> 16
            if i.extra or i.comment:
                bad.append(f"extra metadata: {n}")
            if not stat.S_ISREG(mode):
                bad.append(f"not a plain file: {n}")
            elif stat.S_IMODE(mode) != (0o755 if PROGRAM.match(n) else 0o644):
                bad.append(f"wrong permissions {stat.S_IMODE(mode):o}: {n}")
            if SECRET_NAME.search(n):
                bad.append(f"secret-like name: {n}")
            if n not in must and not any(p.fullmatch(n) for p in may):
                bad.append(f"not on the list of allowed files: {n}")
            data = z.read(i)
            if not data:
                bad.append(f"empty file: {n}")
            if SECRET_TEXT.search(data):
                bad.append(f"private key inside: {n}")
            hits = find_paths(data, extra)
            if hits:
                shown = ", ".join(sorted({repr(h.decode("latin-1")) for h in hits})[:3])
                line = f"build computer's folder name {len(hits)}x in {n}: {shown}"
                (theirs if THIRD_PARTY.match(n) else bad).append(line)
    if len(dates) > 1:
        bad.append("files have different dates")
    bad += [f"missing: {n}" for n in must if n not in seen]
    if platform != "windows-x64" and not any(n.startswith("i2p/certificates/reseed/") for n in seen):
        bad.append("missing: i2p/certificates/reseed/")
    for line in theirs:
        print(f"note (another project's file, allowed): {line}")
    if bad:
        print(f"STOP: {path} failed the package check:")
        for line in bad:
            print(f"  {line}")
        sys.exit(1)
    print(f"Package check passed: {os.path.basename(path)}, {len(seen)} files; "
          "no unexpected file, no secret, no build folder name.")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "zip":
        make_zip(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        check_zip(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
