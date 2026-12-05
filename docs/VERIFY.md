# Checking the Latens downloads

The wallet downloads are zip files that include other programs (Tor and, on macOS and Linux, i2pd). Asking you to run a zip with programs inside is a big ask, so here is everything you can check yourself. Latens is an unaudited Mainnet Beta: only use what you can afford to lose.

## 1. What is inside each zip

| Part | Where it comes from |
|---|---|
| `latens` (the wallet and node) | This repository. Built from the source here. |
| Tor | The Tor Expert Bundle from torproject.org (version 16.0.1). |
| i2pd (macOS and Linux only) | i2pd 3.0.0 from github.com/PurpleI2P/i2pd. The Linux one is built from source in the build workflow. |
| yggstack (macOS and Linux only) | yggstack 1.0.6 from github.com/yggdrasil-network/yggstack. Only used when you host a network node, not by the wallet. |
| `network/` | The mainnet `genesis.json` and a list of public node addresses. No keys or secrets. |

The Windows download is Tor only: it has no i2pd and no yggstack.

The Windows and Linux zips are built by GitHub Actions from the public workflow in `.github/workflows/build-wallets.yml`. Every build also publishes `third-party-*.txt`, which lists the SHA-256 of each program downloaded from another project. The macOS zip is put together by hand on the maintainer's Mac, so it has no build record on GitHub.

## 2. Check the signed checksums

The maintainer signs the list of hashes (`SHA256SUMS.txt`) with a signing key. You need `SHA256SUMS.txt`, `SHA256SUMS.txt.sig` and the `allowed_signers` file from the release page.

Signing key fingerprint:

```
SHA256:odpX/09PI/LUq/C+YlkYf/4xa+zhIIDeNYEC6Pu4zJg
```

The public key is in this repository at `docs/release-signing/`. Get the key from this repository or from latensnetwork.com, not only from the release page, and check that its fingerprint matches the one above (`ssh-keygen -lf latens-release-signing.pub`). Then run:

```
ssh-keygen -Y verify -f allowed_signers -I latens-release -n latens-release -s SHA256SUMS.txt.sig < SHA256SUMS.txt
```

You should see `Good "latens-release" signature`. Anything else means do not use the files.

## 3. Check your zip against the list

macOS:

```
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

Linux:

```
sha256sum -c --ignore-missing SHA256SUMS.txt
```

Windows (compare the printed hash with the line for your zip):

```
certutil -hashfile Latens-v0.9.6-windows-x64.zip SHA256
```

v0.9.6 hashes:

```
20eb262541a9fc5dbde9db25809c3399de182d4d80176a461c7f09b626f2dacf  Latens-v0.9.6-macos.zip
198d8a96eb1f40a8bcc8b87d17799095c7aefaaab93ad0d4e6d164f11fa7085c  Latens-v0.9.6-windows-x64.zip
05ba4f579fc5e33306c5242a3eb9385cb35c18805dce6e7b1fc36f7588ce2cbc  Latens-v0.9.6-linux-x64.zip
```

## 4. Build it yourself

If you would rather not run our zip at all, build the program from source. You need Rust (https://rustup.rs).

```
git clone https://github.com/latensnetwork/latens
cd latens
cargo build --release --locked
./target/release/latens genesis-check --genesis network-mainnet/genesis.json
```

The last command must print:

```
chain_id latens-mainnet-beta-1
circuit fingerprint 3c9652832311768d839be91ec95e414e45f6dfe13265e205bfa9bd83d8bcdd33
```

The fingerprint identifies the zero-knowledge circuit. If it matches, the program you built will agree with the network on what a valid transaction is. You can then use your own build with Tor and i2pd installed from their own websites, and skip our zip.

## What this does not give you yet

- **Byte-for-byte reproducible builds.** Two builds of the same source are not guaranteed to be identical files yet, so you cannot compare your binary to ours hash for hash. This is planned.
- **Apple and Microsoft code signing.** The downloads are not signed with an Apple Developer ID or a Windows certificate, so macOS and Windows may show a warning on first run. The README-FIRST file in each zip says how to open it.
- **An independent audit.** The code has not been audited by an outside firm.
