# Checking the Latens downloads

The wallet downloads are zip files that include other programs (Tor and, on macOS and Linux, i2pd). Asking you to run a zip with programs inside is a big ask, so here is everything you can check yourself. Latens is an unaudited Mainnet Beta: only use what you can afford to lose.

## 1. What is inside each zip

| Part | Where it comes from |
|---|---|
| `latens` (the wallet and node) | This repository. Built from the source here. |
| Tor | The Tor Expert Bundle from torproject.org (version 16.0.4, with tor 0.4.9.18). |
| i2pd (macOS and Linux only) | i2pd 3.0.0 from github.com/PurpleI2P/i2pd. Built from source in the build workflow; the macOS one is built for Apple Silicon and Intel, with OpenSSL and Boost built in. |
| yggstack (macOS and Linux only) | yggstack 1.0.6 from github.com/yggdrasil-network/yggstack. Only used when you host a network node, not by the wallet. |
| `network/` | The mainnet `genesis.json` and a list of public node addresses. No keys or secrets. |

The Windows download is Tor only: it has no i2pd and no yggstack.

From v0.9.12 on, all three zips, including the macOS one, are built by GitHub Actions from the public workflow in `.github/workflows/build-wallets.yml`. Up to v0.9.11 the macOS zip was put together by hand on the maintainer's Mac, so those older macOS zips have no build record on GitHub. Every build also publishes `third-party-*.txt`, which lists the SHA-256 of each program or source archive taken from another project.

The build stops if a program or text of ours contains a folder name of the computer that built it, if a zip has a file that is not on a fixed list, or if anything in it looks like a key or a wallet.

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
certutil -hashfile Latens-vX.Y.Z-windows-x64.zip SHA256
```

Compare the result with the line for your file in the signed `SHA256SUMS.txt` of the same release
(https://github.com/latensnetwork/latens/releases). Every release has its own list.

## 4. Check that GitHub built it

For each zip GitHub keeps a signed record (an attestation) that says which repository, workflow and commit it was built from. This does not depend on the maintainer's signing key. You need the GitHub command line program (https://cli.github.com), signed in to any GitHub account:

```
gh attestation verify Latens-vX.Y.Z-macos.zip --repo latensnetwork/latens --signer-workflow latensnetwork/latens/.github/workflows/build-wallets.yml --source-ref refs/heads/main
```

Use the name of your own zip. It should end with `Verification succeeded!`. The macOS zip has a record from v0.9.12 on; for an older macOS zip this check fails, which is expected.

The record proves where the zip was built, not that the code is free of mistakes.

## 5. Build it yourself

If you would rather not run our zip at all, build the program from source. You need Rust (https://rustup.rs).

```
git clone https://github.com/latensnetwork/latens
cd latens
bash packaging/cargo_release.sh
./target/release/latens genesis-check --genesis network-mainnet/genesis.json
```

(`packaging/cargo_release.sh` is `cargo build --release --locked`, with your own folder names kept out of the program.)

The output of the last command must include:

```
chain_id latens-mainnet-beta-1
circuit fingerprint 3c9652832311768d839be91ec95e414e45f6dfe13265e205bfa9bd83d8bcdd33
```

The fingerprint identifies the zero-knowledge circuit. If it matches, the program you built will agree with the network on what a valid transaction is. You can then use your own build with Tor and i2pd installed from their own websites, and skip our zip.

## Programs we bundle from other projects

The zips include programs made by other projects: Tor and, on macOS and Linux, also yggstack and i2pd. The build checks the SHA-256 of each download against a value written down in `packaging/pins.env` before it unpacks, compiles or starts anything, and stops if one does not match. Which version, and where the value comes from:

| Program | Version | Where the pinned value comes from |
|---|---|---|
| Tor expert bundle (Linux, Windows, macOS for both CPU types) | 16.0.4 | The Tor Project's published `sha256sums-signed-build.txt` for that version |
| yggstack (Linux, macOS for both CPU types) | 1.0.6 | First seen on 2026-12-06 (Linux) and 2026-12-28 (macOS); the project publishes no signed checksum |
| i2pd source (Linux, macOS) | 3.0.0 | First seen by our build on 2026-12-06 (GitHub's tag archive); no signed checksum published |
| OpenSSL source (inside the macOS i2pd) | 3.5.10 | Matches the `.sha256` file on the OpenSSL release page |
| Boost source (inside the macOS i2pd) | 1.90.0 | Matches the checksum file on the Boost release page |

So for Tor the value was checked against the publisher's list. For yggstack and i2pd it only proves that the file has not changed since we first saw it. For OpenSSL and Boost the checksum sits next to the file it describes, so it does not protect against a changed release page. The Linux i2pd uses the OpenSSL and Boost packages of Ubuntu, which Ubuntu signs.

yggstack contains folder names of its own project's build computer (`/home/runner/...`). The build lists these and leaves the file as published.

If a macOS program from another project has no valid signature for Apple Silicon, the build adds a local ("ad-hoc") one. That changes the file, so its new SHA-256 is written in `third-party-macos.txt` as well.

## Backup release key

A second key, made on 2026-12-29 and kept offline, for the day the main key is lost or stolen. Its public half is `docs/release-signing/latens-release-backup.pub`.

Fingerprint: `SHA256:TBfpw/7HykSqwtpf6OWrtW3MfLAAJlmvosMSaFt07Sk`

- **Normal releases are signed with the main key**, and `allowed_signers` lists only that one. If we ever have to use the backup key, we will say so and why, here and on latensnetwork.com.
- **The wallet knows both keys since v0.9.12.** An update signed by either counts. The backup key can also take the main key out of use for good; the main key can't do that to anything.
- **Versions up to v0.9.11 don't know the backup key.** They would keep trusting a stolen main key, so update by hand if we ever announce that.
- Your copy tells you which keys it has: `./latens update-keys`

Treat anything signed with any other "backup" or "new" Latens key as fake, whoever sends it.

## What this does not give you yet

- **Byte-for-byte reproducible builds.** Two builds of the same source are not guaranteed to be identical files yet, so you cannot compare your binary to ours hash for hash. This is planned.
- **Apple and Microsoft code signing.** The downloads are not signed with an Apple Developer ID or a Windows certificate, so macOS and Windows may show a warning on first run. The README-FIRST file in each zip says how to open it.
- **An independent audit.** The code has not been audited by an outside firm.
