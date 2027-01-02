# Making a release

1. **Dry run.** Actions > "Build wallet downloads" > Run workflow, with "Dry run" ticked. It builds and tests everything and makes no release. It also works in a private copy of the repository. (`macos-*` minutes cost more in a private repository.)
2. **Real run.** The same on `main` of `latensnetwork/latens`, with "Dry run" not ticked. It makes a draft with the three zips, `SHA256SUMS.txt`, `genesis.json`, `allowed_signers` and the `third-party-*.txt` lists.
3. **Check** the draft's `SHA256SUMS.txt` against the zips, and the zips with `gh attestation verify` (docs/VERIFY.md).
4. **Sign** on the computer that holds the release key. The key never goes to GitHub, not even as a secret:

   ```
   ssh-keygen -Y sign -f KEY_FILE -n latens-release SHA256SUMS.txt
   ```
5. **Add `SHA256SUMS.txt.sig`** to the draft, then publish it.

## Whose name is visible

The workflow makes the draft and uploads its files with GitHub's own token, so they belong to `github-actions[bot]`. The signature file holds only the public key and the signature, no name. Two things still show an account:

- **Uploading a file by hand.** GitHub records the account that uploads each release file, and anyone can read that through its API. So do not add the `.sig` from a personal account.
- **Starting a workflow.** The Actions page of a public repository shows which account started each run.

Ways to add the signature without a personal account:

- **A project account (simplest, covers both).** Make a separate GitHub account that carries only the project's name and email, give it write access to this repository, and use it to start the workflow, upload the signature and publish.
- **A small signature workflow.** The signature is public text, so it can be pasted into a manual workflow that checks it with `ssh-keygen -Y verify` against `docs/release-signing/allowed_signers` and the draft's `SHA256SUMS.txt`, and then uploads it with GitHub's own token. The file then belongs to `github-actions[bot]`, but the run still shows who started it. This workflow does not exist yet.
