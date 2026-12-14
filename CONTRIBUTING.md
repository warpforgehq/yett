# Contributing

## Build and test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo deny check
```

CI runs build, test, and clippy with `--locked`, so commit `Cargo.lock` with
any dependency change. `cargo deny check` (install with
`cargo install --locked cargo-deny`) applies `deny.toml`: it fails on RustSec
vulnerabilities, unmaintained or unsound crates (direct or transitive),
yanked versions, licenses outside the allow-list, and crates from anywhere
but crates.io. Fix a failure by updating
the dependency; if an advisory cannot be fixed yet, add it to `ignore` with a
`reason` in the same pull request so a reviewer sees it.

Tests that need the `sops` binary print a skip reason when it is not installed.
CI installs a pinned, checksum-verified `sops` on both Ubuntu and macOS, so the
compatibility tests run there.

Keep Rust source files under 400 lines, and leave comments out of code; a file
that outgrows the cap becomes a directory module (`foo.rs` → `foo/mod.rs` plus
topic files).

## Releases

Push a tag `v<version>` that matches the version in `Cargo.toml`.
`.github/workflows/release.yml` then:

1. builds four native archives on their own runners (`x86_64`/`aarch64` for
   Linux and macOS) with `cargo build --release --locked`;
2. after approval, writes `SHA256SUMS`, signs a GitHub build provenance
   attestation for every archive and for `SHA256SUMS`, and creates the GitHub
   Release with both;
3. after a second approval, publishes `@warpforge/yett` and the four platform
   packages `@warpforge/yett-<os>-<arch>` to npm with provenance, publishes
   the crate to crates.io (and attests the uploaded `.crate`), and pushes the
   Homebrew formula to the tap.

Nothing is signed before the first approval, so a pushed tag alone yields
archives without provenance that `gh attestation verify` rejects.

The release is a supply-chain target: a trojaned build would see every secret
of every user. The rules below keep a stolen token or a pushed tag from being
enough to ship one.

### Publishing without stored registry tokens

crates.io and npm use trusted publishing: the job exchanges a GitHub OIDC
token, bound to this repository, `release.yml`, and the `release` environment,
for a short-lived publish token. There is no `CARGO_REGISTRY_TOKEN` or
`NPM_TOKEN` to steal. npm records provenance for each package; crates.io has
no provenance of its own, so the workflow attests the `.crate` file it
uploaded. Trusted publishing needs npm 11.5.1 or newer (the job installs
Node 24 and checks), GitHub-hosted runners, a public repository, and a
`repository.url` in every `packaging/npm/*/package.json` that names this
repository exactly, case included
(`git+https://github.com/warpforgehq/yett.git`).

The GitHub Release job, which signs the attestations, runs only in
`warpforgehq/yett`, so a tag pushed to a fork builds the archives and stops.
Each registry job runs only in `warpforgehq/yett` and only when its repository
variable (Settings → Secrets and variables → Actions → Variables) is `true`.
Otherwise the job is skipped, so a fork or a registry that is not set up yet
never publishes and never turns the run red. Once a variable is `true`, a
missing setting fails the job loudly.

| Variable | Job | Also needs |
| --- | --- | --- |
| `PUBLISH_CRATES_IO` | `cargo publish` | crates.io trusted publisher |
| `PUBLISH_NPM` | npm publish | npm trusted publisher on all five packages |
| `PUBLISH_HOMEBREW` | Homebrew tap | `HOMEBREW_TAP_TOKEN` environment secret |

### The `release` environment

Every job that publishes (GitHub Release, npm, crates.io, Homebrew) names the
`release` environment, so nothing ships until a reviewer approves. A run asks
twice: first for the GitHub Release, which also signs the provenance, then
for npm, crates.io, and Homebrew together, which wait for the GitHub Release.
Before the first approval, check that the tag is the commit you expect and
that the build jobs passed. Configure it in
Settings → Environments → `release`:

- Required reviewers: at least one maintainer other than the usual tagger.
- Prevent self-review: on, so whoever pushed the tag cannot approve it.
- Allow administrators to bypass configured protection rules: off.
- Deployment branches and tags: Selected branches and tags, with one tag rule
  `v*` and no branch rules.
- Environment secrets: `HOMEBREW_TAP_TOKEN` only. Delete any repository-level
  `CARGO_REGISTRY_TOKEN`, `NPM_TOKEN`, or `HOMEBREW_TAP_TOKEN`.

Protect the tags as well: a repository ruleset that targets `v*` tags and
restricts creation, update, and deletion to maintainers.

### Homebrew tap token

Homebrew has no OIDC, so the tap push still uses a stored credential. Use a
fine-grained personal access token, not a deploy key:

- Resource owner: `warpforgehq`.
- Repository access: Only select repositories → `warpforgehq/homebrew-tap`.
- Repository permissions: Contents → Read and write. Nothing else (Metadata
  → Read-only is added automatically).
- Expiration: 90 days or less; set a reminder to rotate it.
- Stored only as the `release` environment secret `HOMEBREW_TAP_TOKEN`.

A deploy key would also be limited to the one repository, but it never
expires, needs SSH plumbing in the workflow, and leaves the organization no
single place to list and revoke it. The fine-grained token fits the existing
HTTPS push, is forced to expire, and shows up under the organization's
personal access token settings, where an owner can revoke it. If the
organization requires approval for fine-grained tokens, approve it there. If
it leaks, the holder can rewrite the formula, so revoke it and check the tap
history.

### Verifying a release

```sh
gh attestation verify yett-v<version>-<target>.tar.gz --repo warpforgehq/yett
sha256sum --check SHA256SUMS
npm audit signatures
```

`gh attestation verify` also works on a `.crate` file downloaded from
crates.io.

`HOMEBREW_TAP_REPO` is set to `warpforgehq/homebrew-tap`. The three shell scripts
the workflow runs can also be run by hand: `scripts/package.sh` builds one
archive, `scripts/gen-npm.sh` materializes the npm tree from the archives, and
`scripts/gen-brew.sh` renders the formula from `SHA256SUMS`.

Archive and package names are versioned; `package.sh` refuses to overwrite an
existing archive, and `gen-npm.sh` stamps the version into every
`package.json`.

## Repository layout

The crate is the repository root, and `.github/workflows/` runs CI and
releases directly. The workflows and scripts assume root-relative paths.

## Manual macOS check

CI cannot mount a RAM disk, so run the `edit` path by hand after changes to
`src/edit/`:

```sh
D=$(mktemp -d) && cd "$D"
yett init --tiers dev --handle your-github-handle   # prompts for the identity passphrase
printf 'hunter2' | yett set --ref DATABASE_PASSWORD dev db/password

cat > editor.sh <<'EOF'
#!/bin/sh
sed -i '' 's/^\( *password:\).*/\1 via-editor/' "$1"
EOF
chmod 755 editor.sh

EDITOR="$PWD/editor.sh" yett edit dev && yett get dev/db/password
EDITOR=vim yett edit dev              # :wq saves; Ctrl-Z suspends the whole job
EDITOR='sleep 300' yett edit dev      # Ctrl-C exits 130 and removes the RAM disk
hdiutil info | grep -c 'ram://'       # expect 0
```

The default identity path uses the passphrase from `keygen`, so `edit`, `get`,
and `run` prompt for it.
