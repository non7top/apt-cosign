# apt-cosign

A native apt acquire method (`sigstore+https://`) that verifies a Sigstore
bundle - a Rekor transparency-log entry and a Fulcio-issued OIDC certificate
identity - before handing a fetched file back to apt. Includes
`apt-cosign-sign`, the repo-maintainer counterpart that produces those
bundles.

## What gets verified

Every file apt-cosign-method fetches (not just the top-level index -
`InRelease`, `Packages`, and each `.deb` are each checked independently)
must have all of:

- A **valid signature** over its exact bytes.
- A **valid Rekor transparency-log entry** for that signature, checked
  against the live, TUF-fetched public-good Sigstore trusted root - so
  it's publicly, tamper-evidently logged, not just cryptographically
  self-consistent.
- A **certificate identity matching your policy**: either an exact
  `certificate-oidc-issuer` + `certificate-identity` pair, or (the `Repo`
  shorthand) a GitHub Actions-issued certificate whose owner/repo (pinned,
  or derived from the request's own URL) and, optionally, workflow
  filename/ref all match. For a GitHub-hosted source, this is also the
  *zero-configuration default* - nothing pinned at all still derives
  owner/repo from the URL and checks it.
- Optionally, a **minimum Rekor log index** (`rekorLogIndex`), rejecting
  anything logged before a given point (e.g. to invalidate everything
  signed before a known key/log incident).

What this does *not* do: vouch for what a package actually contains or
does, beyond confirming who published it and that the publication is a
matter of public record. It's a publisher-identity and transparency check,
not a malware scanner.

## Install

Bootstrap problem: verifying a `sigstore+https://` source needs
apt-cosign-method already installed, so the very first download of
apt-cosign itself can't go through apt-cosign-method - there's nothing
installed yet to do the verifying. Grab it from a
[release](../../releases) instead and verify it directly with the
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) CLI
against the `.sigstore` bundle attached alongside it:

```sh
gh release download --repo non7top/apt-cosign --pattern '*.deb*'

cosign verify-blob \
  --bundle apt-cosign_*_amd64.deb.sigstore \
  --certificate-identity-regexp '^https://github\.com/non7top/apt-cosign/\.github/workflows/release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  apt-cosign_*_amd64.deb
```

(no `gh`? the release page lists the exact `.deb` and `.deb.sigstore`
filenames to `curl -LO` instead.) Once that prints `Verified OK`, install it
normally:

```sh
sudo dpkg -i apt-cosign_*.deb
```

This installs `/usr/lib/apt/methods/sigstore+https`, `/usr/bin/apt-cosign-sign`,
and an example policy at
`/usr/share/doc/apt-cosign/examples/99sigstore-policy.example` (not shipped
directly in `/etc/apt/apt.conf.d/`: apt's conf.d file-name validator rejects
any dot in the name, so a `*.example` file there gets silently skipped with
a notice on every apt run). From here on, apt-cosign-method itself can
verify future updates through a
`sigstore+https` source (see below) - this manual cosign step is only needed
once, for the first install.

## Configure a client

For a GitHub-hosted source (`github.com`/`raw.githubusercontent.com`/`*.github.io`), no
configuration is needed at all: with no policy configured, the method
derives the owner/repo from the request's own URL and trusts that repo's
own GitHub Actions CI (any workflow, any ref). This isn't a weaker
fallback - `sources.list` already had to explicitly name that URL for the
request to happen at all, so it's already your own trust anchor, the same
reasoning `Owner`/`Name` derivation (below) relies on. A non-GitHub-hosted
source has no URL to derive an identity from, so it still fails closed.
Note the trust boundary: zero-configuration accepts signatures from any
workflow in that repository. If a repository runs multiple workflows
with OIDC signing permissions (`id-token: write`), e.g. test or triage runs,
pinning `Pipeline` (and optionally `Ref`) in a configured policy is
recommended to restrict signing authority strictly to release workflows.

To narrow that default (pin a specific workflow, a specific ref, a
non-GitHub identity, or trust more than one repo with different rules),
copy the example policy and edit it:

```sh
sudo cp /usr/share/doc/apt-cosign/examples/99sigstore-policy.example /etc/apt/apt.conf.d/99sigstore-policy
```

Pick one enforcement style inside - a GitHub Actions workflow identity
(`Enforce::Repo { Owner; Name; Pipeline; }`), or a raw
`Enforce::Fields { certificate-oidc-issuer; certificate-identity; }` pair
matched exactly. In a `Repo` block:

- `Owner`/`Name` can be omitted (both, together) to derive them from each
  request's own URL instead of pinning them - one policy then covers every
  GitHub-hosted source using the same `Pipeline` convention, with no
  per-repo config. This doesn't weaken anything: the URL comes from your
  own `sources.list`, which is already the trust anchor here, and the
  Fulcio certificate's owner/repo is still checked exactly, just against a
  value read from the request instead of duplicated in apt.conf.
- `Pipeline`/`Ref` are independently optional too, wildcarding the workflow
  filename / git ref via regex (`.+`) when left unset. Under zero-configuration
  (or when `Pipeline` and `Ref` are omitted), any workflow in that repository
  that receives GitHub Actions OIDC signing permissions (`id-token: write`)
  can satisfy the identity check. In repositories with multiple workflows (such
  as test workflows or PR triage runs), explicitly pinning `Pipeline`
  (e.g. `release.yml`) and `Ref` (e.g. `refs/heads/main` or tags) is
  recommended to restrict signing authority strictly to release workflows.

To trust more than one identity at once (e.g. two different repos signed by
two different workflows), use named, URL-prefix-scoped blocks instead of
one flat `Enforce`:

```
Acquire::sigstore::Sources::apt-cosign {
    Match "https://raw.githubusercontent.com/non7top/apt-cosign/";
    Enforce::Repo { Owner "non7top"; Name "apt-cosign"; };
};
Acquire::sigstore::Sources::nginx-modules {
    Match "https://raw.githubusercontent.com/non7top/nginx-modules/";
    Enforce::Repo { Pipeline "build.yml"; };
};
```

`Match` is checked as a prefix against the mapped `https://` target (not
the `sigstore+https://` URI); the matching `Sources::<name>` with the longest
`Match` prefix wins (ties are broken by name), falling back to the flat
`Enforce` block (if any) when nothing matches.

(Not yet possible: putting this policy directly in the source's own
`.sources`/`sources.list` stanza instead of a separate apt.conf block. Apt's
method IPC protocol only forwards the `Acquire::*` apt.conf tree to a
method via `601 Configuration` - custom per-stanza fields aren't part of
that today. If apt ever starts forwarding them, apt-cosign-method could
read policy straight from the matching stanza instead.)

Then point a source at the `sigstore+https` scheme instead of `https`, with
`[trusted=yes]` - apt's own GPG check has nothing to check here (there's no
`Release.gpg`, no inline-signed `InRelease`; the sigstore bundle *is* the
trust mechanism), so tell apt to skip it and rely on the method instead:

```
deb [trusted=yes] sigstore+https://non7top.github.io/apt-cosign/ ./
```
(or via `raw.githubusercontent.com/non7top/apt-cosign/refs/heads/apt-repo/`).

That's this project's own live demo repo (see below) - every apt-cosign
release republishes it, so you can add this source today and
`apt-get install apt-cosign` through it.

### Debugging

Debug logging is disabled by default (previously written unconditionally to `/tmp/apt-sigstore-debug.log`). To enable diagnostic logging:

- In apt configuration: set `Acquire::sigstore::Debug "true";`. By default, logs are written to `/var/lib/apt-cosign/debug.log` (or `<CacheDir>/debug.log`). To write to stderr instead (which apt displays), set `Acquire::sigstore::DebugLog "stderr";`.
- Via environment variable: set `APT_SIGSTORE_DEBUG=true` (logs to default cache directory), `APT_SIGSTORE_DEBUG=stderr`, or specify an absolute file path.

Log files are opened with `O_NOFOLLOW` and verified to be owned by the current process user or root. If opening the log file fails, the method falls back to stderr with a warning.

## Sign a repo

`apt-cosign-sign` keylessly signs a file and writes the sidecar bundle
`apt-cosign-method` fetches and verifies, next to it as `FILE.sigstore` - the
same convention as the classic `Release`/`Release.gpg` pairing:

```sh
apt-cosign-sign InRelease
```

Identity is resolved in order: `-id-token` if given, GitHub Actions' ambient
OIDC token (when running in a workflow with `permissions: id-token: write`),
or an interactive OAuth login (`-device` for a headless machine).

## Hosting a repo on GitHub Pages or raw.githubusercontent.com

apt-cosign hosts itself this way - `debian/build-apt-repo.sh` and
`debian/sign-apt-repo.sh` (wired up as `make apt-repo-stage` /
`make apt-repo-sign`, and as the `publish-apt-repo` job in
[`release.yml`](.github/workflows/release.yml)) are the real, working
version of these steps, not just documentation:

1. Stage a flat repo (no `dists/` hierarchy - just `deb URL/ ./`): a
   `Packages` index from `dpkg-scanpackages`, an `InRelease` with a `SHA256:`
   hash section over `Packages` and no PGP signature, and the `.deb`(s)
   themselves, all in one directory.
2. In a GitHub Actions workflow with `permissions: id-token: write`, run
   `apt-cosign-sign` on **all three** of `InRelease`, `Packages`, and each
   `.deb` - apt-cosign-method verifies every file it's asked to fetch
   independently, not just the top-level index, so each needs its own
   `.sigstore` bundle.
3. Publish that directory as the sole commit of a dedicated branch (a
   `gh-pages`-style force-push, regenerated whole on every release - see
   the `publish-apt-repo` job) and enable GitHub Pages on that branch (or
   serve it directly via `raw.githubusercontent.com`).
4. Point clients at
   `sigstore+https://OWNER.github.io/REPO/InRelease` (or
   `sigstore+https://raw.githubusercontent.com/OWNER/REPO/refs/heads/BRANCH/InRelease`)
   with `[trusted=yes]`.
5. Set the client's `Enforce::Repo` block to that repo's `Owner`/`Name`/
   `Pipeline` (the workflow file that actually runs the signing, e.g.
   `release.yml`), so only your CI's identity is accepted. If a target has
   no sidecar bundle, the method also falls back to GitHub's native
   Artifact Attestations API for GitHub-hosted URLs.

Other repos can reuse the same steps through the composite actions in this
repo, `non7top/apt-cosign/.github/actions/fetch-apt-cosign-sign` and
`non7top/apt-cosign/.github/actions/publish-apt-repo`. Pin them to `@v0` to
follow compatible releases (the tag moves to each new `0.x` release, and while
the project is `0.x` a minor release may change an action's inputs), or to an
exact tag such as `@v0.9.0` for reproducible builds.

## Building it yourself

Everything builds in a pinned, non-root Docker container - no local Go
install needed:

```sh
make build     # ./bin/sigstore+https, ./bin/apt-cosign-sign
make test
make lint
make package   # ./dist/apt-cosign_*.deb, targets resolute/26.04
make matrix    # verifies the .deb installs cleanly on jammy/22.04, noble/24.04, resolute/26.04
```

CI (`.github/workflows/build.yml`) runs the same steps on every push and
uploads the built `.deb` as a workflow artifact; tagged releases attach it
directly.

## License

Apache License 2.0, see [LICENSE](LICENSE). The binaries statically link
third-party Go modules (Apache-2.0, BSD-2-Clause, BSD-3-Clause and MIT); the
`.deb` carries their license texts under
`/usr/share/doc/apt-cosign/third-party-licenses/`. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the sign-off required on contributions.

## Prior art

[apt-verify / apt-sigstore](https://blog.josefsson.org/tag/apt-verify/)
explored similar ground back in 2023 - using Rekor to bring transparency
to apt package verification. Its base mode checks that a signature was
logged without checking who signed it; an add-on plugin pins a static
public key per distribution for a stronger check. Both integrate by
globally replacing apt's `gpgv` command, so the same verification applies
to every repo on the machine rather than just the ones that opt in. This
project verifies short-lived, workflow-scoped certificate identities
instead of a stored key, and ships as its own acquire method
(`sigstore+https://`) so it only ever runs for sources that ask for it.

## Known limitations

There's no `Release.gpg` or inline-signed `InRelease` for apt to check
itself, so sources need `[trusted=yes]` - and apt labels that combination
`Ign` in `apt-get update` output. That's apt's own way of saying "I didn't
run gpgv on this," not a sign of failure; the method still verifies every
file independently before apt ever sees it. On a slower fetch (compressed
index probing, the Sigstore round trips themselves) apt's interactive
progress display can also print the same status lines several times.
Both are cosmetic quirks of how apt renders unsigned-but-trusted sources,
not bugs in verification - `apt-get -q update` avoids the second one.
The same distrust shows up in `apt list`/`apt-cache policy` too: apt just
discards `InRelease`'s Origin/Label/Suite/Codename/Version fields for a
`[trusted=yes]` source rather than displaying what's actually there, so
`apt list` shows the package as `apt-cosign/unknown` instead of
`apt-cosign/stable`. Confirmed this isn't sigstore-specific either - a
plain, unsigned `[trusted=yes]` HTTP source with no custom method at all
gets the exact same treatment.

On apt 3.x an interactive `apt update` (a pseudo-tty; not through a pipe)
also ends with `Notice: Some sources can be modernized. Run 'apt modernize-sources'
to do so.` for a one-line source without `Signed-By`. A deb822 `.sources`
entry does not help: without `Signed-By` it prints a "Missing Signed-By"
notice instead, and these repos have no key to point at. The notice is only
noise; to hide it, set this apt option (checked on apt 3.2.1 on
resolute/26.04):

```
APT::Get::Update::SourceListWarnings::SignedBy "false";
```

It is global, so it also hides the warning for every other source on the
machine, which is why the package does not install it for you. Put it in a
file under `/etc/apt/apt.conf.d/` if you want it.

There's no clean fix available today, either: apt's method protocol gives
a method no way to hand back a trust verdict apt's own status line would
reflect, and the only real override (`gpgvcommand`) is a single global
setting, not something scopable to one source. This isn't just unaddressed
upstream - [a request to let apt verify against a transparency
log](https://www.mail-archive.com/debian-bugs-dist@lists.debian.org/msg1951430.html)
was turned down ("I'm strongly opposed to add support for these
off-the-shelve solutions. We need end-to-end control of all aspects of
signing"), in favor of apt's own future replacement for GPG signing
(apt-sign), which is still a static-key design. So this project works
around apt rather than with it, and the `Ign`/redraw noise is the visible
cost of that.
