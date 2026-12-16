# Contributing

Everything builds and tests in a pinned, non-root container, so nothing needs
installing on the host besides Docker and `make`:

```sh
make build
make test
make lint
make licenses
```

## Commits and pull requests

- Commit messages use Conventional Commits prefixes (`fix:`, `feat:`,
  `docs:`, `chore:`, `ci:`), because release-please derives the version and
  the changelog from them.
- One change per commit, staged by explicit path.
- Changes go through a pull request; `master` is protected.

## Sign-off (DCO)

By contributing you agree to the
[Developer Certificate of Origin](https://developercertificate.org/): you wrote
the change, or you have the right to submit it under this project's license
(Apache-2.0, see [LICENSE](LICENSE)). Say so by signing off every commit:

```sh
git commit -s
```

which adds a `Signed-off-by: Your Name <you@example.com>` trailer using your
git `user.name` and `user.email`.

## Dependencies

`make licenses` fails if a Go module linked into the shipped binaries has a
license outside the allowed list (Apache-2.0, BSD-2-Clause, BSD-3-Clause, MIT,
ISC). CI runs it on every pull request.
