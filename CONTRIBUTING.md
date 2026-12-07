# Contributing to orgsweep

Thanks for your interest! Opening an issue before starting larger work is the best way to
avoid wasted effort. The most useful contributions are new indicators from real incidents,
new checks, and false-positive reports from real organizations.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

You need [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```bash
git clone https://github.com/ag3ntsc4rn/orgsweep.git
cd orgsweep
uv sync                       # creates .venv with the package and dev tools
uv run pre-commit install     # runs lint, format, type checks and a secrets scan on commit
```

Day-to-day commands:

```bash
uv run pytest                 # tests (no network: they use a fake GitHub API)
uv run ruff check --fix       # lint
uv run ruff format            # format
uv run mypy                   # type check (strict)
uv build                      # build sdist and wheel into dist/
```

CI runs the same checks on every pull request, on Python 3.11 to 3.14 and on Linux, macOS
and Windows.

## Where things live

- `inventory.py` collects items from the API into a `Snapshot`. When an endpoint is denied,
  it records a `Gap` with the permission that endpoint needs.
- `checks.py` holds checks over a snapshot. Each one is a function listed in `CHECKS`.
- `data/iocs.json` holds campaign indicators.
- `auditlog.py` holds the audit-log searches (`HUNTS`).
- `activity.py` finds workflow changes by push time.
- `diff.py` compares snapshots.

## Adding an indicator

Add it to the campaign in `src/orgsweep/data/iocs.json`, or add a new campaign. Every
campaign needs at least one public `references` URL that documents the indicator. Patterns
are regular expressions, matched case-insensitively against the whole value. Keep them as
narrow as the evidence allows: a false positive at `critical` severity costs responders time.

## Adding a check

A good check:

1. **Only reads.** orgsweep sends `GET` requests and nothing else.
2. **Explains what to do.** Put the next step in `detail`, and a link in `reference` when
   one exists.
3. **Picks a severity** using the scale in the README.
4. **Has tests** covering a malicious case and a benign look-alike, using the fake API in
   `tests/conftest.py`.

## Test data

Use **defanged** data only: `.invalid` domains, documentation IP ranges (RFC 5737), and made-up
logins. Never commit real tokens, real victim organization names, or data copied from a real
incident.

## Branches and commits

- Branch from `main` and name it `<type>/<short-description>`, e.g. `feat/blast-radius`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
  `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, `ci:`, `build:`. Use `!` or a
  `BREAKING CHANGE:` footer for breaking changes. New rule ids and changes to JSON or snapshot
  output count as user-visible changes.
- Keep pull requests small and focused. PR titles also follow Conventional Commits, since a
  squash merge uses the title as the commit message on `main`.
- Add an entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

## Signing off your commits

orgsweep uses the [Developer Certificate of Origin](https://developercertificate.org) (DCO)
instead of a contributor licence agreement. By adding a `Signed-off-by` line to a commit you
certify that you wrote it, or otherwise have the right to submit it, under the project's
licence (MIT). `git commit -s` adds the line from your git name and email:

```
Signed-off-by: Your Name <you@example.com>
```

Every commit in a pull request needs one. A check on pull requests reports which commits are
missing it. To add it to commits you already made, run `git rebase --signoff main` and
force-push the branch.

## Releasing (maintainers)

1. In a `chore(release): X.Y.Z` pull request:
   - bump `version` in `pyproject.toml` and `__version__` in `src/orgsweep/__init__.py`;
   - move the `Unreleased` changelog entries under the new version.
2. After it merges, tag `main` with `vX.Y.Z` and push the tag. The release workflow:
   - checks that the tag matches the version;
   - runs the tests and builds;
   - publishes to PyPI with Trusted Publishing once the `pypi` environment deployment is
     approved.
