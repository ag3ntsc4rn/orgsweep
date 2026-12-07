# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- `orgsweep sweep ORG` inventories self-hosted runners, deploy keys, webhooks, GitHub App
  installations, owners, outside collaborators, Actions secrets, rulesets, custom roles and
  workflow files, and reports what looks wrong.
- Indicators from Shai-Hulud, Sha1-Hulud: The Second Coming and s1ngularity, each with
  sources (`orgsweep iocs`).
- The Sha1-Hulud backdoor pattern (the `discussion` trigger on a self-hosted runner) and
  `toJSON(secrets)` dumps.
- Workflow changes found by push time through the repository activity API, so backdated
  commits can't hide them.
- About 30 audit-log searches based on GitHub's incident-response checklist (Enterprise
  Cloud).
- `orgsweep snapshot` and `orgsweep diff`, and `sweep --baseline`, to report everything
  added, removed or changed since a known-good time.
- Table, Markdown, JSON and JSON Lines output, with `--fail-on` exit codes.
- A *Not checked* list of everything the token couldn't read, with the permission each one
  needs.

[Unreleased]: https://github.com/ag3ntsc4rn/orgsweep/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ag3ntsc4rn/orgsweep/releases/tag/v0.1.0
