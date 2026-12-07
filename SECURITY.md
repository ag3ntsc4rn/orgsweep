# Security policy

## Reporting a vulnerability

**Please do not open public issues, discussions or pull requests for security vulnerabilities.**

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/ag3ntsc4rn/orgsweep/security/advisories/new)
(Security tab → "Report a vulnerability").

Please include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept (defanged, please),
- the affected version or commit.

This is a volunteer-maintained project. You can expect an acknowledgement within 7 days. Fixes
will be coordinated with you before public disclosure, and reporters are credited in the
advisory unless they prefer otherwise.

## Supported versions

orgsweep is alpha. Only the latest release receives security fixes.

## Scope

In scope:

- **Detection bypasses:** a persistence technique or campaign artefact that orgsweep should
  catch but misses, or a way to make a malicious item look benign. Please report these
  privately even though they are "just" missed detections, because attackers can use them
  before a fix ships.
- **Changes made by orgsweep:** any way a sweep could modify an organization. orgsweep must
  only send `GET` requests.
- **Token exposure:** any way orgsweep could leak the token it uses, for example in output,
  reports, snapshots or error messages.
- **Output injection:** data from a swept organization (repository descriptions, runner
  names, webhook URLs) that injects terminal escape sequences or markup into reports.
- Crafted API data that crashes or hangs a sweep so that it reports nothing.
