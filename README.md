# orgsweep

**Is my GitHub organization still backdoored?**

After a supply-chain incident, rotating secrets isn't enough. Recent campaigns left things
behind in GitHub organizations so they could get back in:

- **Sha1-Hulud** registered self-hosted runners named `SHA1HULUD` and dropped a
  `discussion.yaml` workflow that runs discussion text on those runners.
- **s1ngularity** published stolen data in new public repositories.
- **Megalodon** pushed backdated commits that added dormant workflows.

GitHub's [incident-response checklist](https://docs.github.com/en/code-security/reference/security-incident-response/investigation-areas)
lists where to look, but you have to check each place by hand. orgsweep does those checks
for a whole organization in one command.

```console
$ orgsweep sweep acme --since 30d
orgsweep 0.1.0 · acme · since 2026-11-06T09:12:44+00:00
┏━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Where        ┃ Finding                                                          ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ critical │ organization │ Self-hosted runner named like the Sha1-Hulud backdoor            │
│ critical │ acme/app     │ Workflow runs discussion text on a self-hosted runner            │
│ high     │ acme/app     │ Write-enabled deploy key added during the review window          │
│ high     │ organization │ Webhook sends events to webhook.site                             │
│ high     │ acme/site    │ Audit log: repository visibility changed                         │
│ medium   │ acme/app     │ Workflow files changed by a push to main                         │
└──────────┴──────────────┴──────────────────────────────────────────────────────────────────┘
Summary: 2 critical, 3 high, 1 medium

Not checked (1): orgsweep couldn't read these, so the result above doesn't cover them.
  • audit log (org): the audit-log API needs GitHub Enterprise Cloud, org owner and the read:audit_log scope
```

orgsweep is **read-only**. It sends only `GET` requests and never changes your organization.

## What it checks

| Area | What orgsweep looks for |
|---|---|
| Self-hosted runners | Runners whose names match known campaigns; runners attached to public repositories |
| Workflows | Files named like known campaign workflows; the `discussion` trigger combined with a self-hosted runner (the Sha1-Hulud backdoor); `toJSON(secrets)` dumps |
| Workflow changes by **push time** | Pushes (and force pushes) to the default branch that changed `.github/workflows/`, dated by when GitHub received them, so backdated commits can't hide |
| Repositories | Names and descriptions of known exfiltration repos; new public repositories |
| Deploy keys | Write-enabled keys; keys added during the review window |
| Webhooks | Destinations at request catchers, tunnels, chat bots or bare IPs; new hooks; hooks that skip TLS verification |
| GitHub Apps | Apps installed during the review window |
| People | Outside collaborators with admin or maintain access |
| Actions secrets | Secrets created or changed during the review window, for your timeline |
| Audit log | About 30 searches based on GitHub's checklist: new runners, deploy keys, webhooks, apps and token grants; role changes; visibility changes and transfers; deleted rulesets and branch protections; security features turned off; deleted workflow runs |
| Baseline diff | Everything added, removed or changed since a known-good snapshot |

`orgsweep iocs` prints the campaign indicators with their sources. Each indicator is backed by
a public write-up. To add one, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Install

```bash
uv tool install orgsweep     # or: pipx install orgsweep
```

Python 3.11 or newer.

## Token

orgsweep reads the token from `--token`, `GITHUB_TOKEN` or `GH_TOKEN`. If none is set, it runs
`gh auth token`. It can only check what the token is allowed to read, so **use an org owner's
token**. Anything it couldn't read is listed under *Not checked*. A partial sweep is never
presented as a clean one.

The quickest way, with the GitHub CLI:

```bash
gh auth refresh -s admin:org,admin:org_hook,read:audit_log
orgsweep sweep my-org
```

Those classic scopes also grant write access. orgsweep never uses it, but you may prefer a
**fine-grained token** with read-only permissions:

- **Organization:** Administration, Members, Self-hosted runners, Webhooks, Secrets and
  Custom repository roles.
- **Repository:** Administration, Contents, Metadata, Secrets, Webhooks and Actions.

Fine-grained tokens can't read the audit log, so the audit-log searches are skipped with a
note.

The audit-log API exists only on **GitHub Enterprise Cloud**. On other plans everything else
still runs. Export the audit log from the org settings page if you need it.

## Usage

```bash
# Sweep the last 30 days (the default window)
orgsweep sweep my-org

# Look further back, or from a specific date
orgsweep sweep my-org --since 90d
orgsweep sweep my-org --since 2026-11-01

# Only some repositories
orgsweep sweep my-org --repo api --repo web

# Save a known-good baseline now...
orgsweep snapshot my-org -o baseline-2026-12.json
# ...and later report everything that changed since
orgsweep sweep my-org --baseline baseline-2026-12.json --save current.json
orgsweep diff baseline-2026-12.json current.json      # offline, no token needed

# Machine-readable output
orgsweep sweep my-org -f json -o report.json
orgsweep sweep my-org -f jsonl >> orgsweep.jsonl         # one finding per line, for a SIEM
orgsweep sweep my-org -f markdown -o report.md           # paste into the incident ticket
```

**Exit codes:**

- `0`: no finding at or above `--fail-on` (default `high`; `none` never fails).
- `1`: at least one finding at or above `--fail-on`.
- `2`: usage or API error.

**Severity:**

- **critical**: matches a known campaign or backdoor pattern. Act now.
- **high**: a strong sign of compromise, or a way back in for an attacker. Confirm it today.
- **medium**: a persistence point that should have an owner and a reason.
- **low** / **info**: entries for your incident timeline.

## Limits

- Large organizations take a while: orgsweep makes several API calls per repository. Narrow
  the sweep with `--repo`, or lower `--workers` if you hit secondary rate limits.
- The activity API only reaches back about a year, and git events in the audit log are kept
  for 7 days unless you stream them.
- A clean result means nothing matched. It doesn't prove the organization was never
  compromised. Pair orgsweep with workflow-run log review and endpoint forensics on runner
  machines.

## Related tools

- [Legitify](https://github.com/Legit-Labs/legitify) and
  [OpenSSF Scorecard](https://github.com/ossf/scorecard) check configuration hygiene.
  orgsweep looks for signs of compromise instead.
- [zizmor](https://github.com/zizmorcore/zizmor) finds vulnerable workflow patterns before
  attackers do.
- [shai-hulud-detect](https://github.com/Cobenian/shai-hulud-detect) scans local projects
  for compromised packages.

## Roadmap

- `blast-radius`: map each secret and OIDC role to the jobs and third-party actions that can
  reach it, and, given a compromised action and a time window, list the secrets to rotate
  first.
- A GitHub Action for scheduled sweeps against a stored baseline.
- Testing against GitHub Enterprise Server (`--api-url` exists but hasn't been tested yet).

## License

[MIT](LICENSE)
