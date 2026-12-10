<!--
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# 🔐 GitHub Security Report

<!-- prettier-ignore-start -->
<!-- markdownlint-disable-next-line MD013 -->
[![Linux Foundation](https://img.shields.io/badge/Linux-Foundation-blue)](https://linuxfoundation.org/) [![Source Code](https://img.shields.io/badge/GitHub-100000?logo=github&logoColor=white&color=blue)](https://github.com/lfreleng-actions/github-security-report-action) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
<!-- prettier-ignore-end -->

> Security and quality **reporting** (not scanning) across GitHub
> organisations. Aggregates existing signals — CodeQL, OpenSSF Scorecard,
> zizmor, aislop (AI slop), fuzzing, Dependabot, and secret scanning — and
> ranks the worst offenders so remediation effort goes where it is needed.

## 🗒️ Published reports

<https://lfreleng-actions.github.io/github-security-report-action/>

## What it does

For each in-scope repository, every signal is classified into one of four
states and rendered worst-first:

- **Offenders** — enabled with open findings (a ranked table row).
- **Clean** — enabled with zero findings (a count beneath the table).
- **Not enabled** — supported but switched off (a counted "disabled" footer
  line, with the affected repositories named).
- **Unknown** — indeterminate, counted separately. The terminal, Markdown
  and HTML reports name the reasons beside the count, for example
  `3 Unknown (2 insufficient permission, 1 alert data incomplete)`:
  - `insufficient permission` — the token cannot read the signal (`403`).
  - `indeterminate` — a read that settles enablement failed.
  - `alert data unavailable` — the alert read failed with nothing collected.
  - `alert data incomplete` — the alert read failed part-way.
  - `languages unreadable` — fuzzing could not read the languages.
  - `no reason recorded` — the classifier gave none.

Every category renders the same **standardised summary footer** beneath its
table: remediation-first count lines (failures, disabled, unknown, then the
healthy pass line, then the test repositories and other repositories it
excluded). A category may add a note qualifying the
pass line (Code Quality's per-language breakdown) and a **Not applicable**
count, both shown on every surface. The pass line reads **"All <state>"** when
nothing needs attention, or **"N <state>"** otherwise. The terminal and Slack
stay brevity-first; the explanatory per-category description and documentation
link are shown only on the richer Markdown and HTML (GitHub Pages) outputs.

The single GitHub code-scanning feed is partitioned by `tool.name` into CodeQL,
Scorecard, zizmor, aislop, and fuzz; Scorecard prefers the external aggregate
score and falls back to code-scanning findings. **Fuzzing** reports the
failures the organisation's daily fuzz job uploads, and counts a repository
holding none of the `report.fuzz_languages` Linguist languages (default
`["Python", "Go"]`) as **Not applicable** rather than not enabled; see
[ADR-0009](docs/adr/0009-fuzzing.md). See [`docs/BRIEF.md`](docs/BRIEF.md)
and [`docs/phase0-findings.md`](docs/phase0-findings.md) for the full design and
the API research it is built on.

The workflow-driven signals (OpenSSF Scorecard, zizmor, aislop, fuzz) only
produce data when an organisation has deployed supporting workflows. The tool
checks for that support cheaply before collecting (**feature gating**): an
organisation with no evidence of a tool — no ruleset requiring its workflow,
no alerts, no analyses on a sample of repositories — gets a single
`⏩ Skipping feature: organisation support missing` line for that section
instead of a nag list. See the
[organisation scan setup guide](docs/org-scan-setup.md) for the required
workflows, and disable the check with `report.gating: false` (or `--no-gating`)
if you want to probe everything regardless.

Further sections report **configuration posture** and **freshness** as plain
tables (org mode):

- **CodeQL scan health** — two tables beneath **CodeQL: Results/Findings** (the
  CodeQL alerts table), whose "Clean" says nothing about whether CodeQL is
  still running:
  - **Stale Configurations** lists every CodeQL configuration whose last scan
    trails the default branch's newest commit by more than
    `codeql_stale_days` (default 30) — the condition GitHub's tool status page
    flags as *"Code Scanning results may be out of date"*. Each row names the
    setup type (**Default**, GitHub-managed; or **Advanced**, a workflow in the
    repository), the language, the last *successful* scan, and the cause:
    analyses failing (a run that errors still uploads, but its results do not
    count as a scan), default setup switched off, a workflow removed or
    disabled, an advanced workflow
    **superseded** by default setup (GitHub rejects advanced CodeQL uploads
    while default setup is on), or a configuration **superseded within its
    workflow**: the workflow file still runs, but a change to its job id or
    language matrix moved the language to another category, which a current
    configuration from that same file now scans. An *orphaned* configuration
    will never scan again; delete it from the tool status page once the live
    setup covers its language.
  - **Language Coverage** lists repositories where GitHub detects a
    CodeQL-supported language that no current configuration scans — typically
    an advanced workflow whose language matrix omits one the repository
    contains, such as `actions` for its own workflows. On default setup GitHub
    reports only the languages it is set to scan, so a detected language
    deliberately left out of default setup is not visible to this check.

  Both consider only repositories where CodeQL has run at least once; the rest
  already appear in the Results/Findings not-enabled list. Finding a stale
  configuration means reading each repository's whole CodeQL analysis history,
  since GitHub cannot filter it by configuration.
- **Dependabot** — three tables: repositories with vulnerability **alerts not
  enabled**, repositories with **security updates not enabled**, and ecosystems
  with no update `cooldown` configured (mandatory; any value passes).
- **Releases / Tagging** — repositories overdue a release or tag, ranked by
  release/tag staleness (repository age never affects ordering; a repository
  with no release or tag ranks highest). Repositories younger than
  `repo_min_age_days` (default 28; `0` includes all) and those in
  `releases_exclude` are omitted. A repository is flagged only when its newest
  release or tag is older than `release_max_age_days` (default 60; `0` flags
  every eligible repository), so a repository released or tagged within that
  window counts as recently maintained and drops out of the table.
- **Private Vulnerability Reporting** — repositories where GitHub's private
  vulnerability reporting feature is **not enabled**, so security researchers
  cannot privately disclose vulnerabilities. Probed per repository (GitHub
  exposes no org-wide or GraphQL equivalent) and, like every other category,
  always collected; hide it with the `private_vulnerability_reporting` render
  toggle.
- **Auto-merge** — repositories where the **Allow auto-merge** setting is off,
  so a pull request cannot be queued to merge itself once its requirements are
  met. The setting only offers the option: an auto-merging pull request still
  waits for the required checks, reviews and branch protections the repository
  already enforces, so enabling it relaxes nothing. What it removes is the
  interval between a change becoming mergeable and somebody noticing — the
  window a reviewed dependency update sits in while the vulnerability it fixes
  stays unpatched. Read from the batched GraphQL prefetch, so it costs no extra
  request; hide it with the `auto_merge` render toggle.
- **Dependabot: Malware Findings** — one row per open Dependabot alert whose
  advisory GitHub classifies as
  [malware](https://docs.github.com/en/code-security/concepts/supply-chain-security/malware-alerts)
  rather than a vulnerability: a dependency to remove, not upgrade. Each row
  names the package (linked to the alert), its ecosystem and manifest, the
  severity and the alert's age, most severe and then oldest first. The alerts
  come from the organisation-wide Dependabot sweep the alerts signal already
  makes, so the table costs no extra request. The footer counts repositories:
  a repository with Dependabot alerts off, or whose state could not be read,
  cannot raise one and counts as **Alerts off or unreadable**, never as
  **No findings**. When the sweep is incomplete, the malware it did return is
  still listed and fails its repository; only the repositories with none in
  hand are unknown. GitHub's API does not expose whether the malware alerts
  feature itself is switched on, neither per repository nor in a code-security
  configuration, so a repository without findings has no malicious package
  reported, which does not confirm coverage: the feature may be off. The
  footer says so on every surface, and `remediate` cannot enable it. To switch
  it on for every repository now, create or edit a custom security
  configuration in the organisation's settings with *Dependabot → Malware
  alerts: Enabled* and apply it to all repositories. The report cannot verify
  the result. See [ADR-0008](docs/adr/0008-dependabot-malware-alerts.md); hide
  the table with the `malware_findings` render toggle.
- **Code Quality** — repositories where
  [GitHub Code Quality](https://docs.github.com/en/code-security/concepts/code-quality/code-quality)
  is **Disabled**, or **Partial**: configured, but without a language the
  repository holds. Code Quality analyses six language families, so each
  repository is first classified from its GitHub Linguist languages, read
  from the batched GraphQL prefetch: Python (`python`), Go (`go`), Java and
  Kotlin (`java-kotlin`), JavaScript and TypeScript
  (`javascript-typescript`), Ruby (`ruby`) and C# (`csharp`). A repository
  with none of them, such as one holding only shell scripts and workflow
  files, is **Not applicable**: counted on a line of its own and never
  reported as off. Only applicable repositories have their setup read, with
  `GET /repos/{owner}/{repo}/code-quality/setup`; one whose setup or languages
  cannot be read, or that holds more than the twenty languages the prefetch
  reads, is counted as **Unreadable**, never as Disabled. The
  **Missing** column names the languages each listed repository still needs,
  and a footer line on every surface, the terminal included, gives the
  enabled count out of the applicable count per language, such as
  `python 30/32 · go 5/5 · javascript-typescript 10/12`. See
  [ADR-0006](docs/adr/0006-github-code-quality.md); hide it with the
  `code_quality` render toggle, or leave test repositories out of it alone
  with its `exclude_tests` patterns (see [Per-category exclusions](#per-category-exclusions)).
- **Workflow Failures** — repositories whose GitHub Actions workflows failed
  in the window, ranked by fail rate, then failed runs. The motivating case is the bulk
  Dependabot merge whose integration tests need credentials, so they run
  only once merged and never fail on the pull request; the table exists to
  show which workflows fail, how often, and (in the detail table) whether a
  pull request could have caught them. Each row gives **Failed** (runs that
  concluded `failure`, `startup_failure`, `timed_out` or `action_required`),
  **Runs** (every concluded run of every workflow in the repository),
  **Fail %** (failed over failed *plus passed*, so skips never dilute it;
  on the terminal, red above `workflow_runs.fail_rate_error_threshold`, 5%
  by default, and yellow for any lower non-zero rate),
  **Skipped** (skipped, cancelled, neutral and stale runs — a cancelled run
  reached no verdict, and a bulk-merge round cancels hundreds of superseded
  ones), **Retried** (runs that passed on a later attempt, a direct sign of
  flakiness), **Workflows** (how many distinct workflows failed) and **Worst
  workflow** (the one with the most failures, linked to its run history).
  A display threshold, `workflow_runs.fail_rate_display_threshold`, can
  hide the rows failing at or below a given rate; they still count in the
  footer.
  Slack draws the same fixed-width table narrowed to **Repository**,
  **Failed**, **Runs** and **Fail %**, with its totals row and footer; the
  other columns stay on the terminal, GitHub Pages and `report.json`.
  GitHub-managed workflows with no file in the repository to fix (Dependabot
  updates, default-setup CodeQL, Copilot review) are left out unless
  `workflow_runs.include_dynamic` is set. There is one table per time
  window: seven days on the terminal and in Slack, and 7, 30 and 90 days on
  GitHub Pages, where the later windows nest beneath the first. A repository
  whose run listing could not be read this run (a token without Actions
  read, a `5xx`) counts as **Unreadable**, never as failure-free, and a
  footer note says when a window reaches further back than the stored
  history does. The run history behind the table lives in a per-user
  **run store**, so the first report against an organisation backfills the
  longest window once and every later one asks GitHub only for what is new
  — an unchanged repository costs a single conditional request that GitHub
  answers `304` and does not charge. See
  [Workflow run windows and store](#workflow-run-windows-and-store) and
  [ADR-0007](docs/adr/0007-workflow-failures.md); hide it with the
  `workflow_failures` render toggle. A per-workflow **detail** table
  (`workflow_failures_detail`: workflow, file, failing job linked to its
  newest log, pattern *persistent*/*intermittent*/*insufficient*, failing
  triggers, and a **Reading** of *post-merge only*, *no PR runs*,
  *everywhere* or *other*) is collected on every run but rendered nowhere
  until `categories.workflow_failures_detail.enabled: true`; it stays off
  Slack even then, being too wide for a chat digest, and is absent from
  `report.json` while disabled.

The four enablement categories count the repositories with and without the
feature (plus any whose state could not be read), and by default name whichever
known list is shorter — see
[Enabled or disabled repository lists](#enabled-or-disabled-repository-lists).

## Operating modes

| Mode | Token | Scope | Output |
| ---- | ----- | ----- | ------ |
| `org` | fine-grained PAT per org, or one classic PAT for several | one or more organisations | GitHub Pages + Slack + terminal |
| `repo` | `GITHUB_TOKEN` | the current repository only | job summary + outputs + optional PR gate |

`scope: auto` resolves to org mode when configuration is supplied, otherwise
repo mode for the detected repository. The ephemeral `GITHUB_TOKEN` cannot read
org-wide security data, so org mode requires a PAT — see
[Token permissions](#token-permissions) for the exact scopes.

## Token permissions

Repo mode runs on the workflow's ephemeral `GITHUB_TOKEN`, with the job
permissions in [Repo mode: the job token](#repo-mode-the-job-token). Org mode
needs a Personal Access Token: a fine-grained PAT per organisation, or one
classic PAT for every organisation the report covers (see the two options
below). The `remediate` subcommand needs write access on top of most of the
report's reads, and one token for its whole run; see
[The `remediate` subcommand](#the-remediate-subcommand).

Almost all required access is **read-only**. The tool degrades any read it is
not permitted to make to an "unknown" status rather than reporting a repository
as clean, so an under-scoped token surfaces as unknowns in the report instead of
silently wrong results — start minimal and widen if you see unknowns.

Before collecting anything, org-mode `report` checks every organisation's own
`token_env` token: each must be set, each distinct token's rate limit must not
be spent, and each organisation's repository listing must be readable, or the
run stops with the codes in [Exit codes](#exit-codes). `remediate` ignores the
per-organisation `token_env` values and checks only its one `--token-env`
token (default `GITHUB_TOKEN`): its rate limit, and its read of every
organisation's listing. For a classic PAT the same check warns about a missing
scope from the table below and about a token that expires within seven days.
The rate-limit, scope and expiry checks are best effort: when `GET /rate_limit`
times out, fails to connect, answers anything but `200`, `401` or a refusal
for a spent rate limit, or sends a body the tool cannot read, they are skipped for that token (logged at DEBUG)
and the run goes on to the listing checks. A passing pre-flight therefore does
not prove that every token's budget was checked.

The **one** exception is organisation-ruleset coverage. GitHub gates the
org-rulesets endpoint behind an org-admin permission (classic `admin:org` scope,
or fine-grained Administration **write**), even though the tool only reads it.
That coverage is **optional**: it detects tools enforced through an org ruleset
(for example a required-workflow or code-scanning ruleset). Without it that one
signal is skipped and every other part of the report is unaffected, so the
minimal tokens below omit it. Grant the org-admin permission only if you want
ruleset-based tool coverage.

GitHub Code Quality is gated the same way: a fine-grained token needs
repository Administration **write** to read a repository's Code Quality setup,
even though the report only reads it. Without it every repository Code Quality
applies to is reported as **Unreadable** in that one category; a classic PAT's
`repo` scope already covers the read.

A token without the org-admin permission gets a `404` from the endpoint, which the tool
reports at **INFO** — so it is invisible unless you pass `--verbose`:

```text
org rulesets not readable for <org> (status 404); expected unless the token
carries the optional org-admin permission ...
```

That line is informational, not a defect. Tools are still detected from the
code-scanning analyses they upload, so the report is identical unless a
repository is covered *solely* by a required-workflow ruleset whose workflow has
never run. A genuinely unexpected failure to read the rulesets (for example a
`5xx`) is still logged as a warning.

Org mode also depends on the account behind the token. It reads each
organisation's code-scanning, Dependabot and secret-scanning alerts through
GitHub's organisation-wide alert endpoints, which GitHub serves only to an
organisation owner or security manager (for secret scanning, an owner,
administrator or security manager), whatever scopes or permissions the token
carries. This holds for both PAT types, and is separate from the optional
`admin:org` scope. A token from any other account has those reads refused.
Most affected signals then read as unknown, but not all: a repository with
an external Scorecard score is classified from that score alone, so a perfect
score reads clean even though no code-scanning alert was read. Check the
account's role rather than relying on unknown counts to expose it.

### Repo mode: the job token

Repo mode reads one repository. Its only organisation-level request is the
best-effort check of the secret-scanning pattern names against GitHub's
inventory (see
[Secret scanning covers three pattern categories](#secret-scanning-covers-three-pattern-categories)),
made before the secret-scanning reads. The job token cannot make it, nor can a
token without the organisation access that section names, or any token when
the repository belongs to a user account. The check is then skipped without
comment and the generic pattern names are used unverified, so a pattern GitHub
renames would go unnoticed. The job's `GITHUB_TOKEN` covers the other reads
once the job grants the map below, with two exceptions described after it: it
cannot read secret-scanning alerts, and whether it can make the Dependabot
enablement read is untested:

```yaml
permissions:
  actions: read               # workflow run history (Workflow Failures tables)
  security-events: read       # code-scanning analyses and alerts
  vulnerability-alerts: read  # Dependabot alerts
```

A `permissions` map sets every permission it leaves out to `none`. The action
itself needs no more than the map above: the repository and its effective
branch rules need only the metadata access every job token carries. A job that
also runs `actions/checkout` with this token on a private repository must add
`contents: read`.

Repo mode finds its repository from the action's `repo` input or, when that is
empty, from the `upstream` then `origin` git remote of the job's workspace; it
does not read `GITHUB_REPOSITORY`. A job without a checkout has no remote, so
it stops before reading anything unless it sets
`repo: "${{ github.repository }}"`. With `repo` set, the job needs no checkout
and no `contents` permission.

`vulnerability-alerts: read` is the permission GitHub requires before the job
token can read Dependabot alerts. It does not by itself make the Dependabot
signal readable: repo mode reads the alerts only after a GraphQL read
(`hasVulnerabilityAlertsEnabled`) reports Dependabot alerts on, and whether
the job token can make that read has not been tested. Where it cannot, the
Dependabot signal reads as unknown when the response carries no repository,
but as **disabled** when it carries the repository without that field's value
(see the Dependabot bullet below). A disabled signal never fails the gate; an
unknown one fails it only with `fail_on_unknown` on.

No job permission covers secret-scanning alerts: GitHub serves them only to a
GitHub App or a personal access token, and `security-events` covers code
scanning. With the job token, secret scanning therefore never gates a pull
request on leaked secrets; it reads as unknown or disabled. An unknown reading
fails the gate under `fail_on_unknown`, so leave that input off for a job that
runs with the job token. To gate on leaked secrets, pass a token that can read
them through the action's `token` input, and grant it the repository
permissions for every signal repo mode reads (see the
[fine-grained table](#single-organisation--fine-grained-pat)). GitHub also
requires the account behind a personal access token to be an administrator
of the repository or of its organisation; otherwise the read is refused
whatever the token's permissions.

Leaked secrets count as **high** findings, so they fail the gate at
`fail_threshold` `any`, `low`, `medium` or `high`, but not at `critical` or
the default `none`.

On a `pull_request` run from a fork, GitHub withholds repository secrets by
default, so a token passed from `secrets` is empty and the action falls back
to the job token: secret scanning then does not gate that run on leaked
secrets, and the job can pass unless `fail_on_unknown` is on and the read
comes back unknown. A workflow that must not pass without the token should
fail in an earlier step when the secret is empty. Do not switch to
`pull_request_target` to obtain the secret: a job that then checks out the
pull request's code exposes the token to it. For the same reason, do not
enable a private or internal repository's **Send secrets to workflows from
pull requests** setting where untrusted contributors can open fork pull
requests: with it on, the token is passed to workflow code the fork controls
instead of falling back to the job token.

Repo mode reads the repository's code-scanning, secret-scanning and Dependabot
alerts. A read the token cannot make does not always surface as unknown. A
`200` whose body is not valid JSON, or whose top-level JSON type is not the
one the read expects (an array or an object), counts as a failed read. The
client checks no deeper: a well-formed body with missing fields is read as
it stands, so an analyses page of `[{}]` names no tool, and the tools then
read as not enabled rather than unknown.

- CodeQL, zizmor and aislop: when the analyses read fails with anything but
  `404`, or the filtered probe for a tool missing from the newest 100
  analyses answers with invalid JSON or a non-array body, each is unknown,
  except one a ruleset enforces, whose alert read is then skipped so that it
  reads as clean. A `404` reads as code scanning **disabled**, and a tool missing from
  the analyses reads **not enabled**, unless its filtered probe fails with an
  HTTP error, which leaves it **unknown** as well.
  Neither applies to a tool a ruleset enforces: it counts as enabled, and
  after a `404` its alert read is skipped, so it reads as clean rather than
  disabled. For a tool detected in the analyses or enforced by a ruleset,
  an alert at or above the category's cutoff makes the repository an
  offender even when the alert read did not finish; otherwise an unfinished
  alert read is **unknown**, never clean. A tool left undetected reads **not
  enabled**, or **unknown** when its probe failed, whatever alerts were
  collected, so its alerts do not fail the gate.
- Scorecard prefers its external score from scorecard.dev, read without the
  token, so it can be classified, clean included, while the analyses are
  unreadable. Without that score it falls back to its code-scanning alerts
  only when Scorecard is detected in the analyses, under the same rule for an
  unfinished alert read; a ruleset does not stand in for detection here, and
  an undetected Scorecard's alerts do not fail the gate.
- Secret scanning makes two reads (see
  [Secret scanning covers three pattern categories](#secret-scanning-covers-three-pattern-categories)).
  An alert from either makes the repository an offender. Otherwise it reads
  as **disabled** only when neither read succeeded and the unfiltered one
  returned `404`, the answer GitHub gives when secret scanning is off. It is
  unknown when neither succeeded for another reason, a `403` included, and
  when one read succeeded but the other failed.
- Dependabot alerts are unknown when the enablement read returns no
  repository: a failed request, a malformed body, or an error on the
  repository itself. A response that returns the repository with
  `hasVulnerabilityAlertsEnabled` null or missing, as a partial response with
  an error on that field can, reads as Dependabot alerts **disabled**: the
  alerts are not read, so the signal adds no unknown count and cannot fail the
  gate. An alert at or above the category's cutoff (`medium` by default)
  makes the repository an offender even when the alert read did not finish;
  otherwise an unfinished alert read is **unknown**, never clean.

Repo mode classifies every category against its default cutoff (see
[Pass/fail severity cutoff](#passfail-severity-cutoff)) and ignores
`report.categories.<key>.fail_severity`. CodeQL, Scorecard findings and
Dependabot use `medium`, aislop `low` and zizmor `informational`, so a
repository whose only CodeQL alerts are `low` reads clean. The gate still
weighs those alerts: they fail it at `fail_threshold` `any` or `low`.

Classification and the gate are separate, and the gate judges findings rather
than offenders. A severity threshold fails the job when any signal holds an
open finding at or above it, whatever the signal's state: a clean signal with
findings under its category's cutoff, or an unknown one with the alerts it
read before the read failed. `fail_threshold: any` fails the job on every
offender, a sub-10 Scorecard score with no findings included, and on any open
finding of any severity; `none` never fails on findings. With the default
cutoffs only `low` and `any` reach findings that are not already offenders.

A signal that could not be read fails the gate only with `fail_on_unknown`
(`--fail-on-unknown`) on; it does so at any `fail_threshold`, `none`
included. The flag covers the signals the gate reads (CodeQL, Scorecard,
zizmor, aislop, fuzz, Dependabot alerts and secret scanning): a disabled or
not-applicable signal never fails it, nor does the unknown count of a table
such as Workflow Failures. Without the flag a token missing a permission can
pass the gate: check each category's footer for its `❓` unknown count. A
failed gate prints one line per cause: the signals holding findings at or
above the threshold, and each unreadable signal with the reason it could not
be read.

> The flag and input are recent additions. The action passes the flag only
> when the input is `"true"`, so leaving it off cannot break a run. By default
> the action runs its own source, which supports the flag; but a release named
> in `tool_version` that predates the flag rejects it with `No such option`.
> With `tool_version` set, turn the input on only once that release supports
> it.

Repo mode reads no issues, pull requests or organisation membership, so it
needs no permission for them.

### Single organisation — fine-grained PAT

A fine-grained PAT is bound to one resource owner, so it works for a report
covering a **single** organisation. Create it with **Resource owner** set to the
organisation and **Repository access** set to *All repositories*, then grant:

**Repository permissions** (Read-only unless noted):

| Permission | Used for |
| ---------- | -------- |
| Metadata | Mandatory baseline; listing organisation repositories |
| Contents | `.github/dependabot.yml`, latest release, and tag dates |
| Dependabot alerts | Open Dependabot vulnerability alerts |
| Code scanning alerts | CodeQL / Scorecard / zizmor / aislop / fuzz findings |
| Secret scanning alerts | Open secret-scanning alerts, across every GitHub pattern category |
| Issues | Open issues and their labels (GitHub Issues table) |
| Pull requests | Open pull requests, their reviews and review requests (Pull Requests tables) |
| Administration | Dependabot enablement + security-updates status, and effective branch rules. *Optional* **write** reads the Code Quality setup, which GitHub gates behind write |
| Actions | Workflow state behind a stale CodeQL configuration, and the workflow run history behind the Workflow Failures tables (the run listing, single-run re-reads, and the GraphQL read of a failed run's check suite) |

**Organization permissions:**

| Permission | Access | Used for |
| ---------- | ------ | -------- |
| Members | Read | Organisation membership behind the `Ext` columns of the GitHub Issues and Pull Requests tables. Without it `Ext` is a lower bound and the terminal report prints a warning (see [Inside or outside the organisation](#inside-or-outside-the-organisation)) |
| Administration | Read (write for rulesets) | *Optional*. **Read** keeps the token read-only and unlocks GitHub's secret-scanning pattern inventory (see below). **Write** additionally unlocks organisation rulesets (detecting tools enforced through an org ruleset), which GitHub gates behind Administration write. Omit the permission entirely to skip both; everything else is unaffected. |

> Every permission in both tables is read-only, except the two optional
> Administration **write** grants: organisation rulesets and the Code Quality
> setup read. A fine-grained token cannot span organisations, but a report
> resolves each organisation's own `token_env`, so a multi-organisation report
> can give each organisation its own fine-grained PAT. Set each organisation's
> `token_env` to a distinct custom variable, not `GITHUB_TOKEN`, and export
> each PAT under it (in the action, through the step's `env`). Leave the
> `token_env` input and `--token-env` unset, since either overrides every
> organisation's. Org mode in the action still requires a non-empty `token`
> input, so pass one of those PATs there too. With the `token_env` input unset,
> the action exports `token` as `GITHUB_TOKEN`, replacing any `GITHUB_TOKEN`
> the step sets; an organisation without its own `token_env` reads that one.
> Otherwise use one classic PAT (below). `remediate` runs on a single token
> (see [The `remediate` subcommand](#the-remediate-subcommand)).

### Multiple organisations — classic PAT

A classic PAT is authorised across every organisation its creator can access
(subject to SSO authorisation), so a single token can report on **multiple**
organisations. Grant these scopes:

| Scope | Used for |
| ----- | -------- |
| `repo` | Repository data, including private repositories; open issues and pull requests (GitHub Issues and Pull Requests tables); and the workflow run history behind the Workflow Failures tables |
| `security_events` | Code scanning, secret scanning, and Dependabot alerts (org-bulk and per-repo) |
| `read:org` | Listing organisation repositories, organisation membership behind the `Ext` columns, and GitHub's secret-scanning pattern inventory (see below) |
| `admin:org` | *Optional* — reading organisation rulesets for ruleset-based tool coverage. GitHub gates `GET /orgs/{org}/rulesets` behind the full `admin:org` scope; `read:org` and `write:org` return 404. Omit it to skip that one signal; everything else is unaffected. |

> For organisations that enforce SSO, the PAT must be **SSO-authorised** for
> each target organisation, or the org-level endpoints return `403`: the
> repository listing then stops the run with exit code `5`, rather than being
> reported as unknown. Store the token as a secret (e.g. `LFRELENG_ACTIONS_REPORT_PAT`) and
> reference it by env-var name via `token_env`; never embed it in the config.

### Secret scanning covers three pattern categories

GitHub's alerts API returns only its *default* provider patterns unless
`secret_type` names something else, so two whole categories — the **generic**
patterns (private keys, database connection strings, HTTP authentication
headers) and the **AI-detected** ones (passwords) — are omitted from an
ordinary sweep, and the endpoint answers `200 []` rather than an error. The
report therefore sweeps twice, once unfiltered and once naming the patterns
GitHub leaves out, and merges the results.

If either half fails, the repository is reported as **unknown** rather than as
the surviving half's answer — a partial sweep can never stand in for a clean
bill of health. Alerts the successful half did find are still reported, and a
repository with any of them is an **offender** rather than unknown: an
incomplete read can conceal a secret, never invent one, so positive evidence is
acted on whatever else failed.

Where the token can read
`GET /orgs/{org}/secret-scanning/pattern-configurations`, the generic pattern
names are checked against GitHub's own inventory, so a pattern GitHub renames
surfaces as a warning instead of as a silently clean report. A classic PAT gets
this from the `read:org` scope it already needs; a fine-grained token needs the
optional organisation `Administration` permission (read). Where the token
cannot read it, the check is skipped without comment and the sweep proceeds
unchanged. The AI-detected patterns are absent from that inventory and so go
unverified.

### The `remediate` subcommand

[`remediate`](#remediation) runs the report's own collection before it writes,
so its token needs the report's reads, plus write access. It skips building
the GitHub Issues, Pull Requests and Assigned to Me tables and the Workflow
Failures tables, because no remediation acts on them, and with them the
membership and workflow-run reads behind them. The shared per-repository read
still asks for open issues and pull requests. Unlike the report, which reads
each organisation's own `token_env`, `remediate` drives the run across every
configured organisation with the one token in `--token-env` (default
`GITHUB_TOKEN`), so a run covering more than one organisation needs a classic
PAT. Admin access to each repository it changes is sufficient for every
category, though not always required: GitHub's reference for updating a
repository also lets an organisation owner or security manager change
`security_and_analysis`, the `secret_scanning` write. The organisation owner
or security manager role (see [Token permissions](#token-permissions)) is
needed only for the organisation-wide alert reads, which feed the report's
alert counts. No category chooses its targets from them: each reads the
repository's own code-scanning analyses, secret scanning state, shared
GraphQL read or settings. Without the role those alert reads are refused and
their counts read as unknown, but each category still finds its targets among
the repositories the run lists.

That listing holds only the repositories both the account and the token can
see. GitHub leaves a private repository either one cannot access out of a
successful listing, with no error, so an unrestricted run can finish cleanly
having missed it. When you know which repositories a run should change, name
them with `--repos owner/name`: a name that matches no listed repository
stops the run (see [Remediation](#remediation)).

**Classic PAT:** `repo`, `security_events` and `read:org`. `repo` also covers
every write, provided the token's account holds the access described above.
`admin:org` stays optional, exactly as for the report, except as
the `codeql` caveat below describes.

The pre-flight checks a classic PAT's scopes against these writes: an
`--apply` whose token holds neither `repo` nor `public_repo` stops with exit
code `2` before anything is collected, naming the token and the missing scope,
and one holding `public_repo` alone warns that private repositories cannot be
changed. `codeql_stale_configurations` deletes code scanning analyses, which
`security_events` also permits, but its workflow re-enables need `repo` or
`public_repo`, so with that scope alone the category can still write and the
warning names its re-enables. An apply stops only when no selected category
can write, and otherwise warns naming the categories that cannot. A
fine-grained PAT or App token reports no scopes, so this check skips it.

**Fine-grained PAT, reads:** the repository permissions Metadata, Contents,
Dependabot alerts, Code scanning alerts, Secret scanning alerts, Issues,
Administration and Actions from the report's table. Keep Issues: a failed issue
read fails the repository's whole shared GraphQL read, which also carries
Dependabot alerts enablement, the auto-merge setting, the languages Code
Quality depends on, and the branch head the stale-CodeQL check measures
against. Those categories then read as unknown for that repository and get no
write, while CodeQL, secret scanning, security updates and private
vulnerability reporting, read separately, can still be written. Actions read covers the workflow state behind a stale
CodeQL configuration. Pull requests and the organisation Members permission
may be left out: a failed pull-request read affects only the pull-request data,
which `remediate` does not use, and it makes no membership read. The
organisation Administration permission stays optional, as for the report,
except as the `codeql` caveat below describes.

**Caveat for `codeql`:** a repository reads as CodeQL enabled only when it
has a CodeQL analysis, or when a required workflow that `ruleset_workflows`
maps to `codeql` covers it. The analysis check reads analyses on every branch,
not only the default branch, so a repository whose only CodeQL analysis came
from a feature branch reads as enabled and is not a target, though its default
branch has none. The check reads the newest 100 analyses, and when CodeQL is
not among them, a probe filtered to CodeQL; if that probe fails, CodeQL reads
as unknown for the run, so the repository is not a target whether or not it
has older CodeQL analyses. Any other CodeQL pipeline that has
not yet uploaded an analysis leaves the repository a `codeql` target: a
repository-local workflow, a required workflow the mapping does not name, one
whose ruleset the token cannot read, or an external pipeline that uploads with
the CodeQL CLI or the REST API. Enabling default setup there makes GitHub
reject the CodeQL uploads that pipeline later makes. Ruleset-read access
(classic `admin:org`, or fine-grained organisation Administration write)
closes only the unreadable-ruleset case, and only in part: ruleset coverage
is recognised for a ruleset that targets repositories by name, not for one
that targets them by repository ID or custom property. So whatever the token,
check every `codeql` target in the dry run against the repository's existing
CodeQL workflows and any external CodeQL pipeline before passing `--apply`.
The dry run names at most `report.top_n_cli` targets per category (default:
`report.top_n`, else 10) and counts the rest, and `remediate` has no flag to
change it. Each organisation takes the value from
its own `report` block, which inherits the global one, so to list every target
set `top_n_cli` to `0` in the global `report` block and remove or zero any
organisation's own `top_n_cli`; `--apply` acts on the targets the preview
counts but does not name. `--apply` does not replay the preview either: it
collects again and acts on the targets it finds then, so a repository created,
or newly reading as a `codeql` target, after the preview is changed without
having been checked. Apply `codeql` only to the repositories you checked, with
`--category codeql --repos owner/name,...`, and preview again first if their
state may have changed.

**Fine-grained PAT, writes:** each category writes through the endpoints below,
so a run limited with `--category` needs only the access those take:

| `--category` | Write | Fine-grained permission |
| ------------ | ----- | ----------------------- |
| `codeql` | `PATCH /repos/{owner}/{repo}/code-scanning/default-setup` | Not yet confirmed |
| `secret_scanning` | `PATCH /repos/{owner}/{repo}` (`security_and_analysis`) | Not yet confirmed |
| `dependabot_alerts_enabled` | `PUT /repos/{owner}/{repo}/vulnerability-alerts` | Not yet confirmed |
| `dependabot_updates_enabled` | `PUT .../vulnerability-alerts`, then `PUT .../automated-security-fixes` | Not yet confirmed |
| `private_vulnerability_reporting` | `PUT /repos/{owner}/{repo}/private-vulnerability-reporting` | Not yet confirmed |
| `auto_merge` | `PATCH /repos/{owner}/{repo}` (`allow_auto_merge`) | Not yet confirmed |
| `code_quality` | `PATCH /repos/{owner}/{repo}/code-quality/setup` | Administration: write |
| `codeql_stale_configurations` | `DELETE /repos/{owner}/{repo}/code-scanning/analyses/{id}`, and `PUT /repos/{owner}/{repo}/actions/workflows/{file}/enable` | Not yet confirmed |

Where the table says *Not yet confirmed*, this README does not yet name the
fine-grained permission GitHub requires; use a classic PAT for that category.
A write the token may not make fails for that repository and category only,
and the run lists it with GitHub's status code.

## Usage

### Org mode (scheduled report)

```yaml
- name: "Security report"
  id: report
  uses: lfreleng-actions/github-security-report-action@a5ad54423029f7b4923e50625c85a7dace1fd0b4  # v0.25.0
  with:
    scope: "org"
    config: "${{ secrets.GSR_CONFIG || vars.GSR_CONFIG }}"
    token: "${{ secrets.LFRELENG_ACTIONS_REPORT_PAT }}"
    # Exports the token under this name, and overrides the per-org
    # "token_env" in the config (below) so the two cannot drift apart.
    token_env: "LFRELENG_ACTIONS_REPORT_PAT"
    output_dir: "site"
    pages_url: "https://lfreleng-actions.github.io/github-security-report-action/"
```

A ready-to-use scheduled workflow lives in
[`.github/workflows/reporting.yaml`](.github/workflows/reporting.yaml): it runs
daily at 09:00 UTC, publishes to GitHub Pages every day, and posts a Slack
digest only on the configured `report_day` (default Tuesday).

### Repo mode (PR gate)

```yaml
- name: "Security report"
  uses: lfreleng-actions/github-security-report-action@a5ad54423029f7b4923e50625c85a7dace1fd0b4  # v0.25.0
  with:
    scope: "repo"
    repo: "${{ github.repository }}"  # lets the job run without a checkout
    token: "${{ github.token }}"
    fail_threshold: "high"  # fail the job on any open high/critical finding
  # requires: permissions:
  #   { actions: read, security-events: read, vulnerability-alerts: read }
  # (see "Repo mode: the job token" under Token permissions)
```

Repo mode renders one repository to the terminal and the job summary. It
honours `top_n`, `top_n_report`, `top_n_cli`, `hide`, and the `report` block of
a supplied `config` (including every `report.categories.*` toggle). The inputs
that only shape an organisation-wide run — `output_dir`, `pages_url`,
`slack_channel`, `force_notify`, `top_n_slack`, and the Releases/Tagging levers
— are **rejected** with exit code 2 rather than accepted and discarded, so a
misconfigured workflow says so instead of quietly producing a report that
ignores them.
`fail_on_unknown` is refused the same way in org mode, which has no gate for
it to act on.

### Runtime isolation

The action installs its own uv-managed Python and runs the tool from an
action-owned virtual environment with `python -I`, so interpreter settings an
earlier step of the caller's job exports (`UV_PYTHON`, `VIRTUAL_ENV`,
`CONDA_PREFIX`, `PYTHONPATH` and similar) cannot choose what runs.

The action trusts the caller's `PATH`. The runner resolves `bash` for every
`shell: bash` step on it, and setup-uv runs helpers such as `tar` from it, so
no composite action can defend against a caller that has put a directory from
its checkout on `PATH`.

## Configuration

Configuration is JSON, supplied as a plain `vars.` entry or base64-encoded in a
`secrets.` entry (base64 only to stop JSON braces tripping GitHub's log
redaction — it is encoding, not encryption). Tokens are referenced by
environment-variable name, never embedded. `github-security-report config keys`
lists every key with its type, default and description, and
`github-security-report config check` validates a configuration before a run
(see [Checking a configuration](#checking-a-configuration)).

```json
{
  "slack": { "channel": "releng-scm", "report_day": "tuesday" },
  "report": {
    "top_n": 10,
    "top_n_report": 10,
    "top_n_cli": 10,
    "top_n_slack": 10,
    "include_archived": false,
    "include_test": false,
    "repo_min_age_days": 28,
    "release_max_age_days": 60,
    "codeql_stale_days": 30,
    "issue_age_warn_days": 30,
    "issue_age_error_days": 60,
    "graph_batch": 10,
    "fuzz_languages": ["Python", "Go"],
    "concurrency": 9,
    "workflow_runs": {
      "windows": { "cli": [7], "report": [7, 30, 90], "slack": [7] }
    },
    "order": { "style": "auto" }
  },
  "organizations": [
    {
      "name": "lfreleng-actions",
      "token_env": "LFRELENG_ACTIONS_REPORT_PAT",
      "exclude": ["actions-template"],
      "releases_exclude": ["internal-only-repo"]
    }
  ]
}
```

`report_day` accepts a single weekday, a list of weekdays, `"never"`, or
`"always"`.

`top_n` controls how many offenders are shown per signal. It is the shared
default for all three outputs; set any of `top_n_report` (GitHub Pages),
`top_n_cli` (terminal), or `top_n_slack` (Slack digest) to override an
individual output. Set a value to `0` to remove the limit entirely and show
every offender. Each can also be set at the CLI with `--top-n`,
`--top-n-report`, `--top-n-cli`, and `--top-n-slack`.

`report.codeql_stale_days` (default `30`, minimum `1`) is the CodeQL
stale-configuration threshold: a configuration is stale once its last scan
trails the default branch's newest commit by more than that many days. It is
measured against the branch head rather than the clock, so a repository nobody
has pushed to is not flagged just for being quiet. GitHub does not publish the
threshold behind its own "may be out of date" warning; across the
`lfreleng-actions` estate healthy configurations trailed their head by at most
five days and abandoned ones by more than eighty, so the default sits well
clear of both. The same threshold decides which configurations count as current
for Language Coverage.

The Releases / Tagging section has two independent freshness levers:

- `report.repo_min_age_days` (default `28`, `0` = include all) is a grace
  period that omits **brand-new repositories** — those *created* within that
  many days — before a release or tag is expected of them. CLI:
  `--repo-min-age-days`.
- `report.release_max_age_days` (default `60`; `0` = flag everything) is the
  release-staleness threshold: a repository is only flagged when its newest
  release **or** tag is older than that many days (a repository with neither is
  always flagged). Tune it to match your release cadence so actively released
  repositories drop out of the table. CLI: `--release-max-age-days`.

The per-org `releases_exclude` (CLI `--releases-exclude`, repeatable) drops
named repositories from the section entirely. The flag *replaces* the
configured list rather than adding to it, and cannot say which organisation it
means, so it is refused when the run covers more than one — set
`releases_exclude` per organisation in the configuration for that case. The two
age levers above are scalar policy and do apply to every configured
organisation, as `--top-n` does.

> The former `release_min_age_days` key was a misleading name for
> `repo_min_age_days` (it gates *repository* age, not *release* age). It is
> still accepted as a deprecated alias and emits a warning; prefer
> `repo_min_age_days`.

The per-org `exclude` list removes repositories from analysis entirely; they are
reported as **excluded** (distinct from "not enabled"), so an intentional
exclusion is visible rather than silently dropped. Every exclusion list in the
configuration (`exclude`, `releases_exclude` and the
[per-category lists](#per-category-exclusions)) holds name patterns: regular
expressions *searched* against the repository name, case-insensitively, as
GitHub compares names. `^test-` is the prefix it looks like, a plain name
matches itself (and any name containing it), and `^name$` pins one repository
exactly. A pattern that does not compile, or an empty one, is a configuration
error naming the list and the pattern; `--releases-exclude` takes the same
patterns and refuses the same two, exiting 2 before any collection starts.

Every category reports those exclusions beneath its counts, so an
organisation-wide list repeats under each one. `report.excluded_display`
governs that line on every surface, and `report.excluded_names` (default
`true`) whether it names the repositories beneath the count or counts them
alone:

| Value | Excluded line |
| ----- | ------------- |
| `always-show` (default) | Shown under every category |
| `always-hide` | Never shown |
| `conditional-hide` | Shown only for a category whose exclusions differ from the report-wide baseline, and then in full |

The baseline is what a category with no list of its own reports: the
organisation's `exclude` list plus any report-wide `report.exclude` patterns.
Hiding the line changes nothing else: every count is unaffected, and the report
header's repository count already leaves excluded repositories out. So a clean
category reads `All Clean` once no Excluded line qualifies it. With
`conditional-hide` the line survives only beneath a category whose own list
makes it differ (see [Per-category exclusions](#per-category-exclusions)). The
`report.json` artifact always lists the exclusions.

Archived and test repositories are excluded from analysis by default. Opt them
back in with `report.include_archived` / `report.include_test` in the config, or
for a single run with `--include-archived` / `--include-test`.

### Per-category render toggles

Every reporting category can be switched on or off, globally and per output
surface, under `report.categories`. Data is **always** collected; these toggles
govern presentation only. Each category key takes an `enabled` switch (highest
precedence — `false` hides it everywhere) and a lower-precedence `outputs` map
for the four surfaces (`cli`, `slack`, `markdown`, `html`). Everything defaults
to `true`, so an omitted category or key stays fully enabled. A category is
rendered on a surface only when `enabled` **and** that surface's toggle are
both true.

```json
{
  "report": {
    "categories": {
      "zizmor": { "enabled": false },
      "releases": { "outputs": { "cli": false, "slack": false } }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

The example above hides Zizmor on every surface, and keeps Releases / Tagging
out of the terminal and Slack while still publishing it to the Markdown and HTML
Pages output. The valid category keys are: `codeql`,
`codeql_stale_configurations`, `codeql_language_coverage`, `scorecard`,
`zizmor`, `aislop`, `fuzz`, `dependabot_alerts`, `secret_scanning`,
`dependabot_alerts_enabled`, `dependabot_updates_enabled`,
`dependabot_cooldown`, `releases`, `mutable_releases`,
`private_vulnerability_reporting`, `auto_merge`, `malware_findings`,
`code_quality`, `workflow_failures`, `workflow_failures_detail`, `github_issues`,
`github_issues_assigned`, `pull_requests`, `pull_requests_assigned`. Like the
other
`report` settings, `categories` can be set globally and overridden per
organisation (overrides merge key-by-key, so flipping one output leaves the
rest untouched). The
machine-readable `report.json` artifact always contains the complete dataset,
regardless of these toggles.

When several organisations share one Slack channel they render into a single
combined digest, so the per-org Slack toggles are unioned for that channel: a
category appears if **any** contributing org would show it on Slack. An org-level
Slack disable therefore does not suppress a category in a shared-channel digest
unless every org sharing that channel also disables it (this mirrors the
most-generous `top_n` rule applied to the same grouping). The terminal, Markdown
and HTML surfaces are per-org and are not affected by this union.

### Per-category row limits

A category can also set its own `top_n`, capping that one table independently of
every other. Reach for this when one category is worth showing in full while the
rest stay short — set it to `0` for no limit at all:

```json
{
  "report": {
    "top_n": 10,
    "categories": {
      "releases": { "top_n": 0 },
      "codeql": { "top_n": 3 }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Here Releases / Tagging lists every repository, CodeQL shows its worst three, and
every other category keeps the shared limit of 10. A category's `top_n` applies
to all four surfaces at once; combine it with `top_n_report` / `top_n_cli` /
`top_n_slack` to vary the fallback per surface. On the Workflow Failures
tables, `workflow_runs.fail_rate_display_threshold` applies first: the limit,
and its `… and N more` tally, count only the rows the threshold leaves.

The resolution order for one category on one surface, most specific first:

1. `--top-n-report` / `--top-n-cli` / `--top-n-slack` (command line)
2. `--top-n` (command line)
3. `report.categories.<key>.top_n` (config)
4. `report.top_n_report` / `top_n_cli` / `top_n_slack` (config)
5. `report.top_n` (config, default `10`)

Command-line flags deliberately outrank the per-category configuration: a flag is
a decision about a single run, so `--top-n 5` caps every category even where the
config asked for an uncapped one. `0` means "no limit" at every level. In a
shared Slack channel the most generous value any contributing org configured for
that category wins, matching the visibility rule above.

On Slack, `0` is best-effort rather than absolute. Slack imposes hard structural
limits on a message — 50 blocks per post, 3,000 characters per text object (a
section body or a context note) and 150 for a header — and rejects the **whole**
post if any is breached, so an uncapped table would cost the entire digest rather
than merely overflowing. The digest therefore sizes itself to fit: repository
name lists are trimmed first, then table rows, and whatever is left out is
reported by the usual `… and N more` tally so the numbers on screen stay honest.
Counts are never dropped, only names and rows. The other three surfaces have no
Slack-style ceiling, but they still apply their own row limits — only the
`report.json` artifact is unconditionally complete. The digest links to the
GitHub Pages report whenever `pages_url` is set and short enough to render as a
link.

### Enabled or disabled repository lists

The four boolean feature categories — `dependabot_alerts_enabled`,
`dependabot_updates_enabled`, `private_vulnerability_reporting` and `auto_merge`
— sort each repository into one of three buckets: enabled, not enabled, or
**unknown** when the feature's state could not be read. The unknown bucket is
counted but never named, and never treated as either side, so the enabled and
not-enabled counts need not sum to the repositories analysed. Beneath the counts,
one of the two known sides is named; `report.repo_list` chooses which, on every
surface:

| Value | Names |
| ----- | ----- |
| `auto` (default) | Whichever list is shorter |
| `enabled` | The repositories with the feature on |
| `disabled` | The repositories with the feature off |

`auto` keeps a footer short whichever way an organisation leans: a feature
nearly every repository has lists its few holdouts, and one almost none have
lists its few adopters. Two cases resolve towards the actionable side: a tie
names the repositories without the feature, and so does a category where
*nothing* is enabled, since naming an empty list would print nothing where a
reader wants the repositories to fix. Both sides are always counted, whichever is
named.

A category can override the global value:

```json
{
  "report": {
    "repo_list": "auto",
    "categories": {
      "dependabot_alerts_enabled": { "repo_list": "disabled" }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Here Dependabot alerts always name the repositories to fix, and the other three
feature categories name whichever side is shorter. `repo_list` applies only to
those four categories; setting it on any other is a configuration error, since a
table with qualitative columns has no enabled list to name. These categories
render as a name list rather than a one-column table on every surface. The
`report.json` artifact is unaffected.

### Per-category exclusions

Beyond the organisation's `exclude` list, which removes a repository from
analysis altogether, every category can leave repositories out that the
others still report. Two classes of name pattern (see
[Configuration](#configuration)) share one mechanism, differing only in how
the footer reports them:

| Config list | Footer line | Default display |
| ----------- | ----------- | --------------- |
| `exclude` | ⏩ **Excluded**, merged with the organisation's own `exclude` list | Shown, repositories named |
| `exclude_tests` | 🧪 **Test repositories excluded**, a line of its own | Shown, counted but not named |

Both lists exist **report-wide** (`report.exclude`, `report.exclude_tests`,
applying to every category) and **per category**
(`report.categories.<key>.exclude` / `.exclude_tests`), where a category's
list *replaces* the inherited one, as every other `categories` key does; an
organisation's own `report` block replaces it the same way. Unlike the
organisation's list, these repositories are still analysed, so one category can
keep reporting what another leaves out. A repository matching both lists of a
category counts once, as a test repository.

The motivating case is Code Quality, which is billed per committer: an
organisation that reports its test repositories (`include_test`) still has no
reason to pay for scanning them, and wants the section to list only the
repositories worth switching on:

```json
{
  "report": {
    "include_test": true,
    "excluded_display": "conditional-hide",
    "categories": {
      "code_quality": { "exclude_tests": ["^test-"] }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

```text
Code Quality
  ✅ 72 Enabled
  📊 Enabled by language: python 57/57 · go 3/3 · javascript-typescript 25/25
  ➖ 60 Not applicable
  🧪 12 Test repositories excluded
```

The test line governs its own display, symmetric with the general one:

| Key | Values | Default |
| --- | ------ | ------- |
| `report.excluded_display` | `always-show` / `always-hide` / `conditional-hide` | `always-show` |
| `report.excluded_names` | Boolean: list names beneath the count | `true` |
| `report.excluded_tests_display` | `always-show` / `always-hide` / `conditional-hide` | `always-show` |
| `report.excluded_tests_names` | Boolean: list names beneath the count | `false` |

`conditional-hide` compares a category's list with the report-wide baseline of
the same class, so a line survives only beneath a category whose own list
differs: above, only Code Quality shows its test line.

An excluded repository is neither a row nor a count in that category, and
`remediate` never writes to it: `remediate --category code_quality` reports
nothing to remediate for the test repositories above. Naming a repository with
`--repos` opts it in for that run, so `remediate --category code_quality
--repos test-go-project` would enable Code Quality there; the organisation's
own `exclude` list still refuses it. `report.json` carries the baselines under
`excluded` (general) and `excluded_tests`, and each category whose lists make
it differ under `category_excluded` and `category_excluded_tests`, with its
full list. The Workflow Failures detail table covers the same repositories as
its parent and reports the same exclusions; its own lists are not read.

### Per-category row ordering

Each table ships a sensible default ordering — largest backlog first, stalest
release first, and so on. `report.categories.<key>.sort` overrides it with a list
of column names, evaluated left to right:

```json
{
  "report": {
    "categories": {
      "github_issues": { "sort": ["untriaged", "bug", "total", "oldest"] }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

That ranks the Issues table by untriaged count, breaking ties on Bug, then on
total open issues, then on the oldest issue.

- Names match column headers **case-insensitively**, so `untriaged` finds
  `Untriaged` and a custom `issue_labels` column such as `Regression` works with
  no extra configuration. `repository` sorts by repository name.
- **Direction is implicit by type**: numeric columns descend (most first, which
  is also oldest-first for an age column) and text columns ascend.
- A leading **`-` forces descending** and **`+` forces ascending**, so
  `["+total"]` lists the smallest backlogs first.
- A cell with **no value to sort on** — an `Oldest` of `unknown`, say — stays at
  the bottom whichever direction you choose. Missing is not the same as small.
- The repository name is always applied as the final tiebreaker, so rows that
  are equal under every configured term still order deterministically.
- An unrecognised column name is logged and skipped rather than failing the run.
- Omitting `sort` keeps the table's own default ordering. This matters: some
  defaults rank on values that are never displayed as a column — Releases /
  Tagging ranks on *missing* release and tag signals — so they cannot be
  expressed as a column list.

Ordering is resolved once, when the report is built, so every surface and
`report.json` agree. It applies to the generic tables (GitHub Issues, Releases /
Tagging, Mutable Releases, the Dependabot posture tables) **and** to the severity
signal tables (CodeQL, OpenSSF Scorecard, zizmor, AI Slop, Fuzzing, Dependabot
alerts, secret scanning).

The signal tables resolve their terms against a fixed vocabulary rather than a
rendered column list, because their columns vary by surface and by data (Slack
abbreviates the headers and drops `Total`, and `Info` appears only when some
repository carries note-level findings):

| Signal | Accepted sort names |
| ------ | ------------------- |
| OpenSSF Scorecard | `repository`, `score`, `critical`, `high`, `medium`, `low`, `info`, `total` |
| CodeQL, zizmor, AI Slop, Fuzzing, Dependabot alerts | `repository`, `critical`, `high`, `medium`, `low`, `info`, `total` |
| Secret Scanning | `repository`, `open` |

`informational` is accepted for `info`, and `total` for secret scanning's `open`.

A bare `score` sorts **ascending**, because the rule is "worst first" and a lower
Scorecard score is the weaker repository — so `sort: ["score"]` agrees with the
default ranking instead of contradicting it. Every count sorts descending. A
repository with no published score sorts last in either direction: unknown health
is not bad health.

Ranking by remediation volume rather than by score is the common case, since the
score is a health rating and not a count of work:

```json
{
  "report": {
    "categories": {
      "scorecard": { "sort": ["total", "score"] }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Omitting `sort` keeps each signal's default ranking, which is not expressible as
a column list — Scorecard cascades through the worst severity rung any offender
actually carries, so a lone Critical is never buried by a weaker repository with
a lower score.

### Output order

`sort` above orders the rows *within* a table. `report.order` orders the
**sections themselves** — which category a reader meets first.

By default the report sorts its sections into three bands:

| Band | Contains | Why |
| ---- | -------- | --- |
| **Priority** | Secret Scanning, Dependabot: Malware Findings, Dependabot: Security Alerts, CodeQL, Fuzzing, Mutable Releases | Findings worth acting on today |
| **Middle** | Everything else | Neither urgent nor constant |
| **BAU** | OpenSSF Scorecard, GitHub Issues, GitHub Issues: Assigned to Me, Pull Requests, Pull Requests: Assigned to Me | Carry data every run, so none of it is news |

The bands are not fixed slots. **A band member with nothing to report moves
into the middle**: a clean priority category is noise at the top of a page, and
a clean BAU category has stopped being background. Demoted priority categories
sit at the top of the middle band and demoted BAU ones at the bottom, so
whatever survives in each band still bounds the middle from its own side.

"Nothing to report" means no rows and no named repositories — no offenders, and
nobody nagged for having the tool disabled. The bare counts every category
prints regardless (`All Clean`, an unknown tally) do not hold a band position. A
section skipped by [feature gating](#organisation-feature-gating) renders a
notice rather than results, so it demotes too.

The order is resolved **once**, when the report is assembled, and every surface
draws it — the terminal, the Slack digest, the Markdown artifact and the Pages
HTML cannot disagree. `report.json` publishes the resolved sequence as
`section_order`, listing each nested posture table after the signal it renders
beneath, so a machine consumer can reproduce the same layout.

Four styles are available via `report.order.style`:

| Style | Reads | Behaviour |
| ----- | ----- | --------- |
| `auto` (default) | — | The bands above, with the built-in membership. `automatic` is accepted as the same thing |
| `dual` | `priority`, `bau` | The same algorithm over your own band lists. Omit either to keep the built-in one |
| `single` | `sequence` | A strict hierarchy, applied verbatim with **no** demotion. Categories the list omits keep their assembly order behind it |
| `fixed` | — | No reordering at all — the order this tool produced before `report.order` existed |

Two bands of your own:

```json
{
  "report": {
    "order": {
      "style": "dual",
      "priority": ["secret_scanning", "codeql"],
      "bau": ["github_issues", "pull_requests"]
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Or one strict hierarchy, honoured whatever the data says:

```json
{
  "report": {
    "order": {
      "style": "single",
      "sequence": ["secret_scanning", "dependabot_alerts", "codeql"]
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

A list key paired with a style that does not read it is an **error** rather than
a silent no-op: writing a `priority` band and leaving the style at `auto` asks
for a custom band and would otherwise quietly get the built-in one. Listing a
category twice, or in both bands, is rejected for the same reason — a category
holds exactly one position.

An organisation inherits the global `order` block and may override it. Setting
`style` back to `"auto"` restores the built-in bands rather than keeping the
ones a global `dual` block supplied, since the built-in bands are what `auto`
means.

The three Dependabot posture tables (alerts enabled, security updates enabled,
cooldown) are not independently placeable. They render beneath the Dependabot
Alerts signal on every surface and travel with it, since three near-identical
headings adrift in the report would not say which signal they qualified.
Naming one in an ordering list is rejected rather than accepted and ignored.
The later windows of the Workflow Failures tables (30 and 90 days on GitHub
Pages) nest beneath the 7-day table in the same way and share its position.

### GitHub Issues

The `github_issues` category counts each repository's **open issues**, split by
label into columns. It reads from the same batched GraphQL prefetch as the
release and Dependabot data, so it costs no extra requests per repository; the
`Ext` column adds one organisation-membership read per run, shared with the
Pull Requests table.

```text
GitHub Issues
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━┳━━━━━━━━━┳━━━━━━┳━━━━━━━┳━━━━━━━━━━━┳━━━━━━━┳━━━━━┳━━━━━━━━━┓
┃ Repository                    ┃ Bug ┃ Feature ┃ Docs ┃ Other ┃ Untriaged ┃ Total ┃ Ext ┃  Oldest ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━╇━━━━━━━━━╇━━━━━━╇━━━━━━━╇━━━━━━━━━━━╇━━━━━━━╇━━━━━╇━━━━━━━━━┩
│ .github                       │   1 │       0 │    0 │     0 │        10 │    11 │   0 │ 16 days │
│ tag-validate-action           │   0 │       0 │    0 │     0 │         8 │     8 │   0 │ 25 days │
│ security-workflows            │   0 │       5 │    1 │     0 │         0 │     6 │   0 │   today │
│ github-security-report-action │   0 │       0 │    0 │     3 │         1 │     4 │   0 │ 52 days │
│ dependamerge                  │   0 │       1 │    0 │     1 │         1 │     3 │   0 │ 52 days │
├───────────────────────────────┼─────┼─────────┼──────┼───────┼───────────┼───────┼─────┼─────────┤
│ Total                         │   1 │       6 │    1 │     4 │        20 │    32 │   0 │         │
└───────────────────────────────┴─────┴─────────┴──────┴───────┴───────────┴───────┴─────┴─────────┘
  … and 11 more
  ❌ 16 With open issues
  ✅ 87 No open issues
```

That is a real run of `lfreleng-actions` under `top_n: 5`. The totals row sums
the rows actually **displayed**, matching the offender tables, so it stays
consistent with a truncated view; `… and 11 more` plus the five listed rows
reconcile with the `❌ 16` in the footer.

Two columns are always present and are not configurable:

- **Other** — the issue is labelled, but with nothing you asked about.
- **Untriaged** — the issue has no labels at all. This is the column to watch:
  an unlabelled issue is one nobody has categorised.

A third, **Ext**, counts the issues raised from **outside the organisation** —
see [Inside or outside the organisation](#inside-or-outside-the-organisation).

All three names are reserved, as are `Repository`, `Total` and `Oldest`:
configuring a
column with one of those names is rejected, because it would either share a
counter with the implicit column — stopping the class columns summing to `Total`
— or duplicate a header, which would also make `sort: ["repository"]` resolve to
a count column instead of the repository name. Column names must additionally be
non-blank, unpadded, distinct case-insensitively (`sort` matches them that way,
and strips its terms), and free of `|`, backticks and control characters, which
would corrupt the Markdown table or Slack code fence they are rendered into.

The remaining columns come from `report.issue_labels`, which maps a column name
to the issue labels that count towards it. An issue counts **once**, under the
first column whose labels it carries, so the columns always sum to the classified
total. Matching is case-insensitive on the whole label name, so `docs` does not
swallow an unrelated `docs-needed`. The default is:

```json
{
  "report": {
    "issue_labels": {
      "Bug": ["bug", "defect"],
      "Feature": ["feature", "enhancement"],
      "Docs": ["documentation", "docs"]
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Unlike `ruleset_workflows`, a configured `issue_labels` **replaces** the default
rather than merging into it — the mapping defines a coherent set of table
columns, so merging would leave behind default columns you deliberately left out.

Repositories with no open issues are counted in the `✅ No open issues` footer
rather than listed. Rows rank by total open issues, then by Untriaged. Pull
requests are **not** counted: the GraphQL `issues` connection excludes them.

> **Accuracy note.** `Total` is exact at any backlog size, as is `Oldest`
> wherever an age is shown. The label columns are computed from a bounded,
> oldest-first window of each repository's open issues (25 issues, 5 labels
> each) that keeps the query well inside GitHub's GraphQL rate-limit budget. A
> repository whose label breakdown is partial shows a trailing `+` on its
> `Oldest` cell. That covers a backlog exceeding the issue window, and any issue
> whose classification a label beyond the label window could have changed —
> which is every classification except a match on the *first* configured column,
> since columns are matched in declaration order and an unseen label could
> belong to an earlier one. An issue whose labels could not be read at all is
> left out of the class columns entirely rather than counted as `Untriaged`. An
> `Oldest` of `unknown` means the oldest issue came back unreadable or undated;
> it can still carry the `+`.

**Permissions.** A fine-grained PAT needs **Issues: read** for this table; a
classic PAT's `repo` scope already covers it. Without it GitHub serves the query
with HTTP 200 and this one field null, so affected repositories are reported as
`❓ Unknown` rather than counted as having no open issues — an unreadable backlog
is never presented as a clean one. [Token permissions](#token-permissions) lists
every permission the report needs.

#### Issue colours and age thresholds

On the terminal the counts are coloured so the table reads at a glance: `Bug`
and `Untriaged` **red**, `Docs` **green**. As in the Pull Requests table, only
**non-zero** counts are coloured, so the eye lands on the rows with something
in them. The colours follow the column **name** (case-insensitively), so they
apply to a custom `issue_labels` that keeps a `Bug` or `Docs` column and simply
do not appear for one that renames them.

`Oldest` is coloured against two age thresholds, in days:

```json
{
  "report": {
    "issue_age_warn_days": 30,
    "issue_age_error_days": 60
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

- **Green** while the oldest open issue is at most `issue_age_warn_days`
  (default `30`) old.
- **Yellow** once it is older than `issue_age_warn_days`.
- **Red** once it is older than `issue_age_error_days` (default `60`).

An `unknown` age is never coloured. Either threshold may be set to `0` to
switch that level off; with both off the column is left uncoloured.
`issue_age_error_days` must be **strictly greater** than `issue_age_warn_days`
(or `0`), otherwise the yellow level could never be reached, so it is rejected
at load. Both are settable per organisation.

### Pull Requests

The `pull_requests` category counts each repository's **open pull requests**,
split by who raised them and by what is holding them up. The per-repository data
rides the same batched GraphQL prefetch as the issues data, so it costs **no
extra requests per repository** — measured against a 25-repository batch, the
whole prefetch costs 20 points without the review-thread scan that feeds
`Copilot` and 151 with it, against an hourly budget of 5,000. A 118-repository
organisation therefore spends roughly 755 points per run.

Identifying contributors does add **two requests per organisation**, made once
per run and reused by every repository and both author-aware tables:
organisation membership (one more per 100 members) and the authenticated
account. See [Inside or outside the
organisation](#inside-or-outside-the-organisation):

```text
Pull Requests
┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━┳━━━━━━┳━━━━━━━━━━┳━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━┳━━━━━━━┓
┃ Repository           ┃ Human ┃ Ext ┃ Auto ┃ Conflict ┃ Fail ┃ Review ┃ Copilot ┃ Draft ┃ Total ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━╇━━━━━━╇━━━━━━━━━━╇━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━╇━━━━━━━┩
│ lftools-uv           │     8 │   0 │    0 │        0 │    0 │      0 │       0 │     0 │     8 │
│ dependamerge         │     3 │   0 │    0 │        0 │    0 │      1 │       2 │     0 │     3 │
│ gha-workflow-linter  │     2 │   0 │    0 │        0 │    1 │      0 │       0 │     1 │     2 │
│ harden-runner-block- │     1 │   0 │    0 │        1 │    0 │      0 │       0 │     1 │     1 │
│ action               │       │     │      │          │      │        │         │       │       │
├──────────────────────┼───────┼─────┼──────┼──────────┼──────┼────────┼─────────┼───────┼───────┤
│ Total                │    14 │   0 │    0 │        1 │    1 │      1 │       2 │     2 │    14 │
└──────────────────────┴───────┴─────┴──────┴──────────┴──────┴────────┴─────────┴───────┴───────┘
  … and 9 more
  ❌ 13 With open pull requests
  ✅ 104 No open pull requests
```

The columns form **two independent groupings**:

| Column | Meaning |
| ------ | ------- |
| `Human` / `Auto` | Partition the total by author. `Auto` is recognised automation; `Human` is everyone else. |
| `Ext` | Human pull requests raised from outside the organisation — a **subset of Human**, which is why it sits beside it. |
| `Conflict` | Blocked on a merge conflict. |
| `Fail` | Latest checks did not pass. The rollup includes optional checks, so this is not by itself proof that the merge is blocked. |
| `Review` | A reviewer has **requested changes** — a person waiting on the author. |
| `Copilot` | Carries at least one **unresolved review thread** opened by GitHub's automated code reviewer. |
| `Draft` | Marked as a draft. |

`Conflict`, `Fail`, `Review`, `Copilot` and `Draft` **overlap** each other and
the author split, so they do not sum to `Total` and are not meant to: one pull
request that is conflicting, failing *and* a draft is counted once in each of
those three columns, and once under `Human` or `Auto`. Only `Human` + `Auto`
reconciles with the collected total. They are ordered worst-first — a conflict
needs a human to rebase, a failing check may only need a re-run, requested
changes need the author to act, unresolved automated feedback needs somebody but
does not hold the merge button down, and a draft is not blocked at all.

`Review` and `Copilot` sit together inside the blocker group, and deliberately
not beside `Human`: that column names who **raised** a pull request, whereas
these two name who is **waiting on** it. The grouping is what keeps those two
readings of "human" apart.

#### Requested changes

`Review` counts pull requests where **a person** has asked for changes and not
withdrawn it.

Two fields answer that, each covering the other's blind spot. `reviewDecision` is
GitHub's own verdict, computed over every review and accounting for dismissals,
so it is **exact at any review count** — but it names nobody, and a GitHub App
holding pull-request write permission can request changes exactly as a person
can. `latestOpinionatedReviews` names the reviewers, but is a bounded window of
five (one review per reviewer, so five reviewers rather than five reviews).

So the decision **gates** and the window **attributes**. Anything other than
`CHANGES_REQUESTED` is a definite zero whatever the window holds, and only once
GitHub says changes are outstanding does the reviewer's identity matter — which
keeps the cheap exact answer for almost every pull request and pays the window's
uncertainty on the few where it changes the reading. Automated reviewers are
recognised by the same rule as the `Auto` column.

Only `CHANGES_REQUESTED` gates. **`REVIEW_REQUIRED` is deliberately excluded**:
it reports that a branch rule demands a review, not that anybody objected, so on
an organisation that requires review by default it would mark nearly every human
pull request and distinguish none of them. The rule is written as an allow-list
of the one blocking state rather than as "anything that is not `APPROVED`", so a
state GitHub adds later arrives uncounted rather than pre-counted as a blocker.

Where a request for changes cannot be attributed — the reviews were unreadable,
the author is gone, or the window held only automated requests without covering
every reviewer — the pull request is left **uncounted rather than credited to a
person**, and the table says so in its description.

#### Unresolved Copilot feedback

`Copilot` counts the pull requests **waiting on somebody to answer an automated
review**. A review thread counts when it was opened by GitHub's automated code
reviewer (the `copilot-pull-request-reviewer` bot) and nobody has resolved it.
The reviewer is identified from each thread's **opening** comment, since later
replies are usually the human answering the review.

An **outdated** thread still counts: GitHub marks a thread outdated when the
code beneath it changes, but that does not resolve it, so the feedback remains
unanswered.

Any non-zero count is coloured **amber**, one step below the red of `Conflict`,
`Fail` and `Review`. Automated feedback is worth answering, but nobody is
waiting on it, and there is far more of it — colouring the two alike would let
the bot's threads mask the rarer case that actually holds a person up. The count
still feeds the row ranking, so a backlog awaiting review outranks an untouched
one of the same size.

The scan reads the **newest 20 review threads per pull request**, which is the
single most expensive part of the prefetch (see the cost figures above). The
newest end is deliberate: GitHub returns review threads oldest-first and offers
no way to order them, so reading from the front would window the threads a
review has already worked through — the resolved ones — and report a pull
request still waiting on its latest round as clear. Unanswered feedback is the
recent kind. Where a pull request carries more threads than the window and none
of the collected ones qualifies, it is treated as **indeterminate** rather than
clear — see below.

#### Automation backlog thresholds

On the terminal the counts are coloured so the table reads at a glance: `Human`
and `Ext` **green**, `Conflict`, `Fail` and `Review` **red**, `Copilot`
**amber**, and `Auto` coloured against two configured thresholds.

Dependabot stops raising pull requests once a repository reaches its
`open-pull-requests-limit`, so the repository quietly stops receiving dependency
updates — an outage in waiting rather than an untidy queue. Two thresholds let
you watch the automation backlog against that risk:

```json
{
  "report": {
    "dependabot_warn_threshold": 2,
    "dependabot_error_threshold": 5
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

- **Yellow** above `dependabot_warn_threshold` (default `2`) — a backlog worth
  keeping an eye on.
- **Red** at or above `dependabot_error_threshold` (default `5`) — a backlog
  worth investigating now.

> **These are configured investigation levels, not measurements.** `Auto` is an
> aggregate across every automation author, while GitHub applies its
> `open-pull-requests-limit` **per package ecosystem**. So neither level
> establishes that Dependabot has stopped: a repository can sit above the red
> threshold on Renovate pull requests alone, or be stalled in one ecosystem
> while sitting below it. What the colour tells you is that the backlog has
> reached a size you said you wanted to hear about, which is worth a look
> either way.

The defaults track **GitHub's own** `open-pull-requests-limit`, which defaults
to `5`. If your organisation raises that limit, raise these to match — they
describe your policy, and the defaults are only the most useful guess in the
absence of one:

```json
{
  "report": {
    "dependabot_warn_threshold": 12,
    "dependabot_error_threshold": 15
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Either may be set to `0` to switch that level off, matching the `0 = no limit`
idiom the row limits use. `dependabot_error_threshold` must be **strictly
greater** than `dependabot_warn_threshold` (or `0`): because the error level is
checked first and inclusively, an equal or lower error threshold would make the
warning colour unreachable, so it is rejected at load rather than silently
ignored. Both are settable per organisation.

> **A note on the name.** These are named for Dependabot because its
> `open-pull-requests-limit` is the constraint the defaults track.

Only **non-zero** counts are coloured. A table of red zeros would train the eye
to ignore the colour, which costs exactly the signal it exists to carry, so a
clean row stays plain and the rows with something wrong stand out. The totals
row is never coloured: it sums columns that disagree about what good looks like.
Colour is a terminal affordance — Markdown and Slack have none, and the HTML
pages style their tables from the stylesheet.

#### Assignment breakdown

Beneath the totals, the same pull requests are split again by **who is expected
to move them**:

```text
├─────────────────────┼───────┼─────┼──────┼──────────┼──────┼───────┼───────┤
│ Total                │    17 │   0 │    0 │        1 │    1 │     2 │    17 │
├─────────────────────┼───────┼─────┼──────┼──────────┼──────┼───────┼───────┤
│ Unassigned           │       │     │      │          │      │       │     1 │
│ Others               │       │     │      │          │      │       │    14 │
│ Mine                 │       │     │      │          │      │       │     2 │
└─────────────────────┴───────┴─────┴──────┴──────────┴──────┴───────┴───────┘
```

The values sit under **`Total`**, because that is what they are a breakdown of:
they partition every collected pull request, automation included, so aligning
them under `Human` would file an unassigned bot pull request as a human one.

This is a **partition**, not more columns: every collected pull request falls in
exactly one bucket. It is a breakdown *of* the rows rather than *within* them,
which is why it cannot be a column without counting the same pull requests
twice.

- **Unassigned** — nobody has picked it up.
- **Mine** — assigned to the account the report ran as.
- **Others** — assigned to somebody else.

A pull request assigned to several people, one of them you, counts as **Mine**:
it is in your queue regardless of who else is on it. Like the totals row, the
breakdown sums the **displayed** rows, so a row limit does not put it out of
step with the table above it.

On rows **not** marked `+`, the buckets reconcile against `Total`. On a marked
row they cannot: the buckets cover only the collected window while `Total`
remains the exact backlog, which is what the marker is there to warn you about.

##### Only `Unassigned` is universal

`Unassigned` is a fact about the pull request. `Mine` and `Others` are read
against the account the report authenticated as, and are drawn **only** where
that reading holds — which needs two things to be true at once:

1. **The run authenticated as a person**, i.e. `viewer { login }` resolved to a
   human account. A bot or App token has no queue, so `Mine` would be empty by
   construction and `Others` would collapse into "assigned to somebody" — a
   split drawn against a person who is not there.
2. **The surface is read by that account**, i.e. the terminal. A Pages site,
   Slack digest, `report.md` or `report.json` is read by everybody *except* the
   token owner, for whom `Mine` names a stranger's queue as their own.

Where either fails, the breakdown is a single `Unassigned` row. Nothing is lost:
the assigned count is the totals row minus that one figure. So the daily
scheduled run publishes this to Pages, whatever token it holds:

```text
├─────────────────────┼───────┼─────┼──────┼──────────┼──────┼───────┼───────┤
│ Total                │    17 │   0 │    0 │        1 │    1 │     2 │    17 │
├─────────────────────┼───────┼─────┼──────┼──────────┼──────┼───────┼───────┤
│ Unassigned           │       │     │      │          │      │       │     1 │
└─────────────────────┴───────┴─────┴──────┴──────────┴──────┴───────┴───────┘
```

This is not a configurable toggle. A published `Mine` is not a preference but a
false statement, so there is nothing to opt into.

### Pull Requests: Assigned to Me

The `pull_requests_assigned` category repeats the Pull Requests table narrowed
to pull requests assigned to the account the report ran as — the same columns
over the same data, so the two read alike, with only the population changed. A
repository with open pull requests but none of yours counts as clean rather than
appearing as a row of zeros, keeping the table to your actual inbox.

> **"Mine" follows the token, not a configured name.** It is whoever
> `viewer { login }` resolves to, so the same report run with a different
> token legitimately answers a different question. A scheduled run under a bot
> or GitHub App token has no personal queue at all: the category is not
> collected, and the section is **absent** rather than reporting every
> repository clean — a reassuring "nothing assigned to you" about an inbox that
> does not exist is worse than saying nothing.

**It is a terminal-only table by default.** A personal review queue keyed to
whichever account ran the report has no business in a published Pages site or a
shared Slack digest, so `pull_requests_assigned` ships with `cli` on and
`markdown`, `html` and `slack` off. No configuration is needed to keep it out of
shared output, and tuning another of its settings (a `top_n`, say) will not
silently publish it, since the per-category blocks merge key by key. Opt in
deliberately if you want it published:

```json
{
  "report": {
    "categories": {
      "pull_requests_assigned": { "outputs": { "html": true } }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

If you publish it from a workflow, make sure the Action's `hide` input does not
name the category as well: `--hide` outranks this toggle and cannot be
countermanded by it. The input is empty by default, so this only matters if you
have set it.

### GitHub Issues: Assigned to Me

The `github_issues_assigned` category does the same for issues: the GitHub
Issues table narrowed to the open issues assigned to the account the report ran
as, with the same columns. Everything above applies unchanged: "mine" follows
the token, not a configured name; a bot or App token leaves the section absent;
and it is **terminal-only by default**, so publishing it takes the same
deliberate opt-in:

```json
{
  "report": {
    "categories": {
      "github_issues_assigned": { "outputs": { "html": true } }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

The table reads the same window of each repository's oldest 25 open issues as
GitHub Issues, so an issue assigned to you beyond that window, in a repository
with a larger backlog, is not counted. Total is therefore the count of your
issues *within* the window rather than GitHub's exact total, and a repository
whose backlog exceeds the window with none of yours inside it counts as unknown
rather than clean. `Oldest` reads `unknown` when an issue the run could not read
precedes your oldest one in the window, since the unread issue may be older and
yours.

### Hiding a category for one run

`--hide <category>` (repeatable) suppresses a category on **every** output for
that invocation, and **outranks the configuration**:

```bash
github-security-report report --hide pull_requests_assigned
```

The Action exposes the same control through a `hide` input:

```yaml
- uses: lfreleng-actions/github-security-report-action@a5ad54423029f7b4923e50625c85a7dace1fd0b4  # v0.25.0
  with:
    hide: "pull_requests_assigned"   # space- or comma-separated
```

It is **empty by default**, and does not need setting to keep the personal
queues out of shared artifacts — `pull_requests_assigned` and
`github_issues_assigned` already default to the terminal only, so Pages,
Markdown and Slack never render them, and `report.json` omits them for the same
reason (see below). Leaving the input empty also keeps the
Action compatible with a published release named in `tool_version`: a
non-empty default would be passed to releases predating the flag, which reject
it outright.

It is deliberately **one-way**: naming a category can only suppress it, never
re-enable one the configuration disabled. That means a CI invocation can keep
something off a published surface without knowing, or contradicting, what the
shared configuration asked for — and cannot accidentally publish something an
operator switched off. An unrecognised category name is rejected with exit `2`
rather than ignored, since a silently-ignored typo would publish the very thing
the flag was meant to hide.

`report.json` **does** honour `--hide`, and it also omits any category that no
published surface carries. It is otherwise the complete dataset: the per-surface
`outputs` toggles do not filter it, so a category hidden from just the terminal,
or just Slack, is still present in full.

The two exceptions exist because the file is written into the **published**
Pages directory alongside the HTML. Ignoring `--hide` there would publish
exactly what you asked to keep out of shared output; and serialising a
terminal-only category would publish it through the back door while every
rendered surface correctly omitted it. Opting such a category into any
published surface puts it back in the JSON.

`Auto` recognises the same automation accounts as the
[`dependamerge`](https://github.com/lfreleng-actions/dependamerge) tool:
Dependabot, Renovate, pre-commit.ci, `github-actions`, Copilot and
Allcontributors, by their bare or `[bot]`-suffixed login, plus any actor GitHub
reports as an App and any unrecognised login carrying the `[bot]` marker — so a
future bot is classified as automation rather than mistaken for an outside
contributor.

`Fail`, `Conflict`, `Review` and `Copilot` count only **established** states. GitHub
computes mergeability lazily and answers `UNKNOWN` until it settles, and reports
no check rollup at all when no checks have run; neither absence is evidence that
a pull request is ready, so neither is counted either way. `Copilot` follows the
same rule: a pull request carrying more review threads than the 20-thread window
returned, with nothing unresolved among the ones collected, is left uncounted
rather than reported as clear — an unresolved thread may sit among those never
seen. Review threads that could not be read at all, or whose count came back
unusable so the window's coverage cannot be established, are treated the same
way. Because an uncounted pull request renders as an ordinary `0`, a table
holding any such reading says so in its description: `Copilot` then
**undercounts and should be read as a lower bound**, exactly as `Ext` does when
membership cannot be read.

`Review` carries a weaker version of the same hedge, and earns it far less
often: `reviewDecision` is exact, so only a pull request GitHub *does* report
changes requested on can leave the question open, and then only when the
opinionated-review window fails to attribute it to anybody.

Repositories with no open pull requests are counted in the footer rather than
listed. Rows rank by total open pull requests, then by those failing,
conflicting or awaiting review — automated or human (counted once each, since
the columns overlap) — so two repositories with equal backlogs surface the more
stuck one first.

> **Accuracy note.** As with the issues table, `Total` is exact at any size,
> while the breakdown columns are computed from a bounded, oldest-first window
> of 25 open pull requests per repository. A repository whose backlog exceeds
> that window shows a trailing `+` on its `Total` cell, marking the breakdown as
> partial; the total itself stays exact.

**Permissions.** A fine-grained PAT needs **Pull requests: read**; a classic
PAT's `repo` scope already covers it. Without it the connection comes back null
and affected repositories are reported as `❓ Unknown` rather than as having no
open pull requests. [Token permissions](#token-permissions) lists every
permission the report needs.

### Inside or outside the organisation

The `Ext` column on both the Issues and Pull Requests tables counts
contributions from **outside the organisation**. Two pieces of evidence decide
it, in this order:

1. **The organisation's membership**, collected once per organisation in a
   single GraphQL query (one page per 100 members) and reused for every
   repository and every table.
2. **GitHub's per-item `authorAssociation`**, consulted when the author is not a
   known member. This is what recognises a repository-level *collaborator* who
   holds no organisation membership.

The membership query is not redundant, and this ordering is deliberate.
`authorAssociation` is computed **relative to the requesting token**: where an
organisation's members keep their membership private — GitHub's default — the
same issue reports `MEMBER` to a token with organisation visibility and
`CONTRIBUTOR` to one without. Classifying on that field alone would make the
counts depend on which token produced the report, and a token lacking
`read:org` would file an entire organisation as outsiders.

**When membership cannot be read at all**, the fallback is not enough on its
own: an association naming an *insider* is still trusted (only a token that can
see the relationship reports it), but one naming an outsider proves nothing,
because that is exactly how a private member appears to an under-privileged
token. Those authors are reported as indeterminate rather than external, so
`Ext` **undercounts and should be read as a lower bound** — the table says so in
its description whenever this happens, and the terminal report prints one
warning line under each affected organisation's heading, naming the cause: a
token without the membership permission, a token whose account is not a member,
or a read that failed. Membership is never used partially: a failed page or an
organisation beyond the pagination guard is treated as unreadable rather than as
a member list with people missing from it, since every absent member would
otherwise read as an outsider.

**Automation is never counted as external.** Bots are outsiders by association —
`dependabot[bot]` genuinely reports `CONTRIBUTOR` or `NONE` — so counting on
association alone would file every dependency-update pull request as an external
contribution and bury the genuine outside contributors the column exists to
surface. Automation is reported under `Auto` instead.

An author who cannot be classified at all — a deleted account, or an
association value GitHub has newly introduced — is **not** counted as external.
The column understates rather than inventing an outsider.

**Permissions.** Reading organisation membership needs `read:org` (classic) or
**Members: read** (fine-grained). Without it the terminal report prints
`⚠️ Token lacks read/organisation permission; results incomplete for <org>`
and reports externally-raised counts as a lower bound rather than guessing from
`authorAssociation` alone. [Token permissions](#token-permissions) lists every
permission the report needs.

### Organisation feature gating

The workflow-driven signals (OpenSSF Scorecard, zizmor, aislop, fuzz) need
organisation-deployed workflows before they produce any data (see the
[organisation scan setup guide](docs/org-scan-setup.md)). By default the tool
runs a cheap support check per organisation before collecting each of them:
evidence is an org ruleset requiring the tool's workflow, existing
code-scanning alerts from the tool, analyses on a sample of repositories, or
(for Scorecard) an external scorecard.dev score. A signal with no evidence is
**skipped** — not probed per repository, not classified — and its section
shows a single `⏩ Skipping feature: organisation support missing` line
linking the setup guide, on every output surface. Set `report.gating` to
`false` (globally or per organisation), or pass `--no-gating` for a single run,
to always probe everything:

```json
{
  "report": { "gating": false },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

Because a skipped section is the most likely prompt for "why is zizmor missing
from my report?", `--no-gating` exists so that question can be answered without
writing a configuration file to set one boolean.

Gating decides **collection**; the per-category render toggles above decide
**presentation**. A skipped section still renders (as the one-line notice)
unless its category is also disabled.

### GraphQL prefetch batch size

The releases/tags, Dependabot-enablement, open-issues and pull-request data
for every in-scope repository comes from one aliased GraphQL query per batch
of repositories rather than a round-trip per repository. GitHub bounds how
much work a single GraphQL query may do — roughly ten seconds of execution —
and reports a breach in one of three shapes, each after the query has already
run for the full limit: an **HTTP 502** (or 504) gateway timeout from the
edge, an HTTP 200 carrying no `data`, or an HTTP 200 whose `errors` say
`Resource limits for this query exceeded` with the unresolved fields nulled.
Each aliased repository adds a few hundred milliseconds, so the batch
size is bounded by *latency*, not by rate-limit cost: 25 repositories measured
at ~9 s against `lfreleng-actions` and failed intermittently; 10 measured at
~3.5 s.

Up to four of these queries run at once. Each takes a few seconds on GitHub's
side, so a prefetch issued one query at a time left most of the client's
concurrency idle; against `lfreleng-actions` it took about 50 s of a 100 s run.

`report.graph_batch` (default `10`; minimum `1`) sets the starting batch size,
globally or per organisation. It is a lever for a slow day rather than a hard
limit: a batch that still fails on size after the transport's own retries is
re-issued at **half** the size, and every batch issued after that failure is
seen uses the smaller size for the rest of that organisation's collection
(each organisation in a multi-org run starts from its own configured size,
since organisations differ in how much data a repository carries). The
learned size only shrinks. Because queries overlap, the batches already in
flight when the first failure arrives were issued at the old size, so on a
slow day up to four oversized batches, rather than one, may fail before the
smaller size takes effect; that bounded cost buys the overlap. Only a
single-repository query GitHub still cannot answer, or a failure that a
smaller query could not fix (a `403` or a `500`/`503` outage rather than a
`502`/`504` timeout), aborts the run with exit code `3`, and the queries
still in flight are cancelled first. An exhausted GraphQL rate limit is not
retried smaller either: it aborts the run with exit code `6` (see
[Exit codes](#exit-codes)).

The value can be set three ways, in this order of precedence:

1. `--graph-batch N` on the command line (the action's `graph_batch` input).
2. A **repository or organisation variable** passed to that input. The
   bundled `reporting.yaml` passes `vars.GSR_GRAPH_BATCH`, so the size can be
   adjusted from repository settings without a workflow edit or a release;
   a caller's own workflow can do the same. (The `vars` context is not
   available inside a composite action, so the action cannot read it itself.)
3. `report.graph_batch` in the configuration; otherwise the built-in `10`.

Batching changes how many requests carry the data, not how many GraphQL nodes
are resolved, so the node work is the same whatever the batch size. A smaller
batch does cost slightly more of the rate-limit budget — each query is charged
at least one point, and per-query cost rounding adds a little when one query
becomes several — and a few more requests (a 124-repository organisation is 13
queries at 10, 5 at 25). Against the 5,000-point hourly budget that is noise;
a larger value buys nothing except a longer first failure.

> The flag and input are recent additions. An empty input is not passed to
> the tool, so an unset variable cannot break a run; but a pinned tool version
> predating the flag will reject a set one with `No such option`, so set
> `GSR_GRAPH_BATCH` only once the pinned release supports it.

### Client concurrency

Each organisation's run holds at most `report.concurrency` requests to the
GitHub API open at once (default `9`; minimum `1`, maximum `32`), globally or
per organisation. Reads from the external Scorecard API queue on a separate
limit of four, so a slow third-party endpoint never holds a slot that a
GitHub request is waiting for.

The value can be set three ways, in this order of precedence:

1. `--concurrency N` on the command line (the action's `concurrency` input).
2. A **repository or organisation variable** passed to that input. The
   bundled `reporting.yaml` passes `vars.GSR_CONCURRENCY`, so the value can be
   adjusted from repository settings without a workflow edit or a release.
3. `report.concurrency` in the configuration; otherwise the built-in `9`.

`9` is a deliberate halfway point. GitHub documents its secondary rate limits
as no more than 100 concurrent requests across REST and GraphQL, and no more
than 900 points per minute for REST endpoints; this project has hit those
limits before, so the default stays well clear of them. Measured against
`lfreleng-actions` (143 repositories, about 1,400 requests; one run each in
the same hour, so read ±10–15 % as GitHub latency noise), before the GraphQL
prefetch ran concurrently:

<!-- markdownlint-disable MD013 -->

| Concurrency | Wall | Throughput | Mean time per request | Average slots busy | GitHub pushback |
| ----------- | ---: | ---------: | --------------------: | -----------------: | --------------- |
| 6 (former default) | 102.5 s | 13.7 req/s | 0.283 s | 3.9 / 6 | none |
| 12 | 75.9 s | 18.5 req/s | 0.286 s | 5.3 / 12 | none |

<!-- markdownlint-enable MD013 -->

Raise it once a run shows no pushback; lower it if GitHub starts answering
with secondary rate-limit `403`/`429` responses. To measure a change, run the
CLI with `--verbose`: when each organisation's collection finishes it logs
one line of what the run cost, for example

<!-- markdownlint-disable MD013 -->

```text
GitHub API for lfreleng-actions: 1402 requests (REST 1338, GraphQL 64; 0 retries; 0 not modified), 822 core points, 64 graphql points, 0 rate-limit backoffs (0 s), 41.3 MiB received, 102.5 s
```

<!-- markdownlint-enable MD013 -->

The request count is every request the tool issued, including retries and
attempts that never got an answer; the split names what was asked (a REST
endpoint, the GraphQL endpoint, or the external Scorecard API), and `not
modified` is how many conditional reads the run store made that GitHub
answered `304` at no cost. The backoffs are the pauses GitHub's rate limiting
forced, with the seconds slept for them. The same figures appear in the run
summary printed before each report (see
[Progress and run summary](#progress-and-run-summary)). The points come from
GitHub's own
`x-ratelimit-*` response headers rather than from counting: GitHub meters a
token across more than one bucket per resource (alike requests seconds apart
can carry different `x-ratelimit-reset` values with independent counters), so
each bucket's spread between its lowest and highest reading is summed per
resource. The lowest reading already includes that request's own cost, so the
figure is short by the first request of each bucket — a measurement aid, not a
bill. Nothing of this line reaches the rendered report or the step summary.

> As with `graph_batch`, an empty input is not passed to the tool, so set
> `GSR_CONCURRENCY` only once the pinned release supports `--concurrency`.

### Workflow run windows and store

The Workflow Failures tables are the one part of the report built from
history rather than from a repository's current state, so they have their
own block, `report.workflow_runs`, settable globally or per organisation
like every other `report` key. Every key with its default:

```json
{
  "report": {
    "workflow_runs": {
      "windows": { "cli": [7], "report": [7, 30, 90], "slack": [7] },
      "retention_days": 90,
      "backfill_days": 90,
      "include_dynamic": false,
      "exclude_workflows": [],
      "collapse_matrix": true,
      "persistent_threshold": 0.9,
      "min_runs": 3,
      "fail_rate_error_threshold": 0.05,
      "fail_rate_display_threshold": 0,
      "cache": true
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

`windows` maps each surface to the windows it shows, in days: `cli` is the
terminal, `report` the GitHub Pages Markdown and HTML, and `slack` the
digest. The terminal and Slack get the week; the published report adds the
month and the quarter, where a reader has room to compare them. A table is
built for every window any surface names, titled with its window (`Workflow
Failures (30 days)`), and each surface draws its own. The map merges **per
surface**, so an organisation that narrows the Slack windows keeps the
inherited `report` ones; a list replaces the inherited list for that surface
rather than adding to it.

`retention_days` is how long the run store keeps a record and
`backfill_days` how far back a repository never seen before is read. Both
default to the **longest configured window** (90 days with the default
windows), which is the most any table can use; `backfill_days` is bounded by
the retention. A `retention_days` shorter than the longest window is
**rejected** at load time rather than accepted: the store would prune
records a table still shows, and the window would quietly cover less than
its title claims.

`include_dynamic` admits the GitHub-managed workflows (Dependabot updates,
default-setup CodeQL, Copilot review), whose runs carry a `dynamic/` path
and no file in the repository; they are left out by default because nobody
can edit them. `exclude_workflows` is a list of globs matched against the
workflow path (`.github/workflows/experimental-*.yaml`) for workflows whose
failures are expected, such as a deliberately failing canary.
`collapse_matrix` folds matrix legs (`Build (ubuntu-22.04)` and
`Build (ubuntu-24.04)`) into one job name in the detail table.
`persistent_threshold` and `min_runs` feed the detail table's **Pattern**
column: a workflow failing at or above the threshold is *persistent* (fix
the root cause), below it *intermittent* (harden the workflow), and with
fewer than `min_runs` runs that reached a verdict *insufficient* to say. Both
judge the same pass-or-fail population that Fail % does, so skips count
towards neither.

`fail_rate_error_threshold` colours the per-repository table's **Fail %**
on the terminal: a repository failing more than that fraction of its
pass-or-fail runs shows red, and any lower non-zero rate shows yellow.
Markdown, HTML and Slack carry no cell colour, so the setting leaves them
unchanged. It is independent of `persistent_threshold`, which judges
single workflows.

`fail_rate_display_threshold`, a number from `0` to `1`, hides the rows
failing at or below that fraction of their pass-or-fail runs, so a busy
organisation's handful of high failure rates is not lost among repositories
failing one run in a hundred. A row is listed only when its rate is strictly
above the threshold, the comparison `fail_rate_error_threshold` makes. Each
table judges the rate in its own **Fail %** column: the per-repository table
the repository's rate, the detail table the workflow's, so a workflow
failing often stays listed when its repository as a whole falls below the
threshold. The comparison uses the unrounded rate, not the percentage the
cell shows: with `0.02`, a repository failing 2.4% of its runs reads `2%`
and is listed, and one failing 1.6% also reads `2%` and is not. Every
surface applies it, for every window. The footer's counts do not change,
since a hidden repository still has failures, and a footer line says how
many rows the threshold hides (`22 failing at or below 2% not listed`);
when it hides every row, the table is not drawn and the footer still is.
`report.json` keeps every row. The default `0` lists every failing row.

`cache` and `cache_dir` govern the **run store**, a SQLite file per
organisation at

```text
$XDG_CACHE_HOME/github-security-report/<api-host>/<org>/runs.sqlite
# or, when XDG_CACHE_HOME is unset:
~/.cache/github-security-report/<api-host>/<org>/runs.sqlite
```

keyed by API host as well as organisation, since the same name can exist on
github.com and on an enterprise instance. The store is a cache, never a
source of truth: everything in it can be rebuilt from GitHub, a schema
change between releases drops and recreates it rather than migrating it,
and deleting the file costs exactly one backfill. `cache: false` keeps the
store in memory for the run alone, so every window is re-read from GitHub
and nothing is left behind; `cache_dir` relocates it.

Four flags adjust this for one run, each mirrored as an action input:

<!-- markdownlint-disable MD013 -->

| Flag | Input | Effect |
| ---- | ----- | ------ |
| `--run-windows 7,30,90` | `run_windows` | Replaces the windows of **every** surface with one list, the shape a one-off investigation wants ("show me 14 days") |
| `--no-run-cache` | `no_run_cache` | Keeps the store in memory for this run (`cache: false`) |
| `--run-cache-dir PATH` | `run_cache_dir` | Relocates the store (`cache_dir`) |
| `--refresh-runs` | `refresh_runs` | Ignores what the store holds and re-reads every repository for the longest window, at the cost of one backfill |

<!-- markdownlint-enable MD013 -->

Repo mode reads one repository's runs afresh each time into an in-memory
store, and reads the `cli` windows alone (a week, by default) rather than the
published report's quarter: a pull request's CI or a developer's shell should
leave nothing behind, and a 90-day backfill for one table nobody publishes
from that mode would be waste. `--run-windows` applies there; the three store
flags are refused rather than accepted and ignored.

In GitHub Actions the runner's home directory is discarded with the job, so
the bundled `reporting.yaml` keeps the store in the Actions cache between
runs, under a key unique to the run (`gsr-runs-${{ github.run_id }}`) with a
`gsr-runs-` restore prefix that picks up the newest earlier store. A daily
schedule keeps the entry inside GitHub's seven-day cache eviction. The save
runs whatever the report step's outcome, because the store is written in
transactions: a run that aborted part-way still leaves it consistent, and
the repositories it did sync need not be re-read.

The store is cached **encrypted**. It names every in-scope repository's
branches, workflow files and failing jobs, private repositories included
when the token can read them, and GitHub lets a pull request from a fork
restore any cache saved on the default branch, which the `production`
environment's protection rules do not cover. The workflow therefore
encrypts the store with `openssl enc -aes-256-cbc -pbkdf2` under a key held
in the environment's secret `GSR_RUN_STORE_KEY` (any long random string;
`openssl rand -base64 48` makes one) before saving, and decrypts it after
restoring. Without the secret the store is neither restored nor saved, a
notice says so, and each run reads its windows from GitHub again — correct,
only slower and dearer. A store that fails to decrypt, after a key rotation,
is discarded with a warning and rebuilt. A caller's own workflow needs the
same steps, or every scheduled run pays the backfill.

The point of the store is that repeated runs are nearly free. Each sync
presents the listing's ETag, so an unchanged repository answers `304`, which
GitHub does not count against the rate limit; a changed one is read newest
first down to the last run already held. Re-runs keep their original
timestamp and so never cross that watermark, which is why each sync also
re-reads the window's failure list (conditionally, with its own ETag) when
the listing moved and re-reads any stored failure missing from it — a run
leaves that list when a retry passes, and the table's **Retried** column is
built from exactly those. Runs stored while still in progress are re-read
until they conclude, at most fifty single-run reads per repository per sync.
The failing jobs of each failed run come from one GraphQL query per fifty
runs, costing a point apiece.

Measured on `lfreleng-actions`, warm runs in the same hour: the full report
cost 1,830 requests, 1,558 core rate-limit points and 116 s before this
work; 1,130 requests, 849 points and 95 s once the code-scanning and
repository-feature probes were consolidated onto pages the run already
read; and 1,136 requests, 838 points and 82 s once the collection phases
overlapped. The run store adds about one request per repository to a warm
run, mostly free `304`s. A cold 90-day backfill, the first run against an
organisation or any run without the cache, is about 1,500 requests, once;
`--refresh-runs` and deleting the store each cost the same again. The store
is about 25 MB for a 140-repository organisation.

### Pass/fail severity cutoff

The severity-ranked signals (CodeQL, Scorecard, Zizmor, aislop, fuzz,
Dependabot alerts) use a `fail_severity` cutoff to decide when a repository
counts as a failure. A repository is flagged as an offender only when it
carries a finding **at or above** the cutoff; findings below it fold into the
clean count.
Severities run (lowest to highest) `informational`, `low`, `medium`, `high`,
`critical` — `informational` being the sub-low rung for SARIF `none` findings
and unclassifiable alerts. Zizmor's SARIF `note` findings normalise to `low`
(zizmor emits its Low findings at `note`, and the organisation scan pipeline's
`--min-severity low` floor keeps informational findings out of the uploaded
SARIF), matching the ruleset-enforced PR gate that blocks on note-and-above.
aislop populates the same SARIF level axis and normalises identically.

The global default cutoff is `medium`, so `low` and `informational` findings
pass. Zizmor and aislop default to `low` (only `informational` passes). Fuzz
keeps `medium`: every fuzz failure arrives at SARIF `error`, which normalises
to `high`, so each one already fails. Override the cutoff per category under
`report.categories.<key>.fail_severity`:

```json
{
  "report": {
    "categories": {
      "codeql": { "fail_severity": "low" },
      "zizmor": { "fail_severity": "informational" }
    }
  },
  "organizations": [{ "name": "lfreleng-actions" }]
}
```

`slack.channel` is optional. The action's `slack_channel` input (wired to the
`SLACK_CHANNEL_ID` variable in `reporting.yaml`) overrides it, so the channel
can live as an org/repo variable rather than in the config JSON. It must be the
channel **ID** (`C0…`), not the name.

### Config file location

For local use you can drop the same JSON at a conventional per-user path and run
with no flags — it is picked up automatically when no `--config`,
`--config-data`, or `--org` is given (instead of erroring):

```text
$XDG_CONFIG_HOME/github-security-report/config.json
# or, when XDG_CONFIG_HOME is unset:
~/.config/github-security-report/config.json
```

An explicit `--config`, `--config-data`, or `--org` always takes precedence, and
the action itself never reads this path (it is supplied configuration directly).
Secrets stay out of the file: reference the token by environment-variable name
via `token_env` (e.g. `LFRELENG_ACTIONS_REPORT_PAT`, exported in your shell or sourced
from a secrets file) — the channel ID is the only Slack value the file holds,
and the Slack **bot token** is consumed by the workflow, not the CLI.

### Checking a configuration

`config check` reads a configuration the way `report` does — a path, then
`--config-data`, then the per-user file above — and validates it without
touching GitHub. An empty `--config-data`, such as an unset variable, fails
the check rather than falling through to the per-user file. `config check`
exits `0` for a valid configuration and `2` otherwise:

```bash
github-security-report config check ~/.config/github-security-report/config.json
github-security-report config check --config-data "$CONFIG_B64"
```

A configuration with problems lists every one, each by its dotted path, rather
than stopping at the first:

<!-- markdownlint-disable MD013 -->
```text
Configuration config.json is invalid:
  organizations[0]: unknown key "exclde" (did you mean "exclude"?); valid keys: name, token_env, exclude, releases_exclude, slack, report
  report.top_n: expected an integer, got "ten"
  (github-security-report 0.23.1; a key added in a later release needs an upgrade)
```
<!-- markdownlint-enable MD013 -->

`report` and `remediate` print the same message, in red, and exit `2` without a
traceback; `--verbose` adds the underlying exception. A deprecated key is still
valid: `config check` names it and its replacement, then reports the
configuration valid.

`config keys` lists the keys a configuration takes, generated from the same
schema the loader validates against. Give it a dotted path to see one block:

```bash
github-security-report config keys
github-security-report config keys report.categories.code_quality
```

## Inputs

<!-- markdownlint-disable MD013 -->

| Name | Required | Default | Description |
| ---- | -------- | ------- | ----------- |
| `scope` | No | `auto` | `auto`, `org`, or `repo` |
| `config` | No | — | JSON config (raw or base64) |
| `org` | No | — | Single organisation (shorthand for org mode) |
| `repo` | No | detected | `owner/name` for repo mode |
| `token` | No | `${{ github.token }}` | PAT (org mode) or `GITHUB_TOKEN` (repo mode) |
| `token_env` | No | `GITHUB_TOKEN` | Env var name the token is exported under. When set it **overrides** the per-org `token_env` in your config, so the two no longer have to be kept in step; leave it unset to let each organisation use its own configured variable. |
| `output_dir` | No | — | Directory for Pages output (org mode) |
| `pages_url` | No | — | Published Pages URL (used in the Slack link) |
| `slack_channel` | No | — | Slack channel ID; overrides the config `slack.channel` (e.g. the `SLACK_CHANNEL_ID` variable) |
| `top_n` | No | `10` | Offenders per signal across all outputs (shared default; `0` = no limit) |
| `top_n_report` | No | — | Offenders per signal in the GitHub Pages output (`0` = no limit; overrides `top_n`) |
| `top_n_cli` | No | — | Offenders per signal in the terminal output (`0` = no limit; overrides `top_n`) |
| `top_n_slack` | No | — | Offenders per signal in the Slack digest (`0` = no limit; overrides `top_n`) |
| `fail_threshold` | No | `none` | `none`/`low`/`medium`/`high`/`critical`/`any` (repo mode) |
| `fail_on_unknown` | No | `false` | Also fail the repo-mode gate when a signal could not be read (repo mode only; refused with exit code `2` in org mode). Passed to the CLI only when `"true"`; a pinned release predating the flag rejects it |
| `force_notify` | No | `false` | Post to Slack regardless of `report_day` |
| `hide` | No | `""` | Category keys to suppress on every output (space- or comma-separated). Overrides config, and is one-way: it cannot re-enable a disabled category |
| `graph_batch` | No | `""` | Repositories per batched GraphQL prefetch query (minimum `1`; default: config, else `10`). Pass a repository or organisation variable such as `${{ vars.GSR_GRAPH_BATCH }}` to adjust it from settings. A batch that still fails is halved automatically, so this sets the starting size (see [GraphQL prefetch batch size](#graphql-prefetch-batch-size)) |
| `concurrency` | No | `""` | Concurrent GitHub API requests per organisation (`1` to `32`; default: config, else `9`). Pass a repository or organisation variable such as `${{ vars.GSR_CONCURRENCY }}` to adjust it from settings (see [Client concurrency](#client-concurrency)) |
| `run_windows` | No | `""` | Time windows, in days, for the Workflow Failures tables on every output (comma-separated, e.g. `7,30,90`; default: config, else `7` on the terminal and Slack and `7,30,90` on GitHub Pages; see [Workflow run windows and store](#workflow-run-windows-and-store)) |
| `run_cache_dir` | No | `""` | Directory for the workflow-run store (default: `$XDG_CACHE_HOME/github-security-report`, i.e. `~/.cache/github-security-report` on a runner). Restore and save it with `actions/cache`, as the bundled `reporting.yaml` does, so each scheduled run reads only what is new |
| `refresh_runs` | No | `false` | Re-read every repository's workflow runs for the longest window, ignoring what the run store already holds |
| `no_run_cache` | No | `false` | Keep the workflow-run store in memory for this run instead of on disk, so every window is re-read from GitHub and nothing is left behind |
| `no_progress` | No | `false` | Do not show the live progress line while collecting. The action runs under `CI`, where the line is already off; set this when running the CLI from the action's source on a terminal (see [Progress and run summary](#progress-and-run-summary)) |
| `tool_version` | No | `""` | Published PyPI version to run instead of the action's own source. Empty (the default) builds and runs the action's own tree, the ref the caller pinned, from `uv.lock` |

<!-- markdownlint-enable MD013 -->

## Outputs

| Name | Description |
| ---- | ----------- |
| `should_notify` | Whether today is a Slack notification day |
| `slack_payload` | Prebuilt Slack `chat.postMessage` payload (JSON) |
| `failed` | Whether the repo-mode gate failed (exit code `1`) |

## Running locally

The tool is published to PyPI and runs with `uvx`. Inside a Git checkout with a
`GITHUB_TOKEN` exported, it auto-detects the repository (preferring the
`upstream` remote, then `origin`) and prints a Rich table report:

```bash
export GITHUB_TOKEN="your-token"
uvx github-security-report report

# Or org mode locally with a PAT:
uvx github-security-report report --org lfreleng-actions
```

An org-mode run keeps its workflow-run store under
`$XDG_CACHE_HOME/github-security-report` (`~/.cache/github-security-report`
by default), so the first run against an organisation is slower than the
rest; see [Workflow run windows and store](#workflow-run-windows-and-store).
Repo mode leaves nothing behind.

### Progress and run summary

On an interactive terminal an org-mode run keeps three live lines at the
bottom of the screen while it collects, one kind of information each: where
the run is (the organisation and the phase it is in), its API traffic (the
REST and GraphQL request counts with how many are in flight, and external
requests once there are any), and its progress (the elapsed time, the
repository count where the phase works per repository, and a countdown while
GitHub has the run paused for a rate limit). A fourth line appears while the
workflow-run store is being built for the first time, since that one-off
dominates a cold run. Each line stays one line: on a terminal too narrow for
it, it is cut short with an ellipsis rather than wrapped, and the elapsed
time, leading its line, is the last thing to go. Warnings logged in the
meantime are held and replayed, in order, once the display comes down.

```text
⠧ lfreleng-actions · probing repositories
  REST 812 (9 in flight) · GraphQL 24
  38.2 s · 41/120 repos · ⏳ rate limited by GitHub (core); resuming in 42 s
```

Before each organisation's report, a dim three-line summary says what the
run cost and what the store holds, so a slow run explains itself without
`--verbose`:

<!-- markdownlint-disable MD013 -->

```text
Run summary for lfreleng-actions
  requests: 1 234 requests (REST 1 100 · GraphQL 120 · external 14 · 300 not modified) · 12.3 MiB · 95.2 s
  rate limit: 980 core points · 230 graphql points · 0 backoffs
  workflow-run store: 4.2 MiB · 12 340 runs · 180 repositories · this run: 180 synced, 160 unchanged, 340 written
```

<!-- markdownlint-enable MD013 -->

The rate-limit line turns yellow when a backoff happened or a resource's
remaining budget fell under a tenth of its limit. A first-time build of the
store on disk is marked `built (first run)`; a run with `--no-run-cache`
reads `in memory (not cached)` and, since its store is empty every time, is
never a first run. The summary is for the terminal only: nothing of it
reaches the Markdown, HTML, JSON or Slack output.

The live display is off under `--no-progress`, when `CI` is set, when stdout
is not a terminal, and with `--verbose`, whose log lines would fight it for
the screen. The summary prints in every case. The same figures reach the log at
`INFO` under `--verbose`.

### GitHub Enterprise Server

The API endpoints honour the standard environment variables that GitHub
Actions exports, so the tool works against GitHub Enterprise Server
without code changes: set `GITHUB_API_URL` and `GITHUB_GRAPHQL_URL` to
your enterprise endpoints (Actions sets these automatically on GHES
runners). `SCORECARD_API_URL` overrides the external OpenSSF Scorecard
API in the same way.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | The report ran. |
| `1` | Repo mode: the gate failed on findings or `--fail-on-unknown`. |
| `2` | Usage or configuration error (bad flag, bad config, unset token). |
| `3` | The GitHub API was unusable after the retry budget (see below). |
| `4` | GitHub rejected the credentials (HTTP 401). |
| `5` | A repository listing answered `403` or `404`, with no rate limit. |
| `6` | A rate limit with nothing left stopped the run (causes below). |
| `7` | Internal error: an unexpected failure, not a finding (see below). |

Code `6` has five causes, and a rate-limited `403` is one of them, not `5`:

- a core or GraphQL budget already spent when the run started;
- a rate-limited listing, including a `403` whose message names a secondary
  rate limit;
- a listing page that spent the last request;
- a read refused mid-run because the primary budget is spent (a `403` or
  `429` with `x-ratelimit-remaining: 0`) and the reset is further away than
  the retry budget allows;
- a GraphQL prefetch refused because a GraphQL rate limit is spent.

A read refused mid-run waits for the reset, and retries, only when the
later of `x-ratelimit-reset` and any `Retry-After`, plus a second, fits in
what is left of that request's retry budget. Otherwise the run stops at
once: retrying on the ordinary schedule cannot outlast the reset, and
GitHub warns that continuing to send requests while rate limited may get an
integration banned. With no `x-ratelimit-reset`, the read is retried on the
ordinary schedule and the run stops when that is spent. The message names
the rate-limit resource, the endpoint, and when the budget resets in UTC
with the minutes to wait. A secondary rate limit (no
`x-ratelimit-remaining: 0`) that outlives the retry budget still degrades
that one read to unknown, and a `remediate` write refused for a spent budget
still reports that target's failure rather than stopping the run.

Codes `3` to `6` are **aborts, not reports**: nothing is written and no Pages
artifact is produced. That is deliberate. A token that has expired, been revoked
or been rotated makes every read fail, and a run that degraded instead would
render a complete, confidently clean report — `0 repositories analysed`, every
section `No data` or `All Clean` — and a scheduled job would then publish it
over the last good one. Reporting false data is worse than reporting none, so
the run stops at the first rejected request. A repository listing the token
cannot read, or a rate limit with nothing left, would produce the same report,
so they stop the run too.

For `remediate`, "nothing is written" holds only when the pre-flight stops the
run (any `5`, a `6` from the pre-flight, and a `3` or `4` raised before
collection starts). After the pre-flight passes, `remediate` collects and
writes one organisation at a time, so a `3`, `4` or `6` from a later
organisation comes after the earlier ones' writes have been applied. Check
what the run printed before re-running; a re-run enables only what it finds
still off.

Code `7` is not an abort. It reports an error the tool did not expect: a
defect, or a failure no specific check covers, such as an `--output-dir` that
cannot be created. Unlike `3` to `6`, it can come after output was written,
so files under `--output-dir` may be partial; do not publish them, and treat
the run as failed. For `remediate`, changes made before the error stand, as
above. The message names the error in one line; re-run with `--verbose` to
print the traceback, which never includes local variables.

Org-mode `report` and `remediate` check for these before they collect
anything, for every configured organisation before the first. `report` reads
each organisation's own `token_env`; `remediate` reads only its one
`--token-env` token, never the per-organisation ones. Every token is set (all
missing ones are named together, exit `2`); one `GET /rate_limit` per
distinct token, which costs no rate limit, finds a spent core or GraphQL
budget (exit `6`, naming the resource and when it resets); and one
single-repository page of each organisation's listing finds a `403` or `404`
(exit `5`). The `/rate_limit` probe is best effort: it is made once with a
short timeout, and when it times out, cannot connect, answers anything but
`200`, `401` or a refusal for a spent rate limit (exit `6`), or sends an
unreadable body, its budget, scope and expiry
checks are skipped for that token (logged at DEBUG) and the run carries on.
The code `5` message names the organisation and what to check:
its name, a classic PAT's SSO authorisation for it, or a fine-grained PAT's
resource owner and repository access. A listing that is rate limited
(including a `403` whose message names a secondary rate limit), or whose page
spends the last request, exits `6`. The message gives the later of the
`Retry-After` wait and, when the budget is spent, its reset; with neither, it
advises waiting at least a minute. One that still fails after the retry
budget, or whose page holds an entry that is not a repository, exits `3`. A
token GitHub rejects exits `4`, and the message says which token. A run that
passes prints nothing new. A listing whose *later* page fails mid-run still
produces a report marked incomplete, unless a spent rate limit refused it
(exit `6`).

Code `3` covers a GitHub API that could not be reached at all, and a GraphQL
prefetch that failed as a whole: either a size-shaped failure (`502`/`504`
timeout, `200` with no data, resource limits exceeded) that persisted even
after the batch had been halved down to one repository, or a failure that
halving could not have fixed (`403`, a `500`/`503` outage), which aborts at
once. The message reports the status or cause and ends with the matching
next step — a smaller `--graph-batch`, retry later, or check the token's
permissions — so read it rather than assuming "retry later" (see
[GraphQL prefetch batch size](#graphql-prefetch-batch-size)).

The two are separate codes because the remedy differs: `4` means rotate or fix
the token, `3` usually means retry later.

## Remediation

The `remediate` subcommand is the in-tool counterpart to the report: it runs the
same collection, then switches on each selected security feature wherever a
repository has it **confirmed off**. Only the offenders the report already
surfaces are acted on — repositories whose state could not be read are counted
as *unknown* and are never written to, so remediation never blind-writes.

It is **dry run by default** (these are privileged writes); pass `--apply` to
make changes. Each run collects afresh, so `--apply` acts on what it finds
then, not on the plan an earlier dry run printed. A single **write-capable**
token (from `--token-env`, default `GITHUB_TOKEN`) drives both the read and the
writes across every configured organisation, so it bypasses the per-org
read-only `token_env` in the config.
[The `remediate` subcommand](#the-remediate-subcommand) under Token permissions
lists the scopes and permissions it needs, by category.

Before it collects anything, a dry run warns when a classic PAT could not make
the changes it previews: one without `repo` or `public_repo` could make none of
them (bar the CodeQL cleanup's deletions, which `security_events` also
permits), and one with `public_repo` alone cannot change private repositories.
Beneath each category's preview, it also names the targets whose repository
the token's account does not administer, since GitHub may refuse those writes;
they stay in the preview and its counts, and `--apply` still attempts them.
During `--apply`, once three writes in a row in one category are refused with
the same `403` or `404` answer, that category writes nothing more in that
organisation: its remaining targets are reported as skipped, naming the
refusal, and count as neither changed nor failed. A write that succeeds in
between, even one step of a target's several, ends the run. The next category,
and the next organisation, start afresh.

```bash
# Token scopes and permissions: see "The remediate subcommand" under
# Token permissions.
source ~/.secrets.github.classic.god   # exports $GITHUB_TOKEN

# Dry run (default): preview every change, touch nothing.
uvx github-security-report remediate --org lfreleng-actions

# Apply: enable every remediable feature that is off, across all configured orgs.
uvx github-security-report remediate \
  --config ~/.config/github-security-report/config.json --apply

# Limit to specific categories (repeatable).
uvx github-security-report remediate --org lfreleng-actions \
  --category codeql --category private_vulnerability_reporting --apply

# Limit to specific repositories, for any category (comma-separated and/or
# repeatable; `name` in any configured org, or `owner/name`).
uvx github-security-report remediate --org lfreleng-actions \
  --repos dependamerge,python-nss-ng --apply
```

`--repos` narrows the run itself, not just its output. Everything done per
repository (the feature probes, the batched prefetch, the CodeQL history walk
and every write) covers only the named repositories, so a targeted run skips
the bulk of a full one. The organisation-wide alert sweeps are the exception:
each is a single org-bulk request, so its cost follows the organisation's open
alert backlog rather than its repository count. It combines with
`--category`. Every name is checked against every configured organisation
before anything is written: a name that matches no repository (almost always
a typo), or one that matches only repositories the configuration excludes
(the `exclude` list, archived, fork, template or test), stops the run with
exit code 2 and says which. A bare name excluded in one organisation but in
scope in another runs against the in-scope one only; naming a repository never
brings an excluded one back. A named repository is opted in to every
category's `exclude` and `exclude_tests` patterns for the run, since naming it
is the request (see [Per-category exclusions](#per-category-exclusions)). A
`--repos` value that names nothing also stops
the run, rather than falling back to every repository. The run then collects
exactly the repositories that check validated, without listing the
organisation again, and prints `Limited to:` beneath its heading.

The remediable categories are the features with a documented enablement
endpoint:

| `--category` | Enables |
|---|---|
| `codeql` | CodeQL default setup (provisioned asynchronously) |
| `secret_scanning` | Secret scanning |
| `dependabot_alerts_enabled` | Dependabot vulnerability alerts |
| `dependabot_updates_enabled` | Dependabot security updates (plus alerts) |
| `private_vulnerability_reporting` | Private vulnerability reporting |
| `auto_merge` | The repository's "Allow auto-merge" setting |
| `code_quality` | GitHub Code Quality, per language (named only; billed) |
| `codeql_stale_configurations` | Stale CodeQL cleanup (named only; deletes) |

Qualitative findings (Scorecard, zizmor, open Dependabot alerts, cooldown,
release freshness/mutability) are reported but not auto-remediated. Dependabot
malware alerts are not remediable either: GitHub exposes no API that reads or
switches on the feature, so `remediate` leaves it out until one exists (see
[ADR-0008](docs/adr/0008-dependabot-malware-alerts.md)). Remediation
is organisation-scoped (`--scope org`, the default and only supported scope).

The last two run **only when named** with `--category`, and the no-argument
run never includes them: `code_quality`, because GitHub bills it,
and `codeql_stale_configurations`, because it deletes data.

### Enabling GitHub Code Quality

GitHub Code Quality is billed per active committer and uses GitHub Actions
minutes, so switching it on is a spending decision a routine run must not
make:

```bash
# Preview: each repository with the languages it would get.
uvx github-security-report remediate --org lfreleng-actions \
  --category code_quality

# Apply.
uvx github-security-report remediate --org lfreleng-actions \
  --category code_quality --apply
```

It acts on the rows of **Code Quality**, the Disabled and Partial
repositories. Each one is configured for the union of the languages its
setup already analyses and the ones its Linguist languages make applicable,
so a write never drops a configured language; the dry run names them, as in
`dependamerge (python, javascript-typescript)`. Not applicable and Unreadable
repositories are never written. GitHub provisions the first analysis
asynchronously. A `409` (an update already in progress), a `403` (an archived
repository, or Code Quality not allowed for it) or a `422` fails that
repository only and names the cause. The token needs the classic `repo`
scope, or a fine-grained token's Administration: write (see
[The `remediate` subcommand](#the-remediate-subcommand)). See
[ADR-0006](docs/adr/0006-github-code-quality.md) for the reasoning.

### Cleaning up stale CodeQL configurations

This category is **destructive**, so it runs only when named:

```bash
# Preview: which configurations would go, and which are refused and why.
uvx github-security-report remediate --org lfreleng-actions \
  --category codeql_stale_configurations

# Apply.
uvx github-security-report remediate --org lfreleng-actions \
  --category codeql_stale_configurations --apply
```

It acts on the rows of **CodeQL: Stale Configurations**, according to their
cause:

<!-- markdownlint-disable MD013 -->

| Cause | Action |
| ----- | ------ |
| Default setup disabled; workflow removed; superseded by default setup; superseded within its workflow; language removed from default setup | **Delete** the configuration: it can never upload again |
| Workflow disabled after inactivity | **Re-enable** the workflow, restoring the scan |
| Analyses failing, default setup changing state or not uploading, uploaded outside GitHub Actions, workflow disabled by hand, active but not uploading, or state unreadable | Listed as skipped, with its cause; needs a person |

<!-- markdownlint-enable MD013 -->

"Analyses failing" is reported only while the setup still exists and still
runs. When the setup is gone or blocked (default setup off or no longer
listing the language, workflow removed, superseded by default setup) that
cause stands even if the newest attempt errored: default setup drops a
language whose last run found no code for it, and that run uploads an error,
but nothing can upload under the category again, so there is no run to fix.

Deleting removes a configuration's analyses, which clears GitHub's *"Code
Scanning results may be out of date"* warning but also removes its alert
history. A deletion is therefore **refused**, in a dry run as in an apply,
when:

- no current configuration scans its language: the stale results are then
  the only record of it, so add scanning for the language first (the refusal
  names it, and **CodeQL: Language Coverage** lists the gap). A language
  default setup itself dropped is exempt: nothing lists it as a gap, so
  nothing would ever call for scanning it again;
- it would help close an open alert. This is judged across **every deletion
  planned in the repository**, not one at a time: an alert held by two stale
  configurations would close if both went, so both are refused, although
  neither holds it alone. An alert also reported by a live configuration
  blocks nothing;
- the repository's open alerts cannot be read.

Refusals are listed beside the work done and do not fail the run. So is every
row left for a person: each is listed as skipped, with its cause, so an
operator can see what remains. Deletion is paced at one request a second
across the whole run, as GitHub asks of mutating requests, and is resumable:
an interrupted run's next pass picks up the remaining analyses. GitHub answers
requests it will not authorise with `404`, so a deletion's `404` counts as
already done only once the analysis also reads back as gone; a token that may
not delete fails instead of reporting a cleanup that never happened. The token
needs the classic `repo` scope (see
[The `remediate` subcommand](#the-remediate-subcommand)). See
[ADR-0005](docs/adr/0005-codeql-configuration-cleanup.md) for the reasoning.

## Bulk Remediation Scripts

The standalone scripts below predate the `remediate` subcommand and remain for
ad-hoc, single-feature runs. For most workflows, prefer `remediate` above.

The report ends with **nag lists** — repositories where a supported feature is
switched off. Where GitHub exposes the relevant toggle through its REST API,
the [`scripts/`](scripts/) directory ships standalone helpers that clear a whole
nag list in one pass instead of clicking through each repository's settings.
They reuse the tool's own scoping rules
([`src/github_security_report/scope.py`](src/github_security_report/scope.py)),
so they act on exactly the repositories the report does. See
[`scripts/README.md`](scripts/README.md) for full details.

Each script is a self-contained [PEP 723](https://peps.python.org/pep-0723/)
program: `uv run` resolves its inline dependencies on the fly — no project
install required.

### `enable_dependabot_security_updates.py`

Enables **Dependabot security updates** (and the prerequisite alerts) across an
organisation, clearing the "Dependabot: Security Updates" nag list. It reads
the current state of each repository, enables the feature where it is off, and
verifies the result.

```bash
# The token needs the classic `repo` scope from an account with admin access
# to each repository, plus `read:org` to enumerate them. See "Token
# permissions".
source ~/.secrets.github.classic.god   # exports $GITHUB_TOKEN

# Dry run (default): preview every change, touch nothing.
uv run scripts/enable_dependabot_security_updates.py \
  --config ~/.config/github-security-report/config.json

# Apply: switch the feature on for every in-scope repository.
uv run scripts/enable_dependabot_security_updates.py \
  --config ~/.config/github-security-report/config.json --apply
```

`--config` reads the organisation name and exclusions straight from the
reporting tool's JSON config, so the script and the report never drift. The
operation is **dry-run by default** (these are privileged writes) and reversible
via `DELETE /repos/{owner}/{repo}/automated-security-fixes`.

## Development

```bash
uv sync --extra dev
uv run pytest
uv run ruff check src/ tests/
```

The fuzz harnesses exercise config loading, repository selection and pattern
matching, plus Markdown and Slack text escaping. With Atheris available, run
one from the repository root with `python tests/fuzz/fuzz_renderers.py`;
seeds are included automatically when no input file is supplied.
