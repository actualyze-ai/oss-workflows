# actualyze-ai/oss-workflows

Reusable GitHub Actions workflows that run CI, security scanning, and npm
releases for Actualyze's open-source repositories.

Each repository keeps thin caller workflows that point here by full commit
SHA. A change in this repository reaches a caller only when the caller
moves its pin, which Dependabot proposes as a pull request.

## Workflows

| Workflow                                                           | Runs                                                                                                                                                      | Caller triggers                                             |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| [`node-ci.yml`](.github/workflows/node-ci.yml)                     | `npm ci`, the check script, `npm audit signatures`, actionlint, zizmor                                                                                    | `pull_request`, `merge_group`, `push` to `main`             |
| [`codeql.yml`](.github/workflows/codeql.yml)                       | CodeQL advanced setup with `build-mode: none`                                                                                                             | `pull_request`, `merge_group`, `push`, weekly schedule      |
| [`dependency-review.yml`](.github/workflows/dependency-review.yml) | Blocks new vulnerable, denied, or disallowed-license dependencies                                                                                         | `pull_request`, `merge_group`                               |
| [`vuln-scan.yml`](.github/workflows/vuln-scan.yml)                 | The [dependency audit](#dependency-audit), `npm audit signatures` and a provenance check of every published version, with an issue on a scheduled failure | daily schedule, `workflow_dispatch`                         |
| [`release-npm.yml`](.github/workflows/release-npm.yml)             | Builds and checks the package, then publishes to npm (staged by default) and drafts the GitHub Release                                                    | `push` of a `v*` tag                                        |
| [`finalize-release.yml`](.github/workflows/finalize-release.yml)   | Checks the public npm version against the build record and publishes the draft Release                                                                    | `workflow_dispatch`                                         |
| [`compat-node.yml`](.github/workflows/compat-node.yml)             | Tests against the pinned, `latest`, and `next` host releases                                                                                              | daily schedule, `workflow_dispatch`                         |
| [`contract-tests.yml`](.github/workflows/contract-tests.yml)       | Runs the caller's contract tests against a live Actualyze endpoint                                                                                        | schedule, `workflow_dispatch`                               |
| [`scorecard.yml`](.github/workflows/scorecard.yml)                 | OpenSSF Scorecard, with results published and uploaded to code scanning                                                                                   | weekly schedule, `push` to `main`, `branch_protection_rule` |

Every workflow sets `permissions: {}` at the top and grants permissions per
job, checks out with `persist-credentials: false`, pins every action by
full commit SHA, and runs `step-security/harden-runner` in audit mode as
its first step.

### Caller permissions

A reusable workflow's jobs get at most the permissions of the calling job,
so each calling job must grant these:

| Workflow                | Permissions on the calling job                                                 |
| ----------------------- | ------------------------------------------------------------------------------ |
| `node-ci.yml`           | `actions: read`, `contents: read`, `security-events: write`                    |
| `codeql.yml`            | `actions: read`, `contents: read`, `packages: read`, `security-events: write`  |
| `dependency-review.yml` | `contents: read`                                                               |
| `vuln-scan.yml`         | `actions: read`, `contents: read`, `issues: write`                             |
| `release-npm.yml`       | `contents: write`, `id-token: write`                                           |
| `finalize-release.yml`  | `actions: read`, `contents: write`                                             |
| `compat-node.yml`       | `actions: read`, `contents: read`, `issues: write`                             |
| `contract-tests.yml`    | `contents: read`, `issues: write`                                              |
| `scorecard.yml`         | `actions: read`, `contents: read`, `id-token: write`, `security-events: write` |

A `vuln-scan.yml` caller that grants only `contents: read` fails to start,
because the job that reports a failed scheduled scan needs `actions: read`
and `issues: write`. The scan does not run on pull requests, so the
failure shows on its first run after the pin moves, scheduled or
dispatched, not on the pull request that moves it.

Do not pass `secrets: inherit`. Only `contract-tests.yml` takes a secret,
`ACTUALYZE_API_KEY`, and the caller passes it by name. The one exception
is a `contract-tests.yml` caller whose job reports the key missing when
it is passed by name (see [Contract tests](#contract-tests)).

### Inputs

| Workflow                | Input                         | Default                                  | Description                                                                         |
| ----------------------- | ----------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------- |
| `node-ci.yml`           | `node-versions`               | `'["24"]'`                               | JSON array of Node.js versions; the check job runs once per version                 |
|                         | `working-directory`           | `.`                                      | Directory holding `package.json` and `package-lock.json`                            |
|                         | `check-script`                | `check`                                  | npm script that builds, typechecks, lints, and tests                                |
| `codeql.yml`            | `languages`                   | `'["actions", "javascript-typescript"]'` | JSON array of CodeQL languages that analyze without a build                         |
|                         | `queries`                     | `security-extended`                      | Query suite run in addition to the defaults                                         |
| `dependency-review.yml` | `additional-licenses`         | empty                                    | Comma-separated SPDX identifiers permitted on top of `allowed-licenses.txt`         |
|                         | `allow-dependencies-licenses` | empty                                    | Comma-separated package URLs, such as `pkg:npm/name`, exempt from the license check |
| `vuln-scan.yml`         | `node-version`                | `24`                                     | Node.js version                                                                     |
|                         | `working-directory`           | `.`                                      | Directory holding `package.json` and `package-lock.json`                            |
|                         | `provenance-baseline`         | `.github/provenance-baseline.txt`        | Published versions without provenance, one `<version> <reason>` per line            |
| `release-npm.yml`       | `node-version`                | `24`                                     | Node.js version for the build job                                                   |
|                         | `additional-licenses`         | empty                                    | Comma-separated SPDX identifiers permitted on top of `allowed-licenses.txt`         |
|                         | `publish-mode`                | `staged`                                 | `staged` or `direct`; see [How a release runs](#how-a-release-runs)                 |
| `finalize-release.yml`  | `tag`                         | required                                 | Release tag, such as `v1.2.3`                                                       |
|                         | `release-workflow`            | `release.yml`                            | File name of the caller's workflow that calls `release-npm.yml`                     |
| `compat-node.yml`       | `host-packages`               | required                                 | Space-separated npm names of the host packages                                      |
|                         | `node-version`                | `24`                                     | Node.js version                                                                     |
|                         | `working-directory`           | `.`                                      | Directory holding `package.json` and `package-lock.json`                            |
|                         | `test-script`                 | `check`                                  | npm script run against each host channel                                            |
| `contract-tests.yml`    | `node-version`                | `24`                                     | Node.js version                                                                     |
|                         | `working-directory`           | `.`                                      | Directory holding `package.json` and `package-lock.json`                            |
|                         | `test-script`                 | `test:contract`                          | npm script that runs the contract tests                                             |

A repository that needs a license outside `allowed-licenses.txt` passes it
in `additional-licenses` to both `dependency-review.yml` and
`release-npm.yml`, and records why next to the caller.

A development-only dependency whose license is outside the list, such as a
build tool that is never shipped, can instead be exempted by package URL in
`allow-dependencies-licenses` to `dependency-review.yml`. The exemption
matches the package name at any version and skips only the license check;
vulnerability and denied-package checks still apply. List every package
URL the dependency adds, including platform-specific packages published
under their own names, and record the reason next to the caller.
`release-npm.yml` checks only what [an install brings](#policy-files), so it
needs no matching exemption.

## Calling a workflow

Pin the full commit SHA of this repository. A minimal CI caller:

```yaml
name: CI

on:
  pull_request:
  merge_group:
  push:
    branches: [main]

permissions: {}

jobs:
  ci:
    uses: actualyze-ai/oss-workflows/.github/workflows/node-ci.yml@<commit-sha>
    permissions:
      actions: read
      contents: read
      security-events: write
    with:
      node-versions: '["22", "24"]'
```

The release pair:

```yaml
# .github/workflows/release.yml
name: Release

on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  release:
    uses: actualyze-ai/oss-workflows/.github/workflows/release-npm.yml@<commit-sha>
    permissions:
      contents: write
      id-token: write
```

```yaml
# .github/workflows/finalize-release.yml
name: Finalize release

on:
  workflow_dispatch:
    inputs:
      tag:
        description: Release tag, such as v1.2.3
        required: true
        type: string

permissions: {}

jobs:
  finalize:
    uses: actualyze-ai/oss-workflows/.github/workflows/finalize-release.yml@<commit-sha>
    permissions:
      actions: read
      contents: write
    with:
      tag: ${{ inputs.tag }}
```

### Dependabot in a calling repository

Dependabot treats each pinned workflow file as its own dependency. Without
a group, a new tag here opens one pull request per caller workflow, so the
pins can end up on different commits. The `oss-workflows` group below
moves every pin to the same commit in one pull request. A maintainer
merges it by hand after reading this repository's diff between the old
and new commits. Every change to the workflows, `tools/` and the policy
lists here needs a release approver's review, and only release approvers
create tags. The group therefore skips the cooldown, and the pull request
arrives on the first Monday after a tag. The group has no `update-types`
limit, so a major version arrives in the same pull request.

The patterns match `actualyze-ai/oss-workflows/` followed by the workflow
path, which is how Dependabot names a pinned reusable workflow, and no
other repository.

Start from this configuration and keep a comment beside each
repository-specific choice.

```yaml
version: 2
# Every entry sets `commit-message`, so a pull request's title follows
# Conventional Commits (`build(deps): …`, `build(deps-dev): …`,
# `ci(deps): …`) instead of a prefix Dependabot infers from history.
# Every entry sets `labels`, so pull requests carry `dependencies` without
# the ecosystem label Dependabot adds by default. Create the label first,
# because Dependabot ignores a configured label that does not exist.
updates:
  # The package. The production and dev groups take minor and patch
  # updates, so a major version arrives in a pull request of its own.
  # The host group moves the host SDK packages together, majors included.
  # Security updates stay ungrouped, so each fix lands on its own.
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 10
    commit-message:
      prefix: "build"
      include: "scope"
    labels:
      - "dependencies"
    cooldown:
      default-days: 7
    ignore:
      # The type definitions track the oldest Node.js in engines.node.
      - dependency-name: "@types/node"
        update-types: ["version-update:semver-major"]
      # Exact pins that move by hand go here, each with its reason. An
      # entry that lists every update type stops version updates only, so
      # a security update for the package still opens a pull request.
    groups:
      # A dependency goes to the first group it matches. The
      # exclude-patterns keep each group's meaning independent of order.
      host: # name it after the host
        patterns: ["<host SDK packages>"]
      production:
        dependency-type: "production"
        update-types: ["minor", "patch"]
        exclude-patterns: ["<host SDK packages>"]
      dev:
        dependency-type: "development"
        update-types: ["minor", "patch"]
        exclude-patterns: ["<host SDK packages>"]

  # Actions and the reusable workflows pinned from actualyze-ai/oss-workflows.
  # The oss-workflows group moves every pin to the same commit in one pull
  # request, which a maintainer merges after reading the oss-workflows
  # diff. Release approvers review changes to oss-workflows' workflows and
  # create its tags, so its pins skip the cooldown.
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 5
    commit-message:
      prefix: "ci"
      include: "scope"
    labels:
      - "dependencies"
    cooldown:
      default-days: 7
      exclude:
        - "actualyze-ai/oss-workflows/*"
    groups:
      oss-workflows:
        applies-to: version-updates
        patterns:
          - "actualyze-ai/oss-workflows/*"
      github-actions:
        applies-to: version-updates
        patterns:
          - "*"
        exclude-patterns:
          - "actualyze-ai/oss-workflows/*"
      github-actions-security:
        applies-to: security-updates
        patterns:
          - "*"
```

A package without a host SDK drops the `host` group and the
`exclude-patterns` that name it.

### Contract tests

`contract-tests.yml` runs its job in the `contract-tests` environment,
which holds the `ACTUALYZE_API_KEY` secret and the `ACTUALYZE_BASE_URL`
variable. The workflow reads the variable from the environment. The
caller passes `ACTUALYZE_API_KEY` explicitly, and the key is expected to
come from the `contract-tests` environment. If a caller holds the key
only as an environment secret and the job reports it missing, that
caller can pass `secrets: inherit` instead of naming the secret; no other
caller passes `secrets: inherit`.

```yaml
# .github/workflows/contract-tests.yml
name: Contract tests

on:
  schedule:
    - cron: "53 6 * * *"
  workflow_dispatch:

permissions: {}

jobs:
  contract-tests:
    uses: actualyze-ai/oss-workflows/.github/workflows/contract-tests.yml@<commit-sha>
    permissions:
      contents: read
      issues: write
    secrets:
      ACTUALYZE_API_KEY: ${{ secrets.ACTUALYZE_API_KEY }}
```

### What a calling repository needs

| Setting                                           | Needed by                          | Configuration                                                                                                                                                                                                                                                                                               |
| ------------------------------------------------- | ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Environment `release`                             | `release-npm.yml`                  | Required reviewers from `oss-release-approvers`, self-review prevented, no admin bypass, deployments limited to `v*` tags                                                                                                                                                                                   |
| npm trusted publisher                             | `release-npm.yml`                  | The repository, workflow `release.yml`, environment `release`, allowed to stage publishes only, or also to run `npm publish` when the caller sets `publish-mode: direct`                                                                                                                                    |
| Environment `contract-tests`                      | `contract-tests.yml`               | Limited to the default branch; secret `ACTUALYZE_API_KEY`, which the caller passes, and variable `ACTUALYZE_BASE_URL`                                                                                                                                                                                       |
| `.github/provenance-baseline.txt`                 | `vuln-scan.yml`                    | Every published version that has no provenance, with the reason                                                                                                                                                                                                                                             |
| Dependabot alerts and Dependabot security updates | `release-npm.yml`, `vuln-scan.yml` | Both enabled in the repository's security settings. Alerts report an advisory against a dependency between releases, and security updates propose a fix when one is available. Without them, the first sign of an advisory is a failed release or daily scan from the [dependency audit](#dependency-audit) |
| `.github/audit-exceptions.txt`                    | `release-npm.yml`, `vuln-scan.yml` | Optional. Approved exceptions to the dependency audit, described in [Audit exceptions](#audit-exceptions)                                                                                                                                                                                                   |

## How a release runs

1. A release approver pushes tag `vX.Y.Z`; it must equal the `version` in
   `package.json`.
2. The **build** job, which has no `id-token` permission and no package
   cache, installs with `npm ci --ignore-scripts` and runs the
   [dependency audit](#dependency-audit), `npm audit signatures`, and the
   license check of the production tree before any dependency or package
   script runs. It then runs the dependencies' install scripts with
   `npm rebuild`, runs `npm run check`, packs the tarball, and uploads it
   with its SHA-256 as the `npm-package` artifact.
3. The **publish** job waits for approval in environment `release`. It
   first [checks that environment](#approval-check) and stops unless its
   settings require another person's approval. It also fails if a GitHub
   Release already exists for the tag. It downloads the
   tarball and checks its SHA-256 against the build job's output. With the
   default `publish-mode: staged`, it runs
   `npm stage publish <tarball> --ignore-scripts --provenance` on Node 24
   with npm 11.16 or later. With `publish-mode: direct`, it runs
   `npm publish` with the same flags instead. It installs no packages and
   checks out no code. Versions with a pre-release suffix use the `next`
   dist-tag. It then creates a draft GitHub Release with generated notes
   and no assets.
4. For a staged release, a maintainer runs `npm stage approve <stage-id>`,
   which needs 2FA. A direct release is public on npm as soon as the
   publish job finishes, so the `release` environment approval is the last
   human check before users can install it.
5. A release approver runs the caller's `finalize-release.yml` with the
   tag. It finds the successful release run for the tag commit, downloads
   that run's build record, and checks that:
   - the npm version is public, has a provenance attestation, and its
     `dist.integrity` matches the recorded tarball;
   - exactly one GitHub Release exists for the tag, and it is a draft;
   - the draft has no assets.

   It then publishes the draft and checks that the published Release
   still has no assets.

npm is the only distribution channel. The GitHub Release carries release
notes and no files, so there is no asset that could be replaced between
the checks and publication; install the package from npm and verify it as
described in [Verifying a release](#verifying-a-release).

### Approval check

Only the settings of the `release` environment make the publish job wait.
GitHub creates a missing environment without protection and drops a
reviewer team that loses access to the repository. The job would then
start without an approval. Before it does anything else, the job reads the
environment and fails unless all of these hold:

- it has at least one required reviewer
- it prevents self-review
- administrators cannot bypass its rules

The job also fails when it cannot read the environment. A re-run of the
job repeats the check. It does not check who the reviewers are or which
tags may deploy.

The caller grants no permission for this, because anyone can read the
environments of a public repository. In a private repository the
read needs `actions: read`, which this workflow does not request, so the
release stops.

To read the same settings before you push a tag:

```bash
gh api repos/<owner>/<repository>/environments/release --jq '.can_admins_bypass, .protection_rules'
```

## Dependency audit

[`tools/check-audit.mjs`](tools/check-audit.mjs) runs `npm audit` over
the calling repository's full dependency tree. Development, optional and
peer dependencies are included even when the repository's npm
configuration omits them, for example with `omit=dev` in `.npmrc` or
`NODE_ENV=production`. It reports every advisory of moderate or higher
severity that the repository has no exception for. It also reports when
npm cannot produce a complete report, for example when the registry is
unreachable.

| Where                        | A finding or an audit that cannot run                                       |
| ---------------------------- | --------------------------------------------------------------------------- |
| `release-npm.yml`, build job | Fails the build, so nothing is published                                    |
| `vuln-scan.yml`, daily       | Fails the scan. A scheduled run then opens or updates the `vuln-scan` issue |

Pull requests do not run the audit. `dependency-review.yml` blocks a pull
request that adds a denied dependency or one with a moderate or worse
advisory. An advisory published later against a dependency that no pull
request changed shows up as a Dependabot alert. When a fixed version is
available and fits the dependency tree, a Dependabot security update opens
the pull request that applies it. Security updates are the expected fix.
The exception file is for advisories they cannot resolve, within the limits
in [Audit exceptions](#audit-exceptions). In a development dependency that
neither ships nor runs in the release pipeline, an advisory that is not a
Known Exploited Vulnerability can be excepted, for example when it does not
affect how the repository uses the package, when it has no fixed version
yet or when its fix needs a major upgrade of the package that depends on
it.

The same audit runs locally from a package's repository root.

```bash
node <oss-workflows checkout>/tools/check-audit.mjs [--root <repository-root>] [--] [<directory>]
```

### Audit exceptions

An approved exception keeps an advisory from stopping a release or the
daily scan. The end of this section says which advisories may be excepted.
A calling repository lists approved exceptions in
`.github/audit-exceptions.txt`, one per line. Lines that start with `#` are
comments.

```text
# <GHSA-ID> <expires YYYY-MM-DD> <reason>
GHSA-3g3m-2fjr-6pw4 2027-02-15 Reassessed as low because glob's AbortSignal option is never used here (Dependabot alert #31)
```

- The GHSA ID is the one at the end of the advisory URL that `npm audit`
  prints.
- A line counts through its expiry date. An expired line fails the release
  build and the daily scan. So does a malformed line, or one that expires
  more than 90 days after the day of the run, which brings every exception
  back for review within 90 days.
- The audit prints each excepted advisory as a notice with a link to the
  repository's Dependabot alerts for it.
- The file and `.github` must not be symbolic links, because the review
  rule below protects the path.

The audit checks each line's format and expiry. Whether a finding may be
excepted is the reviewer's decision, so a release approver reviews every
change to the file. Add a `required_reviewers` rule for
`oss-release-approvers` with the file pattern
`.github/audit-exceptions.txt` to the repository's ruleset before the
first exception merges. CODEOWNERS alone does not require that review.
Most exceptions cover development dependencies that neither ship inside
the published package nor run in the release pipeline. An advisory in a
package that ships inside the published package, an advisory in build
tooling, which counts as shipped because it runs in the release pipeline,
and any Known Exploited Vulnerability can be excepted only when fixing it
is out of our control. That means the vulnerable code is vendored code we
cannot change, or no fixed release of the vulnerable package exists and we
cannot remove it from the dependency tree by dropping or replacing a
dependency. A fix that needs a major upgrade of one of our own dependencies
is within our control. Such an exception, like any Critical or High
finding, needs a written justification. Its line links the upstream issue
or advisory that tracks the fix or, for vendored code, the record that
explains why the code cannot be changed. Record the same reason on the
matching Dependabot alert, so the alert list and the file agree. When an
advisory has no Dependabot alert, link the record that tracks it from the
line.

## Policy files

| File                                           | Used by                                    | Format                                           |
| ---------------------------------------------- | ------------------------------------------ | ------------------------------------------------ |
| [`allowed-licenses.txt`](allowed-licenses.txt) | `dependency-review.yml`, `release-npm.yml` | One SPDX identifier per line                     |
| [`denied-packages.txt`](denied-packages.txt)   | `dependency-review.yml`                    | One package URL per line, such as `pkg:npm/name` |

The workflows read both files from this repository at the commit the caller
pinned, so a caller cannot edit them and a change reaches a caller with its
next pin update.

The license check in `release-npm.yml` evaluates each package's SPDX
expression: an `OR` expression passes when any branch is allowed, and an
`AND` expression only when every term is. Packages with no license, an
`UNKNOWN` license, or text that is not an SPDX expression fail. Every entry
in `allowed-licenses.txt` and `additional-licenses` must be a single SPDX
identifier; the check names any other entry and fails before it reads a
package.

The check covers the package and everything that installing it brings,
through `dependencies`, `optionalDependencies` and required peer
dependencies. npm also installs a package's optional peer dependencies
when the repository has them as development dependencies. Users of the
package do not get those from it, so the check leaves out what only they
bring and lists it in the log. A package that is also reachable another
way stays checked. The check fails when a required package is missing or
the `package.json` of a package it covers cannot be read.

## Verifying a release

For an npm package released through these workflows, in a project that
installs it:

```bash
npm audit signatures
```

To inspect one version's provenance directly:

```bash
npm view <package>@<version> dist.attestations --json
```

## Development

The CI workflow ([`ci.yml`](.github/workflows/ci.yml)) calls `node-ci.yml`
against the fixture package in [`fixtures/npm-package`](fixtures/npm-package),
so its workflow-lint job runs actionlint and zizmor over every workflow in
this repository. It also calls `dependency-review.yml` on pull requests and
runs the unit tests in [`tools/`](tools).
[`scheduled-vuln-scan.yml`](.github/workflows/scheduled-vuln-scan.yml)
calls `vuln-scan.yml` daily for `tools`, whose dependencies every npm
release build installs and runs, and for the fixture package. A finding in
either opens the `vuln-scan` issue.

[`license-checker-rseidelsohn`](https://github.com/RSeidelsohn/license-checker-rseidelsohn)
5.0.1 pins `@npmcli/arborist` 9.6.0, and npm's libraries under it ask for
versions of four packages with published advisories. The `overrides` in
`tools/package.json` move each one to a major version that has fixed
releases, with the floor at the first release that fixes every advisory
the project has published. The table links the advisory that sets each
floor. Remove an override once the ranges that every package asks for
exclude the affected versions.

| Override               | Asked for                              | Why this range                                                                                                                                                                                                                   |
| ---------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `glob` `^14.0.9`       | `^13` by `cacache` and two others      | No 13.x release fixes every advisory. 14.0.9 fixes [GHSA-c2rc-mfgr-7g6v](https://github.com/isaacs/node-glob/security/advisories/GHSA-c2rc-mfgr-7g6v), which affects every 14.x release before it                                |
| `minimatch` `^11.0.12` | `^10` by `@npmcli/arborist` and others | No 10.x release fixes every advisory. 11.0.12 fixes [GHSA-49wm-jrhm-7jr8](https://github.com/isaacs/minimatch/security/advisories/GHSA-49wm-jrhm-7jr8), which affects 11.0.3 through 11.0.11                                     |
| `tar` `^8.1.5`         | `^7` by `node-gyp` and `pacote`        | Every 7.x release is affected. 8.1.5 fixes [GHSA-qxp6-2fh7-hvwj](https://github.com/isaacs/node-tar/security/advisories/GHSA-qxp6-2fh7-hvwj), which affects 8.0.0 through 8.1.4                                                  |
| `undici` `^6.29.2`     | `^6.25.0` by `node-gyp` 12             | [6.29.2](https://github.com/nodejs/undici/releases/tag/v6.29.2) fixes four advisories in 6.29.1 and stays on the 6.x line that `node-gyp` 12 accepts. `node-gyp` asks for 8.x from 13.0.1, which `@npmcli/arborist` 10 brings in |

Run the same checks locally:

```bash
actionlint
zizmor .
(cd tools && npm ci --ignore-scripts && npm test && node check-audit.mjs --root .. tools)
(cd fixtures/npm-package && npm ci && npm run check && npm audit signatures)
```

[`codeql-analysis.yml`](.github/workflows/codeql-analysis.yml) calls
`codeql.yml` on this repository's own code, so CodeQL analyzes the
workflows and the JavaScript in `tools/` and the fixture package on every
pull request, on `main` and weekly.

[`.github/actionlint.yaml`](.github/actionlint.yaml) silences two actionlint
errors for GitHub features newer than actionlint 1.7.12: the
`job.workflow_repository` and `job.workflow_sha` contexts, and the
`$/` self-repository syntax.

## Maintenance

[`.github/dependabot.yml`](.github/dependabot.yml) keeps the pinned
actions and the npm packages in `tools/` and the fixture current. Two tool
versions in [`node-ci.yml`](.github/workflows/node-ci.yml) move by hand.
Check them at least once a quarter.

- The actionlint image is pinned by digest
  (`docker://rhysd/actionlint@sha256:… # 1.7.12`). Dependabot does not
  read `docker://` references. When actionlint has a newer release, also
  check whether the ignores in `.github/actionlint.yaml` are still needed.
- The zizmor version is the `version` input of both zizmor steps. Moving
  `zizmor-action` changes only that action's default, so the input keeps
  the binary where it is.

These commands print the latest versions and the digest to pin. Docker
Hub tags drop the leading `v` of the release tag.

```bash
tag="$(gh release view --repo rhysd/actionlint --json tagName --jq .tagName)"
echo "actionlint $tag"
curl -s "https://hub.docker.com/v2/repositories/rhysd/actionlint/tags/${tag#v}" | jq -r .digest
gh release view --repo zizmorcore/zizmor --json tagName --jq '"zizmor " + .tagName'
```

## Security

See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
