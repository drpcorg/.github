# Trivy scan

A composite action that runs [Trivy](https://trivy.dev) under one policy for
every `drpcorg` repository. It scans a checked-out repository (`fs`) or a built
image (`image`) and reports the results in three places:

- the job summary, always;
- a comment on the pull request, updated on every push (it needs
  `pull-requests: write`);
- SARIF, sent to GitHub code scanning in public repos (it needs
  `security-events: write`) and kept as a 30-day run artifact in private ones.
  Private repos have no code scanning because GitHub Code Security is not
  enabled on our plan.

## Policy

- **What fails the check:** a `CRITICAL` or `HIGH` vulnerability that has a
  fixed version, in `gate: "true"` mode. Findings with no fix are listed but do
  not fail it.
- **Where the gate applies:** the pull request, push and weekly scans of each
  repository. Images that deploy workflows build are scanned after the push in
  `gate: "false"` mode: the result is reported but never blocks a deploy.
  Harbor (`registry.drpc.dev`) also scans every pushed image and alerts on it.
- **Exceptions:** add the ID to `.trivyignore` at the repository root, with
  `exp:YYYY-MM-DD` at most 90 days ahead and a comment above it saying why it
  cannot be fixed yet, with a link. When the date passes, the entry stops
  applying and the check fails again, so someone looks at it. An entry with no
  date, or a later one, fails the check.

```text
# Only reachable through the admin CLI; waiting for the upstream fix.
# https://github.com/drpcorg/<repo>/issues/123
CVE-2026-12345 exp:2027-03-01
```

Do not set `gate: "false"` or lower `severity` in a repository's own scan to get
a pull request through: use `.trivyignore`.

## Usage

Pin the action to a full commit SHA of this repository: the organization
requires it.

Repository scan (`.github/workflows/trivy.yml`). Use `runs-on: ubuntu-latest`
in public repositories:

```yaml
name: Trivy
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  trivy:
    runs-on: arc
    permissions:
      contents: read
      pull-requests: write
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: drpcorg/.github/actions/trivy@<sha> # main
```

Image scan in its own job after the build, report only. Give that job
pull-only registry credentials and no cloud, cluster or push secrets, and no
token permissions: it runs a third-party binary. It runs next to the deploy,
so it never delays or blocks it:

```yaml
jobs:
  build:
    outputs:
      image: ${{ steps.build.outputs.digest && fromJSON(steps.meta.outputs.json).tags[0] || '' }}
    steps:
      # ... docker/metadata-action (id: meta), then:
      - name: Build and push
        id: build
        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
        with:
          push: true
          tags: ${{ steps.meta.outputs.tags }}

  trivy:
    needs: build
    if: needs.build.outputs.image != ''
    runs-on: arc
    timeout-minutes: 15
    continue-on-error: true
    permissions: {}
    steps:
      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
        with:
          registry: registry.drpc.dev
          username: ${{ secrets.HARBOR_TRIVY_USERNAME }}
          password: ${{ secrets.HARBOR_TRIVY_PASSWORD }}
      - uses: drpcorg/.github/actions/trivy@<sha> # main
        with:
          scan-type: image
          target: ${{ needs.build.outputs.image }}
          gate: "false"
          comment: "false"
          sarif: artifact
```

In `drpcorg/infra`, call `.github/workflows/reusable-trivy-image.yml` instead
of writing this job by hand.

## Inputs

| Input           | Default         | Meaning                                                                   |
| --------------- | --------------- | ------------------------------------------------------------------------- |
| `scan-type`     | `fs`            | `fs` (repository dependencies) or `image`                                 |
| `target`        | `.`             | A path, or an image reference (`name@digest` is best)                     |
| `gate`          | `true`          | `false`: report only, never fail, even when the scan itself fails         |
| `severity`      | `CRITICAL,HIGH` | Severities to report and gate on                                          |
| `ignorefile`    | `.trivyignore`  | Ignore file, checked for `exp:` dates                                     |
| `skip-dirs`     | (none)          | Comma-separated directories to skip                                       |
| `name`          | the target      | Label for the summary, the pull request comment and the artifact          |
| `comment`       | `auto`          | `false` turns the pull request comment off                                |
| `sarif`         | `auto`          | `code-scanning`, `artifact` or `false`; `auto` picks by repo visibility   |
| `trivy-version` | `v0.77.0`       | Trivy release to install                                                  |

Outputs: `fixable`, `total` and `json` (the path of the JSON report).

Trivy itself comes from `aquasecurity/setup-trivy`, pinned to a SHA, and a
fixed release. Do not switch to tags: in March 2026 an attacker force-pushed
76 of the 77 `trivy-action` tags ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
