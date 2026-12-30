# Protet Monitor

A security monitor for GitHub Actions jobs. It detects malware, malicious npm packages, poisoned actions and supply chain attacks while the job runs, from what the job actually does, including network egress, and gives each monitored job a verdict in the job summary: **malicious**, **benign**, **unverified** or **unsupported**, with the flagged commands when a job is malicious. Add one step to a job; your build steps run unchanged.

Looking for something like Harden-Runner? [Harden-Runner or Protet Monitor?](https://protet.io/compare/harden-runner?utm_source=github-action&utm_medium=readme) Protet Monitor watches each job and reports a verdict in the job summary. It detects; it does not block network traffic.

> **Preview.** Built and tested on GitHub-hosted Ubuntu runners with npm builds.

## Learn more

- [Install the Action](https://protet.io/docs/install/github-action?utm_source=github-action&utm_medium=readme): token, workflow step, inputs and verdicts.
- [Quickstart](https://protet.io/docs/getting-started?utm_source=github-action&utm_medium=readme): account, token and the three ways to use Protet.
- [Catch a malicious npm build in GitHub Actions](https://protet.io/research/detect-malicious-npm-build-github-actions?utm_source=github-action&utm_medium=readme): walkthrough with the demo runs.
- [Compliance mapping](https://protet.io/compliance?utm_source=github-action&utm_medium=readme): where build-job monitoring fits DORA, FINMA, NIS2 and the OWASP CI/CD risks.

## The Action and the full product

The Action watches one job on a GitHub-hosted runner. It is a way to see how Protet works: the verdict
and the flagged commands show up in the job summary.

Protet itself watches the jobs on your self-hosted GitLab runners, in your own cluster and designed for
air-gapped use, with no `.gitlab-ci.yml` changes. A sensor on each node records what the jobs execute,
and the verdict and the explanation of a flagged job go to your SIEM as OCSF findings.

- [Protet for GitLab CI](https://protet.io/gitlab?utm_source=github-action&utm_medium=readme)
- [Self-hosted and air-gapped](https://protet.io/self-hosted?utm_source=github-action&utm_medium=readme)
- [Pricing](https://protet.io/pricing?utm_source=github-action&utm_medium=readme): the free hosted plan has 100 build sessions a month, no card required.
- [Protet Intel](https://protet.io/intel?utm_source=github-action&utm_medium=readme): the npm packages Protet confirmed as malicious, with their evidence.

Notes for the Action:

- Add the step to each job you want checked, as the first step after checkout. Commands that run
  before it are not observed.
- Pull requests from forks get no repository secrets, so they report unverified. Their code is checked
  when it runs in a build after merge.

## Usage

Add the step before your build steps:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: protet/monitor@v2
        with:
          token: ${{ secrets.PROTET_TOKEN }}
      - run: npm ci
      - run: npm test
```

Create a free account at [protet.io/signup](https://protet.io/signup?utm_source=github-action&utm_medium=readme), create a token in the dashboard and store
it as the repository secret `PROTET_TOKEN`.

The verdict is written at the end of the job, by the Action's post step. The step waits for the verdict for up to 5 minutes.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `token` | yes | | Protet token. The same token sends events and reads the verdict back. |
| `fail-on-malicious` | no | `false` | Fail the job when the verdict is malicious. |
| `comment` | no | `false` | Post the verdict as a pull request comment, updated in place by later runs. Needs `pull-requests: write`. Skipped, with a note in the job summary, for pull requests from forks. In a public repository the comment carries only the verdict and a link to the run, never the flagged commands; they stay in the job summary. |
| `github-token` | no | `github.token` | Used to post the pull request comment. |
| `gateway-url` | no | | Ingest and verdict endpoint of a self-hosted Protet. |
| `app-url` | no | origin of `gateway-url` | Control-plane endpoint, used only to refresh access tokens. When only `gateway-url` is set, this defaults to its origin, so the token is never sent to protet.io. |

The Action declares no step outputs.

## Where the verdict appears

- The job summary: the verdict, how many events were delivered and, for a malicious verdict, the
  flagged commands. Values that look like secrets are redacted.
- The log of the post step.
- A pull request comment, when `comment: true`: the verdict and, in a private repository, the flagged commands (secrets redacted by pattern, as before). In a public repository, or whenever the repository's visibility cannot be read from the GitHub API (`GET /repos/{repo}` with `github-token`), only the verdict and a link to the run. The visibility comes from the API, never from the event file, which the job can rewrite.
- The job status, when `fail-on-malicious: true` and the verdict is malicious.

| Verdict | Meaning |
|---|---|
| malicious | Suspicious activity was detected in the build. |
| benign | The build was checked and nothing suspicious was found. |
| unverified | No verdict could be confirmed. This is never a clean result. |
| unsupported | The runner cannot be monitored, so the build was not checked. |

By default the job passes whatever the verdict. An error in the Action itself always reads
unverified, never benign.

## Runner requirements

- Linux x86_64 with passwordless `sudo` and a kernel with BTF. GitHub-hosted `ubuntu-22.04`,
  `ubuntu-24.04` and `ubuntu-latest` runners qualify.
- Network access to GitHub releases (a one-time download of about 80 MB) and to the Protet endpoint.

On a runner that is not Linux x86_64 or has no passwordless `sudo`, the verdict is **unsupported**. If
Tetragon cannot be set up, for example without access to GitHub releases or without BTF, the verdict is
**unverified**. Either way a warning says why, and your build is not affected.

## How it works

1. The Action installs [Tetragon](https://github.com/cilium/tetragon) 1.7.0, checksum verified, and
   starts it with the policy in [`policy/`](policy/).
2. A background process sends the events of your build to Protet while it runs. Events that cannot be
   delivered right away are retried; anything still undelivered at the end is reported, never dropped
   silently.
3. The post step ends the session, stops Tetragon, waits for the verdict and writes it to the job
   summary.

## What is collected

The policy records process start and exit, outgoing TCP connections and DNS lookups, and nothing else.

| Collected | Details |
|---|---|
| Process start and exit | Executable, full command line, working directory, process and user ids, credentials and namespace identifiers, start and exit times, parent process. |
| Network connections | Destination address and port of each outgoing TCP connection. |
| DNS lookups | The DNS query messages your build sends, which contain the names looked up. |

File access, file contents, environment variables, memory, kernel and TLS events are not collected.

Only your build is observed: the processes started under the runner's job process, without the job
process itself, the Action (including its post step) and Tetragon. Everything else on the machine is
dropped on the runner. Command lines are sent as they are, so pass secrets through environment
variables rather than arguments.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Verdict unsupported, "this runner OS is not supported" or "architecture" | Use a Linux x86_64 runner. |
| Verdict unsupported, "passwordless sudo" | The runner has no passwordless `sudo`. |
| Verdict unverified, "downloading Tetragon", "checksum", "unpacking Tetragon", "installing", "exited while starting" or "did not become ready" | Tetragon could not be set up: the runner cannot reach GitHub releases, the download was damaged, or the kernel lacks BTF support. Re-run the job; if it keeps happening, check egress to GitHub releases and the kernel. |
| Verdict unverified, "no Protet token was provided" | The `token` input is empty. Check that the secret exists and is available to the workflow; secrets are not passed to pull requests from forks. |
| Verdict unverified, "no process events were captured" | Nothing was observed in the build. Make sure the Action step runs before the build steps. |
| Verdict unverified, "event(s) could not be delivered" | The Protet endpoint was unreachable or refused the events. Check network egress and the token. |
| Verdict unverified, "no supported activity was observed" | The build did nothing the service can check. |
| Verdict unverified, "could not be reached" or "before the timeout" | The verdict did not arrive in time, or the connection to the verdict feed stayed down for roughly a minute. A connection that drops earlier is reopened automatically, with growing pauses between tries, and resumes where it stopped; each reconnect is written to the job log. Re-run the job. |
| Self-hosted Protet | Set `gateway-url`; set `app-url` too if the control plane is not on the gateway's origin. |

## Development

```sh
npm test
npm run lint
```

The Action has no dependencies and runs straight from `src/`, so there is nothing to build or bundle.

## License

Copyright 2026 Protet. Licensed under the [Apache License 2.0](LICENSE); see [NOTICE](NOTICE).

The Tetragon policy in `policy/` was written by Protet and is covered by the same license. Tetragon
itself is not included in this repository: it is downloaded at run time under its own Apache License 2.0.
