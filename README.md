# Protet Runtime Monitor — GitHub Action

Runtime security for CI/CD build sessions. Add **three lines** to any job; Protet
watches every process the job launches, ships the execve stream to the cloud, and
returns a **malicious / benign** verdict for that build.

```yaml
- uses: protet/monitor@v1
  with:
    token: ${{ secrets.PROTET_TOKEN }}
```

That's it. Your existing build steps run **completely unchanged** — nothing to wrap.

## How it works

- The `uses:` step turns on **system-wide execve capture** (`auditd`) and starts a
  **background streamer**. It returns immediately; your build steps run as normal.
- As the build runs, the streamer ships each execve **live** to the cloud ingress
  (`/v1/ingest`) as a Protet `exec` event (`cmd = "<binary> <args>"` — the same wire
  format the on-cluster Tetragon collector emits). Nothing is batched to the end and
  **nothing is truncated**: if the gateway is briefly unreachable, events spill to disk
  and are retried; anything still undelivered by the end is reported, never silently
  dropped. (The token you configure is a long-lived *refresh* token; the streamer trades
  it for short-lived access tokens and refreshes them automatically — nothing you manage.)
- The cloud scores the stream (windowing → StarEncoder → classifier → explainability) and
  emits OCSF Detection Findings. The post step closes the session, reads the verdict back
  over the **same token** (a durable, session-filtered findings stream), and reports it —
  including the exact **flagged command chain**.

No source, artifacts, or build output leave the runner — only the sequence of commands.

**Runner requirements:** Linux, `sudo`, and `auditd` (auto-installed) — works out of the
box on GitHub-hosted `ubuntu-*` runners. macOS/Windows and locked-down self-hosted runners
without `auditd` are not yet supported (the step degrades to a warning, never a build
failure). A distro-agnostic eBPF capture (no install) is on the roadmap — a
[spike](docs/ebpf-spike-results.md) has confirmed eBPF `execve` capture loads and works on
GitHub-hosted runners, so it slots in behind the same pluggable capture interface.

**One token, both directions.** The same `token` authenticates sending events *and* reading
the verdict back — nothing else to configure. The findings feed is durable (short retention +
resume), so the verdict is never missed, and many subscribers can read it at once (this run,
your dashboard, a SIEM).

## Inputs

| input | required | default | |
|---|---|---|---|
| `token` | yes | | Protet token (repo secret) — **one token**: sends events and reads the verdict back |
| `environment` | no | `prod` | Protet cloud target (prod); set `gateway-url` + `app-url` for on-prem |
| `gateway-url` / `app-url` | no | | Override for **on-prem / self-hosted / air-gapped** deployments |
| `github-token` | no | auto | PR comment — defaults to the run's built-in `GITHUB_TOKEN`, nothing to pass (just add `permissions: pull-requests: write`) |
| `fail-on-malicious` | no | `false` | Fail the job when a malicious window is detected |

### Targets

```yaml
environment: prod                 # Protet cloud (prod)
# — or — self-hosted / on-prem:
gateway-url: https://protet.internal.acme.com
app-url:     https://protet-app.internal.acme.com
```

## Reporting

**Every run** writes a **job summary** — verdict, delivery, and on a malicious verdict the
alert description and the exact **flagged command chain** (the top command always; the full
beam-searched chain on entitled plans).

A **PR comment is posted only when the verdict is malicious** — clean runs leave the PR quiet.
If an earlier run already commented and the build is since fixed, that comment is updated in
place to the clean verdict rather than left as a stale 🔴 (it's never re-created once resolved).
No token to pass — just add `permissions: pull-requests: write` to the job. Set
`fail-on-malicious: "true"` to gate the merge.

## The `compromised-build` demo

The demo runs two jobs. The second injects a supply-chain postinstall chain (curl|bash
dropper, miner fetch, `/dev/tcp` reverse shell, base64 exec). Every network op targets
`127.0.0.1:1` (refused) and each line is `|| true`, so **nothing actually executes** — but
auditd still captures the command strings, which is what Protet scores. Detection keys on
intent in the command stream, not on the payload succeeding.

<!-- PR demo: Protet posts the verdict as a comment on this PR -->
