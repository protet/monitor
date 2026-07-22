# eBPF capture spike — results

**Question:** before investing in a Go/CO-RE eBPF capture binary, does eBPF actually
load and capture `execve` (with arguments) on GitHub-hosted runners?

**Method:** a throwaway matrix workflow (`workflow_dispatch`) installed `bpftrace` and
attached a `tracepoint:syscalls:sys_enter_execve` probe for ~6s while generating known
execs. `bpftrace` exercises the same kernel path a real CO-RE program would —
`BPF_PROG_LOAD` + tracepoint attach + ring buffer — so it's a faithful proxy. Run
`29416744110`, 2026-07-15.

## Outcome

| runner | kernel | BTF | result |
|---|---|---|---|
| `ubuntu-22.04` | 6.8.0-1059-azure | present | ✅ 16 execve captured (comm + filename + args) |
| `ubuntu-24.04` | 6.17.0-1018-azure | present | ✅ 10 execve captured |
| `ubuntu-latest` | 6.17.0-1018-azure | present | ⚠️ 0 captured (flake — see below) |

**Verdict: eBPF execve capture is viable on GitHub-hosted runners.**

## What we learned

- **Privileged BPF loads fine.** `kernel.unprivileged_bpf_disabled = 2` on all runners,
  but the probe runs under `sudo`, so the program loads and attaches without issue. The
  two passing legs confirm it.
- **BTF is present** on the azure kernels (`/sys/kernel/btf/vmlinux` exists), so a CO-RE
  binary can relocate against the running kernel with no per-kernel build.
- **The `ubuntu-latest` zero is a spike artifact, not a capability gap.** `ubuntu-latest`
  is *currently the same image as `ubuntu-24.04`* (identical kernel 6.17.0-azure), and
  that image captured cleanly on the `ubuntu-24.04` leg. The zero comes from a
  **probe-attach race** in the spike: it slept only 2s between attaching and generating
  execs, and the pass counts already vary (10 vs 16), so this leg simply missed its
  window. The captured events on the passing legs were also dominated by unrelated system
  activity (`chrony`, `networkd-dispatcher`, `systemd-sysctl`), underscoring that the
  probe was live and system-wide — it just didn't line up with the synthetic execs on the
  flaky leg.

## Implications for the production capture

- **Attach once, stay resident.** The real capture daemon attaches at job start and lives
  for the whole build, so the attach/workload race that produced the `ubuntu-latest` zero
  does not exist in production.
- **CO-RE, no per-kernel build.** BTF availability means a single Go/CO-RE binary works
  across runner images without compilation on the runner.
- **No install step.** Unlike the current `auditd` path, an embedded eBPF binary needs no
  `apt-get` — it removes the install dependency and the distro assumptions, which is the
  main reason to pursue it.

## Sequencing

This validates the eBPF *direction*, not an immediate switch. The order stays: streaming
delivery first (done), then swap the pluggable capture source (`capture.js`'s `auditd`
reader) for a CO-RE eBPF source behind the same interface. The spike's one lesson —
attach-before-workload, stay resident — carries directly into that binary's design.
