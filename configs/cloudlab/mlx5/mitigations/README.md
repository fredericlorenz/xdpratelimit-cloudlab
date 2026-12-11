# Sender-validation experiments

`sender-validation.yaml` compares eviction with validation off/on across 30 fresh
maps per condition. Verification checks chaff rejection, one consumed target permit
and exact packet accounting.

The focused isolated-link configs use the same controller. For example:

```sh
python3 scripts/run_trial.py \
    --victim USER@VICTIM \
    --attacker USER@ATTACKER \
    --config configs/cloudlab/mlx5/mitigations/sender-validation-admission.yaml
```

Each focused condition has five fresh maps:

| Config | Question |
|---|---|
| `sender-validation-admission.yaml` | Can three reply-capable sources gain state? |
| `sender-validation-replay.yaml` | Which cookie replays are accepted before expiry? |
| `sender-validation-budget.yaml` | Does the shared control budget enforce rate and burst? |
| `sender-validation-handshake.yaml` | What is exchange latency on the isolated link? |
| `sender-validation-hot-path.yaml` | What is the existing-source XDP cost? |

The handshake result is link-local latency. The hot-path result is paired
`BPF_PROG_TEST_RUN` time, not NIC throughput.

## Penalty-sketch experiments

Run each `penalty-sketch-*.yaml` with the controller command above, replacing the
config path. Every attack trial uses a fresh map and records its sketch seed.

| Config | Question | Conditions |
|---|---|---|
| `penalty-sketch-eviction.yaml` | Does the sketch prevent an early pass after steered LRU pressure? | Sketch off/on, 20 runs each |
| `penalty-sketch-fresh-sources.yaml` | How many synthetic first packets are rejected as width changes? | 3 rows, 4 widths, 20 runs each |
| `penalty-sketch-layout.yaml` | Which row layout works best at 4096 timestamp cells? | 1, 2 or 4 rows, 20 runs each |
| `penalty-sketch-validation.yaml` | Does the sketch change outcomes after validation rejects chaff? | Validation alone/with sketch, 20 runs each |
| `penalty-sketch-hot-path.yaml` | How does existing-source cost grow with depth? | 1–4 rows, 5 runs of 20 paired rounds each |
| `penalty-sketch-contention.yaml` | How often does the guard reject concurrent packets? | 1, 2, 4 or 8 CPU threads; one shared source or separate sources; 5 runs each |

For fresh-source trials, burst 1 and one packet per synthetic identity make
`sketch_chaff_rate_drops` a collision-drop count; inspect `sketch_busy_drop`
separately. The layout trial holds timestamp-cell count fixed, while guard memory
varies. Hot-path results use `BPF_PROG_TEST_RUN` on CPU 0 with a fixed seed; they
do not measure NIC throughput or real benign-user fairness.
The contention study makes individual concurrent `BPF_PROG_TEST_RUN` calls on
different CPUs against one program and shared maps, alternating sketch off/on.
It records guard-busy and state-contention drops. Wall time includes syscall
overhead; it is not NIC throughput. At the fixed seed and width, the eight
separate sources occupy different first-row guard columns.
The verifier reports other drops separately; concurrent use of one source can
also exhaust its ordinary rate allowance.
Report `protected` separately from `retained`: retention may simply mean chaff
failed to evict the target, especially with sender validation enabled.
