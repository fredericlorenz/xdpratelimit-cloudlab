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

## Protected timestamp-sketch experiment

`protpen-countmin-sketch.yaml` compares the LRU alone with sketch depth, width and
sender-validation conditions. Each has 20 fresh maps; the verifier records the
seed and distinguishes protected drops, overlap drops, retention and resets.

The paired existing-source cost can be measured on the victim with:

```sh
make -C victim/ratelimit benchmark
sudo taskset -c 0 victim/ratelimit/ratelimit_bench \
  victim/ratelimit/ratelimit.bpf.o 100000 20 3 4096
```

This benchmarks one existing source on one CPU. Native-XDP throughput and
multi-source fairness need separate measurements.
