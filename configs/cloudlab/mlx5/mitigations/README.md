# Sender-validation experiments

Run the existing matched eviction comparison with `scripts/run_trial.py` and
`sender-validation.yaml`. It performs 30 fresh-map runs per condition and records either
verified outcome, so resets and retained state both remain in the denominator. The expected
pattern is more resets with validation off than on. The verifier requires all 512 chaff packets
to be rejected before allocation with validation on, exactly one consumed permit and state
insertion, and complete target and queue evidence.

The focused isolated-link configs use the same controller. For example:

```sh
python3 scripts/run_trial.py \
    --victim USER@VICTIM \
    --attacker USER@ATTACKER \
    --config configs/cloudlab/mlx5/mitigations/sender-validation-admission.yaml
```

Each condition has five fresh-map repetitions. `10.77.0.2`, `.3` and `.4` are temporary
lab-owned addresses on the sender interface and can receive replies. Replayed cookies are
recorded separately and never counted as independently reply-capable addresses.

Use `sender-validation-replay.yaml`, `sender-validation-budget.yaml`,
`sender-validation-handshake.yaml` and `sender-validation-hot-path.yaml` for the other focused
experiments.

| Condition | Expected evidence per run |
|---|---|
| Low-rate admission | Three completed handshakes and application replies; 6 control passes, 0 control drops, 3 consumed permits, 3 state insertions and 3 ordinary packets. |
| Cookie replay | Same-address replay before expiry is acknowledged. Different-address and expired replays are not. Two independent admissions remain required; 7 control passes, 0 drops, 2 consumed permits, 2 insertions and 2 ordinary packets. |
| Paced budget control | Eight requests below the configured rate; 8 control passes, 0 drops and no permits, state insertions or ordinary packets. |
| Bounded budget burst | Sixteen requests complete within one one-second interval; the four-packet burst passes exactly 4 and drops 12, without allocating state. |
| Protocol exchange latency | Thirty successful two-flight handshakes and paired application replies; 60 control passes, 0 drops, 1 consumed permit, 1 insertion and 30 ordinary packets. The archive separates the first admission from 29 exchanges after that source already has limiter state. |
| Established-source hot path | Twenty complete paired kernel-duration samples with validation off/on, each repeating 100,000 packets. |

The handshake measurement supports client-observed latency for this validation exchange on the
isolated CloudLab link. The paired `BPF_PROG_TEST_RUN` measurement supports only the difference
in kernel-reported processing duration for an existing source on the tested kernel and CPU. It
does not measure endpoint CPU use, NIC throughput, line-rate overhead, Internet latency,
application throughput or new-sender handshake processing inside XDP.

## Protected timestamp-sketch experiment

`protpen-countmin-sketch.yaml` compares the original shared-local LRU with an optional
bounded timestamp sketch. It sweeps one through four rows at 4096 columns, then four
widths with three rows, and includes a sender-validation combination. Each condition
has 20 fresh-map repetitions with a random sketch seed recorded in the attached
program's configuration evidence. The verifier distinguishes retained LRU state,
sketch-protected drops after eviction, overlap-guard drops and early passes after
reinsertion. Compare these outcomes together with map insertions and shadow counters;
retention caused by rejected chaff is not evidence that the sketch recovered debt.

The paired existing-source cost can be measured on the victim with:

```sh
make -C victim/ratelimit benchmark
sudo taskset -c 0 victim/ratelimit/ratelimit_bench \
  victim/ratelimit/ratelimit.bpf.o 100000 20 3 4096
```

That benchmark keeps one source and one CPU hot. It does not measure multi-source
cache misses, cross-CPU contention, or native-XDP throughput. The trial sweep measures
mitigation outcomes; a separate multi-source link-load measurement is needed for a
complete performance result.
