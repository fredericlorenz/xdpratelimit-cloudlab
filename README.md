# RSS-steered XDP eviction lab

This public repository contains the CloudLab profile, XDP limiter, traffic generator, and reproducible experiments for RSS-steered LRU eviction and its mitigations.

- [CloudLab runbook](cloudlab/README.md): setup, trial execution, and evidence checks.
- [Known-key attacks](configs/cloudlab/mlx5/known-key/README.md): eviction with the victim's RSS key, from the capacity boundary and steering advantage to sustained bypass and client service.
- Unknown-key attacks, where the attacker lacks the RSS key and does not know which queue a flow lands on:
  - [Admission based](configs/cloudlab/mlx5/no-key/README.md): evicting the target without the limiter settings either, learned only from whether one owned flow is admitted.
  - [Timing based](configs/cloudlab/mlx5/timing/README.md): what drives the blind-candidate RTT shift and whether the ranked candidates evict the target, on the LAN and behind emulated WAN paths.
- [Mitigation studies](configs/cloudlab/mlx5/mitigations/README.md): sender validation, protected penalty table, and penalty sketch configurations.
- [Limiter guide](victim/ratelimit/README.md): map modes, protection mechanisms, build, and inspection.
- [Traffic generator guide](attacker/trafficgen/README.md): traffic profiles and RSS prediction.

Use the isolated experiment link for lab traffic. The controller checks that both CloudLab checkouts are clean and at the same commit before a trial.
