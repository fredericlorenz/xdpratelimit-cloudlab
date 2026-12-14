# RSS-steered XDP eviction lab

This public repository contains the CloudLab profile, XDP limiter, traffic generator, and reproducible experiments for RSS-steered LRU eviction and its mitigations.

- [CloudLab runbook](cloudlab/README.md): setup, trial execution, and evidence checks.
- [Mitigation studies](configs/cloudlab/mlx5/mitigations/README.md): sender validation, protected penalty table, and penalty sketch configurations.
- [Limiter guide](victim/ratelimit/README.md): map modes, protection mechanisms, build, and inspection.
- [Traffic generator guide](attacker/trafficgen/README.md): traffic profiles and RSS prediction.

Use the isolated experiment link for lab traffic. The controller checks that both CloudLab checkouts are clean and at the same commit before a trial.
