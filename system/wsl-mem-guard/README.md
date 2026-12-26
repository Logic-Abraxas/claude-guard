# Optional WSL2 High-Order Memory Guard (`networkingMode=mirrored`)

> **Opt-in system tuning**: `install.sh` and the `.deb` package intentionally do **not** modify host `/etc/sysctl.d/` or install this timer automatically.

## When You Need This

Under WSL2 with `networkingMode=mirrored` and heavy long-running workloads (e.g. large repos, ML/data pipelines, or tight `.wslconfig` memory caps), memory fragmentation can trigger `hv_netvsc` `order:8` (1 MB contiguous) allocation failures (`-12` / `ENOMEM`) during virtual NIC hotplug events, which in turn can deadlock the Linux kernel's `rtnl_lock` and leave newly spawned network-namespace processes (including headless Chrome) stuck in uninterruptible `D` state.

Claude Guard `v1.1.1+` already prevents probe avalanches automatically via exponential backoff (`gate.py` / `inner.py`) and a `D`-state Chrome circuit-breaker (`browser.py`). If you also want proactive kernel-level mitigation against high-order memory fragmentation, you can optionally install these files:

```bash
sudo install -m 0644 99-wsl-memory.conf /etc/sysctl.d/99-wsl-memory.conf
sudo sysctl --system
sudo install -m 0755 wsl-mem-guard.sh /usr/local/sbin/wsl-mem-guard.sh
sudo install -m 0644 wsl-mem-guard.service /etc/systemd/system/wsl-mem-guard.service
sudo install -m 0644 wsl-mem-guard.timer /etc/systemd/system/wsl-mem-guard.timer
sudo systemctl daemon-reload
sudo systemctl enable --now wsl-mem-guard.timer
```
