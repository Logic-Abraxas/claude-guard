# Contributing to Claude Guard

Thank you for helping improve **Claude Guard**! This guide explains how to test, structure, and submit contributions cleanly across WSL2/Linux and Windows.

## Architecture Principles

1. **Fail-Closed First**: Any error, timeout, missing firewall rule, or unverifiable check must block traffic rather than silently falling back to direct connections.
2. **Zero External Python Dependencies**: Both `guard/` (WSL2/Linux) and `windows/guard/` (Windows) rely strictly on the Python 3.9+ standard library (`tomllib` is optional; keep compatibility with Python 3.10 on Ubuntu 22.04).
3. **13-Point Cross-Platform Parity**: Both platforms share the exact same 13 check names (`gate.NAMES`), verified automatically by `tests/test_linux_guard.py`.
4. **Admin/User Trust Boundary**: Security-critical knobs (`[security]`, local daemon ports, managed settings, firewall rules) must only be writable by `root` (Linux) or `Administrators` (Windows).

## Running Tests Locally

### On Linux / WSL2
```bash
# Syntax checks
bash -n install.sh uninstall.sh guard/entry guard/launch guard/rules guard/project/network guard/project/distro-region packaging/deb/build-deb.sh
python3 -m py_compile guard/resolver.py guard/claude-guard guard/project/*.py windows/guard/*.py windows/run_*.py tests/*.py windows/tests/*.py

# Unit tests (Linux + cross-platform parity + offline Windows tests)
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s windows/tests -v

# Build a .deb package locally
bash packaging/deb/build-deb.sh
```

### On Windows (PowerShell)
```powershell
# Run Windows unit tests
python -m unittest discover -s windows\tests -v

# Run live firewall + fail-closed verification (after install.ps1)
powershell -ExecutionPolicy Bypass -File .\windows\verify-firewall.ps1
```

## Pull Request Checklist

- [ ] No personal paths, IPs, emails, API keys, tokens, or machine-specific binary caches committed.
- [ ] All Linux & Windows CI checks pass (`.github/workflows/ci.yml`).
- [ ] Security-sensitive changes document their trust boundary impact in `SECURITY.md` if applicable.
- [ ] New user-facing flags or config options are documented in `README.md`, `README.en.md`, and/or `windows/README.md`.
