# Phase 0 Report: Environment Inspection & Compatibility Analysis

## Hardware & OS
- **OS:** Windows 11 Home Single Language (`26H2`, Build `26300.10075`, `amd64`)
- **CPU:** Intel Core Ultra 5 125U (`14` logical processors)
- **RAM:** `15.49 GB` total physical RAM (`0.37-1.04 GB` free when Docker Desktop VM held `~7.50 GiB`)
- **Disk:** `C:\` (`56.09 GB` free / `274.84 GB`), `D:\` (`100.76 GB` free / `200.00 GB`)

## Verified Toolchain
- **Java:** Eclipse Temurin JDK `21.0.13.1` LTS (`JAVA_HOME` configured, ahead of JDK `26.0.1`)
- **Maven:** Apache Maven `3.9.16`
- **Python:** `3.12.7` (default on PATH), `uv 0.13.6`
- **Node.js / npm:** `v24.21.0` / `11.19.0`
- **Git / GitHub CLI:** `git 2.55.0.windows.3` / `gh 2.106.0`
- **Containers & Cloud:** Docker `29.8.0`, Compose `v5.5.1`, WSL `2.7.14.0`, `kubectl v1.36.1`, Terraform `v1.16.3`, AWS CLI `2.36.49`
- **Network & Browsers:** Nmap `7.80` + Npcap `0.9982` (`RUNNING`), Chrome `158`, Edge `158`

## Key Mitigations Applied in Phase 1
1. Standardized Java target on Temurin JDK 21 LTS rather than JDK 26.
2. Pinned Python workspace to `>=3.12,<3.13` via `uv`.
3. Configured `docker-compose.yml` with strict `mem_limit` caps and Compose `profiles`, plus named Docker volumes outside OneDrive.

