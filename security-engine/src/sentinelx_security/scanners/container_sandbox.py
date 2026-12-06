"""Phase 7 ephemeral non-root container isolation & resource-limit execution policies."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from sentinelx_security.scanners.models import safe_subprocess_env

try:
    import resource
except ImportError:  # Windows does not provide POSIX resource limits.
    resource = None  # type: ignore[assignment]


DEFAULT_WORKER_IMAGE = "sentinelx/security-worker:phase7"


@dataclass(frozen=True)
class SandboxPolicy:
    """Enforces non-root, capability-dropped, bounded-resource scanner isolation."""

    user: str = "10001:10001"
    cpus: str = "1.0"
    memory: str = "512m"
    pids_limit: int = 128
    read_only_root: bool = True
    cap_drop: tuple[str, ...] = ("ALL",)
    security_opt: tuple[str, ...] = ("no-new-privileges:true",)
    network_mode: str = "none"
    mount_docker_socket: bool = False
    tmpfs_size: str = "256m"
    timeout_s: int = 60

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["cap_drop"] = list(self.cap_drop)
        data["security_opt"] = list(self.security_opt)
        return data


def sandbox_policy_for_scan(scan_kind: str = "WHITEBOX", profile: str = "SAFE") -> SandboxPolicy:
    """Builds strict container sandbox defaults tailored by scan kind and profile."""
    kind = (scan_kind or "WHITEBOX").strip().upper()
    prof = (profile or "SAFE").strip().upper()

    network_mode = "none" if kind == "WHITEBOX" else "sentinelx-lab-net"
    if prof == "PASSIVE":
        return SandboxPolicy(
            cpus="0.5",
            memory="256m",
            pids_limit=64,
            network_mode="none",
            timeout_s=15,
        )
    if prof == "STANDARD":
        return SandboxPolicy(
            cpus="1.5",
            memory="768m",
            pids_limit=192,
            network_mode=network_mode,
            timeout_s=90,
        )
    return SandboxPolicy(
        cpus="1.0",
        memory="512m",
        pids_limit=128,
        network_mode=network_mode,
        timeout_s=45,
    )


def build_container_run_args(
    command: list[str],
    workspace_dir: Path,
    *,
    image: str = DEFAULT_WORKER_IMAGE,
    policy: SandboxPolicy | None = None,
    extra_env: dict[str, str] | None = None,
) -> list[str]:
    """Builds a hardened `docker run` argument vector with zero Docker socket access."""
    active_policy = policy or sandbox_policy_for_scan()
    if active_policy.mount_docker_socket:
        raise ValueError("Docker socket mounts inside scanner containers are forbidden")
    if not command:
        raise ValueError("Scanner container command must not be empty")

    resolved_workspace = workspace_dir.resolve()
    args: list[str] = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--user",
        active_policy.user,
        "--cpus",
        active_policy.cpus,
        "--memory",
        active_policy.memory,
        "--pids-limit",
        str(active_policy.pids_limit),
        "--network",
        active_policy.network_mode,
    ]
    if active_policy.read_only_root:
        args.append("--read-only")
    args.extend(["--tmpfs", f"/tmp:rw,noexec,nosuid,size={active_policy.tmpfs_size}"])
    for cap in active_policy.cap_drop:
        args.extend(["--cap-drop", cap])
    for opt in active_policy.security_opt:
        args.extend(["--security-opt", opt])

    sanitized_env = safe_subprocess_env(extra_env)
    for key in sorted(sanitized_env):
        if key in {"PATH", "HOME", "TMPDIR", "GIT_TERMINAL_PROMPT"}:
            args.extend(["-e", f"{key}={sanitized_env[key]}"])

    args.extend(["-v", f"{resolved_workspace}:/workspace:ro", "-w", "/workspace"])
    args.append(image)
    args.extend(command)
    return args


def build_host_preexec_limits(policy: SandboxPolicy | None = None) -> Callable[[], None] | None:
    """Returns a POSIX resource-limit preexec hook for subprocess isolation when supported."""
    if os.name != "posix" or resource is None:
        return None
    active = policy or sandbox_policy_for_scan()

    def _apply_limits() -> None:
        cpu_seconds = max(5, active.timeout_s)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

    return _apply_limits
