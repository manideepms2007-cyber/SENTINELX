"""Ephemeral non-root container isolation & resource-limit execution policies."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from sentinelx_security.scanners.models import safe_subprocess_env

try:
    import resource
except ImportError:  # Windows does not provide POSIX resource limits.
    resource = None  # type: ignore[assignment]


DEFAULT_WORKER_IMAGE = "sentinelx/security-worker:latest"
DEFAULT_QA_RUNNER_IMAGE = "sentinelx/qa-runner:latest"
_SAFE_CONTAINER_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,60}$")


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


def sandbox_policy_for_qa(
    job_type: str = "QA_FULL_SUITE",
    *,
    network_enabled: bool = True,
    timeout_s: int = 90,
) -> SandboxPolicy:
    """Builds a hardened non-root SandboxPolicy tailored for multi-step QA execution."""
    kind = (job_type or "QA_FULL_SUITE").strip().upper()
    bounded_timeout = max(10, min(int(timeout_s), 600))
    if not network_enabled or "WHITEBOX" in kind:
        network_mode = "none"
    else:
        network_mode = "sentinelx-lab-net"
    if "SELENIUM" in kind or "PLAYWRIGHT" in kind or "FULL" in kind:
        return SandboxPolicy(
            user="10001:10001",
            cpus="1.5",
            memory="768m",
            pids_limit=256,
            read_only_root=True,
            cap_drop=("ALL",),
            security_opt=("no-new-privileges:true",),
            network_mode=network_mode,
            mount_docker_socket=False,
            tmpfs_size="512m",
            timeout_s=bounded_timeout,
        )
    return SandboxPolicy(
        user="10001:10001",
        cpus="1.0",
        memory="512m",
        pids_limit=128,
        read_only_root=True,
        cap_drop=("ALL",),
        security_opt=("no-new-privileges:true",),
        network_mode=network_mode,
        mount_docker_socket=False,
        tmpfs_size="256m",
        timeout_s=bounded_timeout,
    )


def build_qa_container_run_args(
    command: list[str],
    *,
    container_name: str,
    artifact_dir: Path | None = None,
    workspace_dir: Path | None = None,
    image: str = DEFAULT_QA_RUNNER_IMAGE,
    policy: SandboxPolicy | None = None,
    extra_env: dict[str, str] | None = None,
    docker_bin: str = "docker",
) -> list[str]:
    """Builds hardened ephemeral `docker run` arguments for headless browser/API QA."""
    active_policy = policy or sandbox_policy_for_qa()
    if active_policy.mount_docker_socket:
        raise ValueError("Docker socket mounts inside QA sandbox containers are forbidden")
    if not command:
        raise ValueError("QA sandbox container command must not be empty")
    if not _SAFE_CONTAINER_NAME.match(container_name):
        raise ValueError(f"Unsafe container name: '{container_name}'")

    args: list[str] = [
        docker_bin,
        "run",
        "--rm",
        "--init",
        "--name",
        container_name,
        "--user",
        active_policy.user,
        "--cpus",
        active_policy.cpus,
        "--memory",
        active_policy.memory,
        "--pids-limit",
        str(active_policy.pids_limit),
        "--shm-size",
        "256m",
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
        if key in {"PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH", "SENTINELX_JOB_KEY"}:
            args.extend(["-e", f"{key}={sanitized_env[key]}"])

    if workspace_dir is not None:
        args.extend(["-v", f"{workspace_dir.resolve()}:/workspace:ro", "-w", "/workspace"])
    if artifact_dir is not None:
        args.extend(["-v", f"{artifact_dir.resolve()}:/app/artifacts:rw"])
    else:
        args.extend(["--tmpfs", "/app/artifacts:rw,nosuid,size=128m"])

    args.append(image)
    args.extend(command)
    return args


@dataclass(frozen=True)
class SandboxExecutionResult:
    """Structured telemetry capturing ephemeral container/process sandbox execution."""

    execution_mode: str
    container_name: str
    exit_code: int
    timed_out: bool
    destroyed: bool
    duration_ms: int
    stdout: str
    stderr: str
    policy: SandboxPolicy
    artifacts_collected: tuple[str, ...] = ()
    command_preview: str = ""
    container_isolated: bool = False
    enforcement_note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "execution_mode": self.execution_mode,
            "container_name": self.container_name,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "destroyed": self.destroyed,
            "duration_ms": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "policy": self.policy.to_dict(),
            "artifacts_collected": list(self.artifacts_collected),
            "command_preview": self.command_preview,
            "container_isolated": self.container_isolated,
            "enforcement_note": self.enforcement_note,
        }


def is_docker_daemon_available(docker_bin: str = "docker", timeout_s: float = 2.0) -> bool:
    """Probes whether the local Docker CLI and daemon engine respond cleanly."""
    if shutil.which(docker_bin) is None:
        return False
    try:
        proc = subprocess.run(  # noqa: S603
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def is_docker_image_available(
    image: str = DEFAULT_QA_RUNNER_IMAGE,
    docker_bin: str = "docker",
    timeout_s: float = 2.0,
) -> bool:
    """Checks whether a local Docker container image exists without triggering remote pulls."""
    if not image or shutil.which(docker_bin) is None:
        return False
    try:
        proc = subprocess.run(  # noqa: S603
            [docker_bin, "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _force_destroy_container(container_name: str, docker_bin: str = "docker") -> bool:
    try:
        subprocess.run(  # noqa: S603
            [docker_bin, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def execute_in_ephemeral_sandbox(
    command: list[str],
    *,
    policy: SandboxPolicy | None = None,
    image: str = DEFAULT_QA_RUNNER_IMAGE,
    workspace_dir: Path | None = None,
    artifact_output_dir: Path | None = None,
    extra_env: dict[str, str] | None = None,
    require_docker: bool = False,
    docker_bin: str = "docker",
    docker_available_override: bool | None = None,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    cleanup_fn: Callable[[str], bool] | None = None,
) -> SandboxExecutionResult:
    """Runs a command in an ephemeral non-root container, guaranteeing teardown after execution."""
    active_policy = policy or sandbox_policy_for_qa()
    if active_policy.mount_docker_socket:
        raise ValueError("Docker socket mounts inside sandbox containers are forbidden")
    if not command:
        raise ValueError("Sandbox command must not be empty")

    container_name = f"sentinelx-sbx-{uuid.uuid4().hex[:12]}"
    docker_ready = (
        docker_available_override
        if docker_available_override is not None
        else is_docker_daemon_available(docker_bin=docker_bin)
    )
    if require_docker and not docker_ready:
        raise RuntimeError(
            "Docker daemon is required for SENTINELX_SANDBOX_REQUIRE_DOCKER=true but is unavailable"
        )
    if (
        require_docker
        and docker_ready
        and docker_available_override is None
        and runner_fn is None
        and not is_docker_image_available(image=image, docker_bin=docker_bin)
    ):
        raise RuntimeError(
            f"Container image '{image}' is not built/available locally and require_docker=true"
        )

    exec_fn = runner_fn or subprocess.run
    destroy_fn = cleanup_fn or (lambda name: _force_destroy_container(name, docker_bin=docker_bin))
    temp_root = Path(tempfile.mkdtemp(prefix=f"{container_name}-"))
    staging_artifacts = temp_root / "artifacts"
    staging_artifacts.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    timed_out = False
    stdout_text = ""
    stderr_text = ""
    exit_code = -1
    destroyed = False

    try:
        if docker_ready:
            run_args = build_qa_container_run_args(
                command,
                container_name=container_name,
                artifact_dir=staging_artifacts,
                workspace_dir=workspace_dir,
                image=image,
                policy=active_policy,
                extra_env=extra_env,
                docker_bin=docker_bin,
            )
            mode = "EPHEMERAL_DOCKER_SANDBOX"
            container_isolated = True
            enforcement_note = (
                "Executed inside ephemeral non-root Docker container with dropped capabilities."
            )
            preexec = None
            cwd = None
        else:
            run_args = list(command)
            mode = "HOST_SUBPROCESS_NO_CONTAINER"
            container_isolated = False
            enforcement_note = (
                "Docker unavailable; ran in direct host subprocess with POSIX rlimits only."
                if os.name == "posix"
                else "Docker unavailable; ran in host subprocess with no container isolation."
            )
            preexec = build_host_preexec_limits(active_policy)
            cwd = str(workspace_dir.resolve()) if workspace_dir is not None else str(temp_root)

        sanitized_env = safe_subprocess_env(extra_env)
        preview = " ".join(run_args[:14])
        try:
            run_kwargs: dict[str, object] = {
                "capture_output": True,
                "text": True,
                "timeout": active_policy.timeout_s,
                "check": False,
                "env": sanitized_env,
            }
            if cwd is not None:
                run_kwargs["cwd"] = cwd
            if preexec is not None:
                run_kwargs["preexec_fn"] = preexec
            proc = exec_fn(run_args, **run_kwargs)  # noqa: S603
            exit_code = int(proc.returncode)
            stdout_text = (proc.stdout or "")[:16000]
            stderr_text = (proc.stderr or "")[:8000]
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            stdout_text = str(exc.stdout or "")[:8000]
            stderr_text = f"Sandbox timeout exceeded after {active_policy.timeout_s}s"
        finally:
            if docker_ready:
                destroyed = destroy_fn(container_name)
            else:
                destroyed = False

        collected: list[str] = []
        if artifact_output_dir is not None:
            artifact_output_dir.mkdir(parents=True, exist_ok=True)
        for item in sorted(staging_artifacts.rglob("*")):
            if item.is_file():
                rel = item.relative_to(staging_artifacts).as_posix()
                collected.append(rel)
                if artifact_output_dir is not None:
                    dest = (artifact_output_dir / rel).resolve()
                    if str(dest).startswith(str(artifact_output_dir.resolve())):
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(item, dest)

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return SandboxExecutionResult(
            execution_mode=mode,
            container_name=container_name if docker_ready else "none",
            exit_code=exit_code,
            timed_out=timed_out,
            destroyed=destroyed,
            duration_ms=duration_ms,
            stdout=stdout_text,
            stderr=stderr_text,
            policy=active_policy,
            artifacts_collected=tuple(collected),
            command_preview=preview,
            container_isolated=container_isolated,
            enforcement_note=enforcement_note,
        )
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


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
