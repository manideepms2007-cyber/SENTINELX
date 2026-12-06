"""Safe repository ingestion with fail-closed SSRF, credential, and path guards."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from sentinelx_security.scanners.models import safe_subprocess_env
from sentinelx_security.scope_guard import AllowlistGuard, ScopeViolationError


@dataclass(frozen=True)
class RepoIngestionSpec:
    """Defines a validated repository source for white-box security scanning."""

    repository_url: str | None = None
    local_repo_path: str | None = None
    allowed_local_root: Path | None = None
    authorized_targets: list[str] | None = None


class RepositoryIngestionError(RuntimeError):
    """Raised when repository cloning or preparation fails."""


class IngestedRepository:
    """Context manager yielding a clean, isolated local workspace for scanning."""

    def __init__(self, spec: RepoIngestionSpec) -> None:
        self._spec = spec
        self._temp_dir: Path | None = None
        self.workspace_path: Path | None = None
        self.source_label: str = ""
        self.target_host: str = ""

    def __enter__(self) -> IngestedRepository:
        if self._spec.local_repo_path:
            return self._enter_local_path()
        if self._spec.repository_url:
            return self._enter_git_url(self._spec.repository_url)
        raise ValueError("Either repository_url or local_repo_path must be supplied")

    def _enter_local_path(self) -> IngestedRepository:
        if self._spec.allowed_local_root is None:
            raise ScopeViolationError(
                "Local filesystem repository scanning requires an explicit allowed_local_root"
            )
        root = self._spec.allowed_local_root.resolve()
        candidate = Path(self._spec.local_repo_path or "").resolve()
        if not candidate.is_relative_to(root):
            raise ScopeViolationError(
                "Requested repository path escapes the configured allowed root"
            )
        if not candidate.is_dir():
            raise RepositoryIngestionError(f"Repository directory not found: {candidate}")
        self.workspace_path = candidate
        self.source_label = candidate.name
        self.target_host = "local-workspace"
        return self

    def _enter_git_url(self, raw_url: str) -> IngestedRepository:
        cleaned = raw_url.strip()
        if not cleaned or cleaned.startswith("-"):
            raise ScopeViolationError("Invalid repository URL format")

        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if self._spec.authorized_targets is not None:
            guard = AllowlistGuard.from_authorized_targets(self._spec.authorized_targets)
            result = guard.assert_authorized(cleaned)
            host = result.host or host
        else:
            guard = AllowlistGuard()
            result = guard.assert_authorized(cleaned)
            host = result.host or host

        git_bin = shutil.which("git")
        if not git_bin:
            raise RepositoryIngestionError("git binary is required on PATH for repository cloning")

        temp_base = Path(tempfile.mkdtemp(prefix="sentinelx-repo-"))
        self._temp_dir = temp_base
        dest = temp_base / "checkout"

        env = safe_subprocess_env(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
            }
        )
        cmd = [
            git_bin,
            "clone",
            "--depth",
            "1",
            "--no-local",
            "--config",
            "core.symlinks=false",
            "--config",
            "protocol.file.allow=never",
            "--config",
            "http.followRedirects=false",
            "--",
            cleaned,
            str(dest),
        ]
        try:
            completed = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            stderr_lower = (completed.stderr or "").lower()
            if completed.returncode != 0 and (
                "dumb http" in stderr_lower or "shallow" in stderr_lower
            ):
                shutil.rmtree(dest, ignore_errors=True)
                full_cmd = [arg for arg in cmd if arg not in {"--depth", "1"}]
                completed = subprocess.run(
                    full_cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            self._cleanup()
            raise RepositoryIngestionError(
                f"Timed out cloning repository from {host}"
            ) from exc
        except OSError as exc:
            self._cleanup()
            raise RepositoryIngestionError(
                f"Failed executing git clone for {host}: {exc}"
            ) from exc

        if completed.returncode != 0 or not dest.is_dir():
            stderr = (completed.stderr or completed.stdout or "").strip()
            self._cleanup()
            raise RepositoryIngestionError(
                f"Unable to clone repository ({host}): {stderr[:240]}"
            )

        self.workspace_path = dest
        self.source_label = cleaned
        self.target_host = host
        return self

    def _cleanup(self) -> None:
        if self._temp_dir and self._temp_dir.exists():
            def _handle_readonly(func, path, _exc_info) -> None:
                try:
                    os.chmod(path, stat.S_IWRITE)
                    func(path)
                except OSError:
                    pass

            shutil.rmtree(self._temp_dir, onexc=_handle_readonly)
            self._temp_dir = None

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup()
