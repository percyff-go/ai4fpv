"""SSH remote execution helper for offloading heavy formal jobs to Linux testhost."""

from __future__ import annotations

import io
import os
import posixpath
import shlex
import tarfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import DEFAULT_CONFIG, FPVConfig
from .runner import RunControl, RunResult, create_isolated_workdir, retain_artifact_dir, run_command


@dataclass
class RemoteRunResult:
    run: RunResult
    fetched_traces: list[str]
    remote_cleaned: bool


def check_ssh_host(
    ssh_host: Optional[str] = None,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict:
    """Probe remote SSH host connectivity and available formal solver binaries."""
    host = ssh_host or config.ssh_host
    probe_cmd = (
        f"if [ -f {config.remote_env_script} ]; then source {config.remote_env_script} >/dev/null 2>&1; fi; "
        "echo HOST=$(hostname); echo CPUS=$(nproc); echo MEM_GB=$(free -g | awk '/Mem:/{print $2}'); "
        "for t in yosys sby yosys-abc bitwuzla boolector yices z3 pono mcy eqy rIC3 ebmc; do "
        "  if command -v $t >/dev/null 2>&1; then echo TOOL:$t=$(command -v $t); fi; "
        "done"
    )
    res = run_command(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, probe_cmd],
        timeout_sec=20,
        config=config,
    )
    if res.returncode != 0 or res.timed_out:
        return {
            "available": False,
            "host": host,
            "error": res.combined_output.strip() or "SSH probe timed out",
        }

    info: dict = {"available": True, "host": host, "tools": {}}
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("HOST="):
            info["hostname"] = line.split("=", 1)[1]
        elif line.startswith("CPUS="):
            info["cpus"] = int(line.split("=", 1)[1])
        elif line.startswith("MEM_GB="):
            info["mem_gb"] = int(line.split("=", 1)[1])
        elif line.startswith("TOOL:"):
            kv = line[5:].split("=", 1)
            if len(kv) == 2:
                info["tools"][kv[0]] = kv[1]
    return info


def _pack_files_to_tar(file_map: dict[str, Path]) -> bytes:
    """Pack {archive_rel_path: local_file_path} into an in-memory tar.gz buffer."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, local_path in file_map.items():
            tf.add(str(local_path), arcname=arcname)
    return buf.getvalue()


def _cleanup_remote_job(host: str, remote_dir: str, *, config: FPVConfig) -> bool:
    """Kill any lingering remote process group recorded in `.pid` and delete `remote_dir`."""
    cmd = (
        f"if [ -f '{remote_dir}/.pid' ]; then "
        f"  pgid=$(cat '{remote_dir}/.pid' 2>/dev/null || true); "
        f"  if [ -n \"$pgid\" ]; then kill -9 -\"$pgid\" 2>/dev/null || kill -9 \"$pgid\" 2>/dev/null || true; fi; "
        f"fi; rm -rf '{remote_dir}'"
    )
    res = run_command(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, cmd],
        timeout_sec=30,
        config=config,
        control=None,
    )
    return res.returncode == 0


def run_remote_bundle(
    file_map: dict[str, Path],
    remote_script: str,
    *,
    ssh_host: Optional[str] = None,
    timeout_sec: int = 900,
    fetch_vcds: bool = True,
    control: Optional[RunControl] = None,
    config: FPVConfig = DEFAULT_CONFIG,
) -> RemoteRunResult:
    """
    Upload minimal input bundle to remote Linux host, execute script under nice+timeout,
    optionally retrieve any generated CEX .vcd traces, and ALWAYS delete the remote temp dir.
    Supports live progress streaming and remote process-tree cancellation via `control`.
    """
    host = ssh_host or config.ssh_host
    job_id = f"job_{uuid.uuid4().hex[:10]}"
    remote_dir = posixpath.join(config.remote_tmp_root, job_id)
    tar_bytes = _pack_files_to_tar(file_map)

    fetched_traces: list[str] = []
    if control is not None:
        control.remote_host = host
        control.remote_dir = remote_dir

    exec_res: Optional[RunResult] = None
    try:
        # 1. Create remote dir and unpack bundle via stdin stream
        upload_res = run_command(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                host,
                f"mkdir -p '{remote_dir}' && tar -xzf - -C '{remote_dir}'",
            ],
            stdin_bytes=tar_bytes,
            timeout_sec=120,
            config=config,
            control=control,
        )
        if upload_res.returncode != 0 or (control is not None and control.cancelled):
            exec_res = upload_res
        else:
            if control is not None:
                control.add_cancel_hook(lambda: _cleanup_remote_job(host, remote_dir, config=config))

            # 2. Execute workload in its own process group (setsid -w) so cancellation kills the whole tree.
            wrapped = (
                f"set -u; cd '{remote_dir}'; "
                f"if [ -f {config.remote_env_script} ]; then source {config.remote_env_script}; fi; "
                f"setsid -w bash -c 'echo $$ > .pid; exec timeout --kill-after=10 {int(timeout_sec)} "
                f"nice -n 10 bash -c \"$1\"' _ {shlex.quote(remote_script)}"
            )
            exec_res = run_command(
                ["ssh", "-o", "BatchMode=yes", host, wrapped],
                timeout_sec=timeout_sec + 60,
                config=config,
                control=control,
                on_stdout=(control.append_live_line if control is not None else None),
            )

            # 3. Optionally fetch small CEX VCD files (capped at 20 MB total) if generated and not cancelled
            if fetch_vcds and not (control is not None and control.cancelled):
                list_res = run_command(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host,
                        f"cd '{remote_dir}' && find . -maxdepth 4 -name '*.vcd' -size -20M",
                    ],
                    timeout_sec=30,
                    config=config,
                    control=control,
                )
                rel_vcds = [ln.strip().lstrip("./") for ln in list_res.stdout.splitlines() if ln.strip()]
                if rel_vcds:
                    import subprocess

                    local_trace_dir = retain_artifact_dir(create_isolated_workdir("ai4fpv_rtrace_"))
                    vcd_args = " ".join(f"'{p}'" for p in rel_vcds)
                    raw = subprocess.run(
                        [
                            "ssh",
                            "-o",
                            "BatchMode=yes",
                            host,
                            f"cd '{remote_dir}' && tar -czf - {vcd_args}",
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=60,
                        check=False,
                    )
                    if raw.returncode == 0 and raw.stdout:
                        with tarfile.open(fileobj=io.BytesIO(raw.stdout), mode="r:gz") as tf:
                            for member in tf.getmembers():
                                if member.isfile() and member.name.endswith(".vcd"):
                                    safe_name = member.name.replace("/", os.sep)
                                    dest = local_trace_dir / Path(safe_name).name
                                    fobj = tf.extractfile(member)
                                    if fobj:
                                        dest.write_bytes(fobj.read())
                                        fetched_traces.append(str(dest))
    finally:
        # Always kill any lingering remote process group and remove remote_dir.
        remote_cleaned = _cleanup_remote_job(host, remote_dir, config=config)

    assert exec_res is not None
    return RemoteRunResult(
        run=exec_res,
        fetched_traces=fetched_traces,
        remote_cleaned=remote_cleaned,
    )
