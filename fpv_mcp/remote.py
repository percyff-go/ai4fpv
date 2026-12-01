"""SSH remote execution helper for offloading heavy formal jobs to Linux testhost."""

from __future__ import annotations

import io
import os
import posixpath
import tarfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import DEFAULT_CONFIG, FPVConfig
from .runner import RunResult, create_isolated_workdir, retain_artifact_dir, run_command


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


def run_remote_bundle(
    file_map: dict[str, Path],
    remote_script: str,
    *,
    ssh_host: Optional[str] = None,
    timeout_sec: int = 900,
    fetch_vcds: bool = True,
    config: FPVConfig = DEFAULT_CONFIG,
) -> RemoteRunResult:
    """
    Upload minimal input bundle to remote Linux host, execute script under nice+timeout,
    optionally retrieve any generated CEX .vcd traces, and ALWAYS delete the remote temp dir.
    """
    host = ssh_host or config.ssh_host
    job_id = f"job_{uuid.uuid4().hex[:10]}"
    remote_dir = posixpath.join(config.remote_tmp_root, job_id)
    tar_bytes = _pack_files_to_tar(file_map)

    fetched_traces: list[str] = []
    remote_cleaned = False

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
        )
        if upload_res.returncode != 0:
            return RemoteRunResult(run=upload_res, fetched_traces=[], remote_cleaned=False)

        # 2. Execute workload with nice + hard timeout
        wrapped = (
            f"set -u; cd '{remote_dir}'; "
            f"if [ -f {config.remote_env_script} ]; then source {config.remote_env_script}; fi; "
            f"timeout --kill-after=10 {int(timeout_sec)} nice -n 10 bash -c {remote_script!r}"
        )
        exec_res = run_command(
            ["ssh", "-o", "BatchMode=yes", host, wrapped],
            timeout_sec=timeout_sec + 60,
            config=config,
        )

        # 3. Optionally fetch small CEX VCD files (capped at 20 MB total) if generated
        if fetch_vcds:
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

        # Clean remote temp directory before returning
        clean_res = run_command(
            ["ssh", "-o", "BatchMode=yes", host, f"rm -rf '{remote_dir}'"],
            timeout_sec=30,
            config=config,
        )
        remote_cleaned = clean_res.returncode == 0
        return RemoteRunResult(
            run=exec_res,
            fetched_traces=fetched_traces,
            remote_cleaned=remote_cleaned,
        )
    except Exception:
        run_command(
            ["ssh", "-o", "BatchMode=yes", host, f"rm -rf '{remote_dir}'"],
            timeout_sec=30,
            config=config,
        )
        raise
