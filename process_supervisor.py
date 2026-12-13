"""Shared cross-platform async Process Supervisor for Gemini PC Agent.

Consolidates shell command execution, background jobs, and scheduled/manual tasks
behind one non-blocking execution engine (Milestone M2: INC-002, INC-003, INC-006):
  - Async subprocesses (`asyncio.create_subprocess_exec`) on a dedicated daemon loop
  - OS process-tree termination: Windows Job Objects (KILL_ON_JOB_CLOSE + taskkill
    fallback) and Linux/POSIX process groups (`SIGTERM` -> grace -> `SIGKILL`)
  - Concurrent stdout/stderr pipe draining to bounded log files (zero pipe deadlock)
  - Seek-based bounded log tailing
  - Soft-timeout handoff support (`wait_job_async` / `wait_job_sync`) without killing
    long-running background commands
  - Standardized 6-state lifecycle: queued, running, succeeded, failed, timed_out,
    cancelled + startup orphan PID reconciliation
"""

from __future__ import annotations

import asyncio
import codecs
import ctypes
import os
import signal
import secrets
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import config as cfg
import platform_os as pos
import security

JOB_STATES: tuple[str, ...] = (
    "queued",
    "running",
    "succeeded",
    "failed",
    "timed_out",
    "cancelled",
)
TERMINAL_STATES: frozenset[str] = frozenset({"succeeded", "failed", "timed_out", "cancelled"})

_MAX_MEM_TAIL_CHARS = 65_536
_READ_CHUNK_SIZE = 8_192

# ---------------------------------------------------------------------------
# Windows Job Object helper (KILL_ON_JOB_CLOSE + TerminateJobObject)
# ---------------------------------------------------------------------------

if pos.IS_WINDOWS:
    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _K32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    _K32.CreateJobObjectW.restype = ctypes.c_void_p
    _K32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    _K32.SetInformationJobObject.restype = ctypes.c_int
    _K32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _K32.OpenProcess.restype = ctypes.c_void_p
    _K32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _K32.AssignProcessToJobObject.restype = ctypes.c_int
    _K32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _K32.TerminateJobObject.restype = ctypes.c_int
    _K32.CloseHandle.argtypes = [ctypes.c_void_p]
    _K32.CloseHandle.restype = ctypes.c_int

    _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _PROCESS_SET_QUOTA_AND_TERMINATE = 0x0101


class _WinJobObject:
    """RAII wrapper around a Windows Job Object configured with KILL_ON_JOB_CLOSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handle: int | None = None
        if not pos.IS_WINDOWS:
            return
        handle = _K32.CreateJobObjectW(None, None)
        if not handle:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _K32.SetInformationJobObject(
            handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _K32.CloseHandle(handle)
            return
        self._handle = int(handle)

    def assign_pid(self, pid: int) -> bool:
        if not pos.IS_WINDOWS or pid <= 0:
            return False
        with self._lock:
            if not self._handle:
                return False
            proc_handle = _K32.OpenProcess(_PROCESS_SET_QUOTA_AND_TERMINATE, 0, int(pid))
            if not proc_handle:
                return False
            try:
                ok = _K32.AssignProcessToJobObject(self._handle, proc_handle)
                return bool(ok)
            finally:
                _K32.CloseHandle(proc_handle)

    def terminate_and_close(self) -> bool:
        if not pos.IS_WINDOWS:
            return False
        with self._lock:
            handle = self._handle
            self._handle = None
            if not handle:
                return False
            ok = bool(_K32.TerminateJobObject(handle, 1))
            _K32.CloseHandle(handle)
            return ok

    def close(self) -> None:
        if not pos.IS_WINDOWS:
            return
        with self._lock:
            handle = self._handle
            self._handle = None
            if handle:
                _K32.CloseHandle(handle)


def terminate_process_tree(
    pid: int | None,
    *,
    job_obj: _WinJobObject | None = None,
    grace_seconds: float = 2.0,
) -> tuple[bool, str]:
    """Terminate a process and all descendants on Windows and Linux/POSIX."""
    if pid is None or int(pid) <= 0:
        if job_obj is not None:
            job_obj.terminate_and_close()
        return False, "No live PID"

    pid_i = int(pid)
    if pos.IS_WINDOWS:
        killed_by_job = False
        if job_obj is not None:
            killed_by_job = job_obj.terminate_and_close()
        # Brief wait for kernel teardown, then verify and fall back to taskkill /T /F.
        deadline = time.monotonic() + 0.5
        while pos.pid_exists(pid_i) and time.monotonic() < deadline:
            time.sleep(0.05)
        if pos.pid_exists(pid_i) or not killed_by_job:
            ok, msg = pos.terminate_pid(pid_i, force=True)
            return ok or killed_by_job, msg
        return True, f"Terminated job object tree for PID {pid_i}"

    # POSIX: process spawned with start_new_session=True has pgid == pid.
    sigterm = getattr(signal, "SIGTERM", 15)
    sigkill = getattr(signal, "SIGKILL", 9)

    def _send_group(sig: int) -> None:
        try:
            pgid = os.getpgid(pid_i)
            os.killpg(pgid, sig)
        except Exception:
            try:
                os.kill(pid_i, sig)
            except OSError:
                pass

    _send_group(sigterm)
    deadline = time.monotonic() + max(0.2, grace_seconds)
    while time.monotonic() < deadline:
        if not pos.pid_exists(pid_i):
            return True, f"Process group {pid_i} exited after SIGTERM"
        time.sleep(0.05)

    _send_group(sigkill)
    deadline2 = time.monotonic() + 1.0
    while time.monotonic() < deadline2:
        if not pos.pid_exists(pid_i):
            return True, f"Process group {pid_i} terminated with SIGKILL"
        time.sleep(0.05)
    return not pos.pid_exists(pid_i), f"Sent SIGKILL to process group {pid_i}"


def tail_log_file(
    log_path: str | Path,
    tail_lines: int = 80,
    max_read_bytes: int = 131_072,
) -> str:
    """Seek-based tail reader for bounded memory even on huge log files."""
    path = Path(log_path)
    if not path.exists():
        return ""
    lines_cap = max(1, min(int(tail_lines), 500))
    try:
        size = path.stat().st_size
        start = max(0, size - max(4096, int(max_read_bytes)))
        with path.open("rb") as fh:
            if start > 0:
                fh.seek(start)
            raw = fh.read()
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if start > 0 and len(lines) > 1:
            # Drop potentially partial first line from mid-file byte seek.
            lines = lines[1:]
        return security.sanitize_output("\n".join(lines[-lines_cap:]))
    except OSError:
        return ""


def _append_tail(buf: deque[str], cur_len: list[int], chunk: str, max_chars: int = _MAX_MEM_TAIL_CHARS) -> None:
    if not chunk:
        return
    buf.append(chunk)
    cur_len[0] += len(chunk)
    while cur_len[0] > max_chars and len(buf) > 1:
        dropped = buf.popleft()
        cur_len[0] -= len(dropped)
    if cur_len[0] > max_chars and buf:
        buf[0] = buf[0][-max_chars:]
        cur_len[0] = len(buf[0])


class _ManagedJob:
    def __init__(
        self,
        *,
        job_id: str,
        label: str,
        command: str,
        shell: str,
        cwd: str,
        argv: list[str],
        env: dict[str, str],
        hard_timeout: int,
        log_path: Path,
    ) -> None:
        self.job_id = job_id
        self.label = label
        self.command = command
        self.shell = shell
        self.cwd = cwd
        self.argv = argv
        self.env = env
        self.hard_timeout = int(hard_timeout)
        self.log_path = log_path

        self.lock = threading.RLock()
        self.io_lock = threading.Lock()
        self.done_event = threading.Event()
        self.async_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[bool]]] = []

        self.status = "queued"
        self.pid: int | None = None
        self.exit_code: int | None = None
        self.started_ts = time.monotonic()
        self.started_at = datetime.now().isoformat(timespec="seconds")
        self.finished_at: str | None = None
        self.truncated_log = False
        self.cancel_requested = False

        self.stdout_buf: deque[str] = deque()
        self.stdout_len = [0]
        self.stderr_buf: deque[str] = deque()
        self.stderr_len = [0]
        self.combined_buf: deque[str] = deque()
        self.combined_len = [0]

        self.job_obj: _WinJobObject | None = None
        self.proc: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task[Any] | None = None
        self.bytes_written = 0
        self.trunc_notice_written = False

    def _meta_dict_unlocked(self) -> dict[str, Any]:
        return {
            "id": self.job_id,
            "label": self.label,
            "command": self.command,
            "shell": self.shell,
            "cwd": self.cwd,
            "pid": self.pid,
            "status": self.status,
            "exit_code": self.exit_code,
            "hard_timeout": self.hard_timeout,
            "truncated_log": self.truncated_log,
            "log_file": str(self.log_path),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    def meta_dict(self) -> dict[str, Any]:
        with self.lock:
            return self._meta_dict_unlocked()

    def snapshot_dict(self) -> dict[str, Any]:
        with self.lock:
            elapsed = max(0.0, time.monotonic() - self.started_ts)
            stdout_raw = "".join(self.stdout_buf)
            stderr_raw = "".join(self.stderr_buf)
            combined_raw = "".join(self.combined_buf)
            return {
                **self._meta_dict_unlocked(),
                "elapsed": elapsed,
                "stdout": security.sanitize_output(stdout_raw),
                "stderr": security.sanitize_output(stderr_raw),
                "output_tail": security.sanitize_output(combined_raw),
            }

    def notify_done(self) -> None:
        self.done_event.set()
        with self.lock:
            waiters = list(self.async_waiters)
            self.async_waiters.clear()
        for loop, fut in waiters:
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(lambda f=fut: (None if f.done() else f.set_result(True)))
            except RuntimeError:
                pass


class ProcessSupervisor:
    """Shared async subprocess & background job supervisor."""

    def __init__(
        self,
        *,
        logs_dir: Path,
        jobs_file: Path | None = None,
        max_concurrent: int = 8,
        max_log_bytes: int = 5 * 1024 * 1024,
        history_limit: int = 50,
        grace_seconds: float = 2.0,
    ) -> None:
        self.logs_dir = Path(logs_dir)
        self.jobs_file = Path(jobs_file) if jobs_file is not None else (self.logs_dir / "jobs.json")
        self.max_concurrent = max(1, int(max_concurrent))
        self.max_log_bytes = max(4096, int(max_log_bytes))
        self.history_limit = max(10, int(history_limit))
        self.grace_seconds = max(0.2, float(grace_seconds))

        self._lock = threading.RLock()
        self._jobs: dict[str, _ManagedJob] = {}

        self._loop_lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._sem: asyncio.Semaphore | None = None
        self._loop_ready = threading.Event()

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._loop_lock:
            if self._loop is not None and not self._loop.is_closed() and self._thread and self._thread.is_alive():
                return self._loop
            self._loop_ready.clear()

            def _runner() -> None:
                if pos.IS_WINDOWS and hasattr(asyncio, "ProactorEventLoop"):
                    loop = asyncio.ProactorEventLoop()
                else:
                    loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._loop = loop
                self._sem = asyncio.Semaphore(self.max_concurrent)
                self._loop_ready.set()
                try:
                    loop.run_forever()
                finally:
                    pending = asyncio.all_tasks(loop)
                    for t in pending:
                        t.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.close()

            self._thread = threading.Thread(target=_runner, name="process-supervisor", daemon=True)
            self._thread.start()
        self._loop_ready.wait(timeout=5.0)
        assert self._loop is not None
        return self._loop

    def shutdown(self, wait_timeout: float = 3.0) -> None:
        """Cancel active jobs and stop supervisor thread (primarily for test teardown)."""
        with self._lock:
            active_ids = [jid for jid, j in self._jobs.items() if j.status not in TERMINAL_STATES]
        for jid in active_ids:
            self.cancel_job(jid)
        deadline = time.monotonic() + wait_timeout
        for jid in active_ids:
            with self._lock:
                job = self._jobs.get(jid)
            if job is not None:
                rem = max(0.05, deadline - time.monotonic())
                job.done_event.wait(timeout=rem)
        with self._loop_lock:
            loop = self._loop
            th = self._thread
            self._loop = None
            self._thread = None
        if loop is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(loop.stop)
            except RuntimeError:
                pass
        if th is not None and th.is_alive():
            th.join(timeout=2.0)

    def _load_jobs_unlocked(self) -> list[dict[str, Any]]:
        data = security._read_json_retry(self.jobs_file, [])
        return data if isinstance(data, list) else []

    def _save_jobs_unlocked(self, items: list[dict[str, Any]]) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        trimmed = items[-self.history_limit :]
        security._write_json_atomic(self.jobs_file, trimmed)

    def _upsert_job_meta(self, meta: dict[str, Any]) -> None:
        with self._lock:
            items = self._load_jobs_unlocked()
            jid = meta["id"]
            replaced = False
            for idx, existing in enumerate(items):
                if existing.get("id") == jid:
                    items[idx] = {**existing, **meta}
                    replaced = True
                    break
            if not replaced:
                items.append(meta)
            self._save_jobs_unlocked(items)

    def reconcile_orphans(self) -> int:
        """Mark stale `queued`/`running` records whose PIDs no longer exist as `failed`."""
        changed = 0
        with self._lock:
            items = self._load_jobs_unlocked()
            now_iso = datetime.now().isoformat(timespec="seconds")
            for it in items:
                jid = str(it.get("id", ""))
                if it.get("status") not in ("queued", "running"):
                    continue
                if jid in self._jobs and self._jobs[jid].status not in TERMINAL_STATES:
                    continue
                pid = it.get("pid")
                alive = bool(pid) and pos.pid_exists(int(pid))
                if not alive:
                    it["status"] = "failed"
                    it["reconciled"] = True
                    it["finished_at"] = it.get("finished_at") or now_iso
                    changed += 1
            if changed:
                self._save_jobs_unlocked(items)
        return changed

    def start_job(
        self,
        command: str,
        *,
        shell: str = "",
        cwd: str | None = None,
        label: str = "",
        hard_timeout: int = 300,
        check_security: bool = True,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Queue and start a managed async command."""
        if check_security:
            ok_cmd, reason = security.check_command(command)
            if not ok_cmd:
                raise ValueError(reason)

        workdir = cwd or str(Path.home())
        if not Path(workdir).is_dir():
            raise ValueError(f"Working directory does not exist: {workdir}")

        argv, norm_sh = pos.build_shell_argv(command, shell or None)
        if check_security and norm_sh == "powershell":
            ps_risk, ps_reason = pos.detect_powershell_backtick_risk(command)
            if ps_risk:
                security.audit_log("powershell_backtick_blocked", f"cmd={command[:140]!r}")
                raise ValueError(ps_reason)

        self.logs_dir.mkdir(parents=True, exist_ok=True)
        job_id = f"job_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
        log_path = self.logs_dir / f"{job_id}.log"

        if pos.IS_WINDOWS and norm_sh == "powershell":
            argv[-1] = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + argv[-1]

        proc_env = dict(env) if env is not None else pos.filter_subprocess_env()
        # Ensure the agent's own Python interpreter (and Scripts) are reachable as `python`
        # inside managed subshells even when system PATH does not include Python.
        py_dir = os.path.dirname(sys.executable) if sys.executable else ""
        if py_dir and os.path.isdir(py_dir):
            path_key = next((k for k in proc_env if k.upper() == "PATH"), "PATH")
            cur_path = proc_env.get(path_key, "")
            parts = [p for p in cur_path.split(os.pathsep) if p]
            norm_existing = {os.path.normcase(os.path.normpath(p)) for p in parts}
            prepend = []
            for cand in (py_dir, os.path.join(py_dir, "Scripts")):
                if os.path.isdir(cand) and os.path.normcase(os.path.normpath(cand)) not in norm_existing:
                    prepend.append(cand)
            if prepend:
                proc_env[path_key] = os.pathsep.join(prepend + parts)
        job = _ManagedJob(
            job_id=job_id,
            label=label or command[:60],
            command=command,
            shell=norm_sh,
            cwd=workdir,
            argv=argv,
            env=proc_env,
            hard_timeout=max(1, int(hard_timeout)),
            log_path=log_path,
        )

        with self._lock:
            self._jobs[job_id] = job
            self._upsert_job_meta(job.meta_dict())

        loop = self._ensure_loop()
        asyncio.run_coroutine_threadsafe(self._run_managed_job(job), loop)
        return job.meta_dict()

    async def _run_managed_job(self, job: _ManagedJob) -> None:
        assert self._sem is not None
        log_fh = None
        async with self._sem:
            cancelled_meta: dict[str, Any] | None = None
            with job.lock:
                if job.cancel_requested:
                    job.status = "cancelled"
                    job.finished_at = datetime.now().isoformat(timespec="seconds")
                    cancelled_meta = job._meta_dict_unlocked()
            if cancelled_meta is not None:
                self._upsert_job_meta(cancelled_meta)
                job.notify_done()
                return

            try:
                log_fh = job.log_path.open("w", encoding="utf-8", errors="replace")
            except OSError:
                log_fh = None

            win_job: _WinJobObject | None = _WinJobObject() if pos.IS_WINDOWS else None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *job.argv,
                    cwd=job.cwd,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=job.env,
                    **pos.subprocess_popen_kwargs(detached=True, no_window=True),
                )
            except Exception as exc:
                msg = f"ERROR: failed to launch command: {exc}\n"
                with job.lock:
                    _append_tail(job.stderr_buf, job.stderr_len, msg)
                    _append_tail(job.combined_buf, job.combined_len, msg)
                    job.status = "failed"
                    job.exit_code = -1
                    job.finished_at = datetime.now().isoformat(timespec="seconds")
                if log_fh is not None:
                    try:
                        log_fh.write(msg)
                        log_fh.flush()
                        log_fh.close()
                    except OSError:
                        pass
                if win_job is not None:
                    win_job.close()
                self._upsert_job_meta(job.meta_dict())
                job.notify_done()
                return

            if win_job is not None and proc.pid:
                win_job.assign_pid(proc.pid)

            with job.lock:
                job.proc = proc
                job.pid = proc.pid
                job.job_obj = win_job
                if not job.cancel_requested:
                    job.status = "running"
            self._upsert_job_meta(job.meta_dict())

            async def _drain(stream: asyncio.StreamReader | None, is_stderr: bool) -> None:
                if stream is None:
                    return
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                while True:
                    chunk = await stream.read(_READ_CHUNK_SIZE)
                    if not chunk:
                        tail_text = decoder.decode(b"", final=True)
                        if tail_text:
                            self._record_chunk(job, log_fh, tail_text, is_stderr=is_stderr)
                        break
                    text = decoder.decode(chunk, final=False)
                    if text:
                        self._record_chunk(job, log_fh, text, is_stderr=is_stderr)

            drain_out = asyncio.create_task(_drain(proc.stdout, False))
            drain_err = asyncio.create_task(_drain(proc.stderr, True))

            terminal_status = "failed"
            rc: int | None = None
            try:
                if job.cancel_requested:
                    await asyncio.to_thread(
                        terminate_process_tree,
                        proc.pid,
                        job_obj=win_job,
                        grace_seconds=self.grace_seconds,
                    )
                    terminal_status = "cancelled"
                else:
                    wait_task = asyncio.create_task(proc.wait())
                    with job.lock:
                        job.task = wait_task
                    rc = await asyncio.wait_for(wait_task, timeout=float(job.hard_timeout))
                    with job.lock:
                        terminal_status = "cancelled" if job.cancel_requested else ("succeeded" if rc == 0 else "failed")
            except asyncio.TimeoutError:
                await asyncio.to_thread(
                    terminate_process_tree,
                    proc.pid,
                    job_obj=win_job,
                    grace_seconds=self.grace_seconds,
                )
                terminal_status = "timed_out"
                rc = -2
            except asyncio.CancelledError:
                await asyncio.to_thread(
                    terminate_process_tree,
                    proc.pid,
                    job_obj=win_job,
                    grace_seconds=self.grace_seconds,
                )
                terminal_status = "cancelled"
                rc = -1
            finally:
                # Reap child & allow pipe readers to finish draining residual buffered bytes.
                try:
                    await asyncio.wait_for(asyncio.gather(drain_out, drain_err, return_exceptions=True), timeout=2.0)
                except asyncio.TimeoutError:
                    drain_out.cancel()
                    drain_err.cancel()
                    await asyncio.gather(drain_out, drain_err, return_exceptions=True)

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=1.0)
                    except Exception:
                        pass
                if rc is None:
                    rc = proc.returncode

                if log_fh is not None:
                    with job.io_lock:
                        try:
                            log_fh.flush()
                            log_fh.close()
                        except OSError:
                            pass

                if win_job is not None:
                    win_job.close()

                with job.lock:
                    job.task = None
                    job.job_obj = None
                    job.status = "cancelled" if job.cancel_requested else terminal_status
                    job.exit_code = rc
                    job.finished_at = datetime.now().isoformat(timespec="seconds")
                    meta = job._meta_dict_unlocked()

                self._upsert_job_meta(meta)
                job.notify_done()

    def _record_chunk(self, job: _ManagedJob, log_fh, text: str, *, is_stderr: bool) -> None:
        with job.lock:
            if is_stderr:
                _append_tail(job.stderr_buf, job.stderr_len, text)
            else:
                _append_tail(job.stdout_buf, job.stdout_len, text)
            _append_tail(job.combined_buf, job.combined_len, text)

        if log_fh is None:
            return
        with job.io_lock:
            if job.bytes_written < self.max_log_bytes:
                raw_bytes = text.encode("utf-8", errors="replace")
                remaining = self.max_log_bytes - job.bytes_written
                if len(raw_bytes) <= remaining:
                    to_write = text
                    write_len = len(raw_bytes)
                else:
                    to_write = raw_bytes[:remaining].decode("utf-8", errors="ignore")
                    write_len = len(to_write.encode("utf-8", errors="replace"))
                try:
                    log_fh.write(to_write)
                    job.bytes_written += write_len
                    if len(raw_bytes) > remaining and not job.trunc_notice_written:
                        notice = f"\n... [log truncated at {self.max_log_bytes} bytes] ...\n"
                        log_fh.write(notice)
                        job.trunc_notice_written = True
                        with job.lock:
                            job.truncated_log = True
                    log_fh.flush()
                except OSError:
                    pass
            elif not job.trunc_notice_written:
                try:
                    log_fh.write(f"\n... [log truncated at {self.max_log_bytes} bytes] ...\n")
                    log_fh.flush()
                    job.trunc_notice_written = True
                    with job.lock:
                        job.truncated_log = True
                except OSError:
                    pass

    def wait_job_sync(self, job_id: str, timeout: float | None = None) -> dict[str, Any] | None:
        """Wait synchronously up to `timeout` seconds for `job_id`, returning its snapshot."""
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            return self.get_job_detail(job_id)
        job.done_event.wait(timeout=timeout)
        return job.snapshot_dict()

    async def wait_job_async(self, job_id: str, timeout: float | None = None) -> dict[str, Any] | None:
        """Await `job_id` completion up to `timeout` seconds WITHOUT blocking caller event loop."""
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            return self.get_job_detail(job_id)

        if not job.done_event.is_set():
            caller_loop = asyncio.get_running_loop()
            fut: asyncio.Future[bool] = caller_loop.create_future()
            with job.lock:
                if job.done_event.is_set():
                    if not fut.done():
                        fut.set_result(True)
                else:
                    job.async_waiters.append((caller_loop, fut))
            try:
                await asyncio.wait_for(fut, timeout=timeout)
            except asyncio.TimeoutError:
                pass
            finally:
                with job.lock:
                    job.async_waiters = [w for w in job.async_waiters if w[1] is not fut]
        return job.snapshot_dict()

    def cancel_job(self, job_id: str) -> tuple[bool, str]:
        """Cancel a queued or running job and terminate its entire process tree."""
        with self._lock:
            job = self._jobs.get(job_id)

        if job is not None:
            with job.lock:
                if job.status in TERMINAL_STATES:
                    return True, f"Job {job_id} already in terminal state '{job.status}'"
                job.cancel_requested = True
                pid = job.pid
                win_job = job.job_obj
                wait_task = job.task
                loop = self._loop

            if pid or win_job is not None:
                terminate_process_tree(pid, job_obj=win_job, grace_seconds=self.grace_seconds)

            if wait_task is not None and loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(wait_task.cancel)
                except RuntimeError:
                    pass

            job.done_event.wait(timeout=3.0)
            return True, f"Stopped job {job_id} (pid={pid})"

        # Fallback for persisted jobs created before restart / outside active map.
        with self._lock:
            items = self._load_jobs_unlocked()
            item = next((i for i in items if i.get("id") == job_id), None)
        if not item:
            return False, f"Job '{job_id}' not found."
        pid = item.get("pid")
        if pid:
            terminate_process_tree(int(pid), grace_seconds=self.grace_seconds)
        now_iso = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            items = self._load_jobs_unlocked()
            for it in items:
                if it.get("id") == job_id:
                    it["status"] = "cancelled"
                    it["finished_at"] = now_iso
                    break
            self._save_jobs_unlocked(items)
        return True, f"Stopped job {job_id} (pid={pid})"

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            items = self._load_jobs_unlocked()
            return list(reversed(items))

    def get_job_detail(self, job_id: str, tail_lines: int = 80) -> dict[str, Any] | None:
        with self._lock:
            items = self._load_jobs_unlocked()
            persisted = next((i for i in items if i.get("id") == job_id), None)
            active = self._jobs.get(job_id)

        base = active.meta_dict() if active is not None else persisted
        if not base:
            return None
        out = tail_log_file(base.get("log_file", ""), tail_lines=tail_lines)
        if not out and active is not None:
            snap = active.snapshot_dict()
            out = snap.get("output_tail", "")
        return {**base, "output_tail": out}


_DEFAULT_SUPERVISOR: ProcessSupervisor | None = None
_DEFAULT_SUP_LOCK = threading.Lock()


def get_supervisor() -> ProcessSupervisor:
    """Return the singleton ProcessSupervisor rooted at `logs/`, reconciled on first load."""
    global _DEFAULT_SUPERVISOR
    if _DEFAULT_SUPERVISOR is not None:
        return _DEFAULT_SUPERVISOR
    with _DEFAULT_SUP_LOCK:
        if _DEFAULT_SUPERVISOR is not None:
            return _DEFAULT_SUPERVISOR
        c = cfg.load()
        srv = c.get("server") or {}
        sup = ProcessSupervisor(
            logs_dir=Path(__file__).resolve().parent / "logs",
            max_concurrent=int(srv.get("max_concurrent_jobs", 8)),
            max_log_bytes=int(srv.get("max_job_log_bytes", 5 * 1024 * 1024)),
        )
        sup.reconcile_orphans()
        _DEFAULT_SUPERVISOR = sup
        return sup
