"""The peak memory of the running process, on every platform the suite runs on.

``resource`` is a Unix module: it does not exist on Windows, where the same number is the peak
working set that ``GetProcessMemoryInfo`` reports.

On Linux ``ru_maxrss`` of a process started by fork (or vfork) and exec is at least the parent's
peak: at exec the kernel folds the high-water mark of the memory it leaves into the process's
``maxrss``. A scan in a child of the test process would then report at least the peak of pytest,
which holds the whole collected suite. ``VmHWM`` in ``/proc/self/status`` belongs to the memory
created at exec, so it is the child's own peak; ``ru_maxrss`` stays the fallback where that line
cannot be read.
"""

from __future__ import annotations

import sys
from pathlib import Path

_PROC_STATUS = Path("/proc/self/status")


def peak_memory_mb() -> float:
    """The most resident memory this process has used, in megabytes; 0.0 when it cannot be read."""
    try:
        import resource
    except ImportError:  # Windows
        return _windows_peak_mb()
    own = _own_peak_mb()
    if own is not None:
        return own
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports kilobytes, macOS bytes
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def _own_peak_mb() -> float | None:
    """``VmHWM`` of ``/proc/self/status`` in megabytes; None where the file or line is missing."""
    try:
        status = _PROC_STATUS.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    return parse_vm_hwm_mb(status)


def parse_vm_hwm_mb(status: str) -> float | None:
    """The ``VmHWM`` line of a ``/proc/PID/status`` text in megabytes (the kernel writes kB)."""
    for line in status.splitlines():
        name, _, value = line.partition(":")
        if name == "VmHWM":
            parts = value.split()
            if len(parts) != 2 or parts[1] != "kB" or not parts[0].isdigit():
                return None
            return int(parts[0]) / 1024
    return None


def _windows_peak_mb() -> float:
    """``PeakWorkingSetSize`` of this process, or 0.0 when the call fails or this is not Windows."""
    if sys.platform != "win32":
        return 0.0
    try:
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            """``PROCESS_MEMORY_COUNTERS`` of psapi.h."""

            _fields_ = (
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            )

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.argtypes = ()
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        process = kernel32.GetCurrentProcess()
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(ProcessMemoryCounters)
        # Windows 7 and later export the call from kernel32 as K32GetProcessMemoryInfo, and
        # psapi.dll has always exported it as GetProcessMemoryInfo
        for library, name in (
            ("kernel32", "K32GetProcessMemoryInfo"),
            ("psapi", "GetProcessMemoryInfo"),
        ):
            try:
                function = getattr(ctypes.WinDLL(library, use_last_error=True), name)
            except (OSError, AttributeError):
                continue
            function.argtypes = (
                wintypes.HANDLE,
                ctypes.POINTER(ProcessMemoryCounters),
                wintypes.DWORD,
            )
            function.restype = wintypes.BOOL
            if function(process, ctypes.byref(counters), counters.cb):
                return counters.PeakWorkingSetSize / (1024 * 1024)
        return 0.0
    except Exception:  # noqa: BLE001 - a probe that fails must not fail the scan it measures
        return 0.0
