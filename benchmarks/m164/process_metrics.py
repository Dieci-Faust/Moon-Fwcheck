"""End-to-end CLI time and per-invocation peak resident memory, using the OS counters."""

import subprocess
import sys
from pathlib import Path
from time import perf_counter_ns


def _windows_peak(process):
    import ctypes as c
    from ctypes import wintypes as w

    class Counters(c.Structure):
        # PROCESS_MEMORY_COUNTERS has two DWORDs followed by eight SIZE_Ts.
        _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD),
                    ("PeakWorkingSetSize", c.c_size_t), ("remaining", c.c_size_t * 7)]

    read = c.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    read.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]
    read.restype = w.BOOL
    data = Counters(cb=c.sizeof(Counters))
    # Use CPython's still-open process handle. Reopening the PID after exit is racy.
    if not read(int(process._handle), c.byref(data), data.cb):
        raise c.WinError(c.get_last_error())
    return data.PeakWorkingSetSize


def _posix_child():
    import resource

    # One isolated interpreter per sample. RUSAGE_CHILDREN would otherwise include
    # the compiler and earlier samples. Linux can include the pre-exec RSS floor.
    start = perf_counter_ns()
    try:
        result = subprocess.run(sys.argv[2:], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=float(sys.argv[1]))
    except subprocess.TimeoutExpired:
        sys.exit(124)
    elapsed = perf_counter_ns() - start
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if sys.platform == "linux":
        peak *= 1024  # Linux KiB, macOS bytes.
    header = f"{result.returncode} {elapsed} {peak}\n"
    sys.stdout.buffer.write(header.encode("ascii"))
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)


def measure(command: list[str], cwd: Path, timeout: float = 60) -> tuple[subprocess.CompletedProcess[bytes], int, int]:
    """Run the CLI once. Return captured result, elapsed ns and peak working set/RSS bytes.

    Time includes spawning the CLI and draining both pipes. The POSIX helper's
    startup and forwarding and the Windows counter lookup are outside the timer.
    """
    if sys.platform == "win32":
        start = perf_counter_ns()
        with subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            elapsed = perf_counter_ns() - start
            code = process.returncode
            peak = _windows_peak(process)
    elif sys.platform in ("linux", "darwin"):
        helper = [sys.executable, "-I", "-S", str(Path(__file__).resolve()), str(timeout), *command]
        result = subprocess.run(helper, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True)
        if result.returncode == 124:
            raise subprocess.TimeoutExpired(command, timeout)
        result.check_returncode()
        header, _, stdout = result.stdout.partition(b"\n")
        code, elapsed, peak = map(int, header.split())
        stderr = result.stderr
    else:
        raise NotImplementedError(f"unsupported memory counter for {sys.platform}")
    if peak <= 0:
        raise RuntimeError("missing child peak memory counter")
    return subprocess.CompletedProcess(command, code, stdout, stderr), elapsed, peak


if __name__ == "__main__":
    _posix_child()
