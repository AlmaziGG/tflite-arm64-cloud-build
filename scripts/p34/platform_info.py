"""Collect only reviewed hardware fields. No hostnames, identifiers or environment dumps."""
import json
import os
import platform
import re
import struct
import subprocess
import sys
from pathlib import Path


def read(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return None


def line_field(contents, key):
    match = re.search(r"(?m)^" + re.escape(key) + r"\s*:\s*(.+)$", contents)
    return match.group(1).strip() if match else None


def classify(machine, runner, environment, process_machine, kernel_machine, translated, implementer, part):
    if translated:
        return "EMULATED"
    if (machine, runner, environment, process_machine, kernel_machine) != ("aarch64", "ARM64", "github-hosted", 183, 183):
        return "UNCONFIRMED"
    return "NATIVE CORTEX-A35" if (implementer, part) == ("0x41", "0xd04") else "NATIVE ARM64"


def elf_machine(name):
    with open(name, "rb") as fp:
        header = fp.read(20)
    if header[:6] != b"\x7fELF\x02\x01":
        return None
    return struct.unpack_from("<H", header, 18)[0]


def observe():
    cpu = read("/proc/cpuinfo") or ""
    cpu0 = Path("/sys/devices/system/cpu/cpu0")
    part, implementer = (line_field(cpu, key) for key in ("CPU part", "CPU implementer"))
    try:
        pid1 = elf_machine("/proc/1/exe")
    except PermissionError:
        # Only a 20-byte ELF header, from PID 1 on the disposable hosted VM.
        probe = subprocess.run(["sudo", "-n", "head", "-c", "20", "/proc/1/exe"], capture_output=True)
        pid1 = (int.from_bytes(probe.stdout[18:20], "little")
                if probe.returncode == 0 and len(probe.stdout) == 20 and probe.stdout[:4] == b"\x7fELF" else None)
    process = elf_machine("/proc/self/exe")
    libc = os.confstr("CS_GNU_LIBC_VERSION")
    vm = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True).stdout.strip()
    translated = any(s in os.readlink("/proc/self/exe").lower() for s in ("qemu", "fex", "box64"))
    architecture = platform.machine()
    path = (read("/proc/self/cgroup") or "").split("0::")[-1].strip("/")
    group = Path("/sys/fs/cgroup") / path
    return dict(classification=classify(architecture, os.getenv("RUNNER_ARCH"), os.getenv("RUNNER_ENVIRONMENT"),
                                        process, pid1, translated, implementer, part),
                arch=architecture, runner=os.getenv("RUNNER_ARCH"), environment=os.getenv("RUNNER_ENVIRONMENT"),
                label="ubuntu-24.04-arm", cpu_part=part, implementer=implementer,
                midr=read(cpu0/"regs/identification/midr_el1"), cpu_model=line_field(cpu,"model name"),
                features=(line_field(cpu,"Features") or "").split(), kernel=platform.release(),
                distro=platform.freedesktop_os_release().get("PRETTY_NAME"), elf_self=process, elf_pid1=pid1,
                translated=translated, virtualization=vm, glibc=libc, cpus=os.cpu_count(),
                affinity=sorted(os.sched_getaffinity(0)), quota=read(group/"cpu.max"),
                memory_max=read(group/"memory.max"), memory_swap_max=read(group/"memory.swap.max"),
                mem_total_kib=line_field(read("/proc/meminfo"),"MemTotal"), mem_available_kib=line_field(read("/proc/meminfo"),"MemAvailable"),
                governor=read(cpu0/"cpufreq/scaling_governor"), frequency_khz=read(cpu0/"cpufreq/scaling_cur_freq"),
                thermal_millidegrees=[int(t) for p in Path("/sys/class/thermal").glob("thermal_zone*/temp") if (t:=read(p)) and t.lstrip("-").isdigit()],
                storage_free_bytes=os.statvfs(".").f_bavail*os.statvfs(".").f_frsize)


if __name__ == "__main__":
    info = observe()
    Path("platform.json").write_text(json.dumps(info,sort_keys=True))
    print(info["classification"], info["cpu_part"], info["elf_pid1"], info["virtualization"])
    sys.exit(0 if info["classification"].startswith("NATIVE") else 1)
