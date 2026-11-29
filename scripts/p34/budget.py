"""Disposable-runner cgroup v2 limits and conditional planning budgets."""
import math
import os
from pathlib import Path
import subprocess
import time

MIB=1048576


def budget(total,available,incremental,measured):
    if not 0<=available<=total or min(incremental,measured)<0:raise ValueError("budget units")
    reserve=max(32,.15*total)
    return dict(reserve_mib=reserve,safe_detector_mib=available-incremental-reserve,
                margin_mib=available-incremental-reserve-measured)


def bound(hours):
    if hours<=0:raise ValueError("missing exposure")
    return -math.log(.05)/hours


class Limit:
    def __init__(self,mib):
        if mib not in (96,128,160):raise ValueError("unexpected cap")
        self.group=Path("/sys/fs/cgroup")/f"skat-p34-{os.getpid()}-{mib}"
        self.limit=mib*MIB

    def set(self,name,value):
        subprocess.run(["sudo","-n","tee",self.group/name],input=str(value),text=True,stdout=subprocess.DEVNULL,check=True)

    def __enter__(self):
        if self.group.exists() or "memory" not in Path("/sys/fs/cgroup/cgroup.controllers").read_text().split():
            raise RuntimeError("isolated memory controller unavailable")
        subprocess.run(["sudo","-n","mkdir",self.group],check=True)
        try:
            self.set("memory.max",self.limit);self.set("memory.swap.max",0)
            if self.group.joinpath("memory.max").read_text().strip()!=str(self.limit):raise RuntimeError("cap not enforced")
            if self.group.joinpath("memory.swap.max").read_text().strip()!="0":raise RuntimeError("swap not limited")
        except BaseException:
            self.__exit__(None,None,None);raise
        return self

    def attach(self,proc):
        for _ in range(250):
            if "\nState:\tT" in Path(f"/proc/{proc.pid}/status").read_text():break
            time.sleep(.01)
        else:raise RuntimeError("child not stopped")
        self.set("cgroup.procs",proc.pid)
        if str(proc.pid) not in (self.group/"cgroup.procs").read_text().split():raise RuntimeError("child outside cap")
        import signal
        os.kill(proc.pid,signal.SIGCONT)

    def measure(self):
        def pairs(name):
            file=self.group/name
            return {k:int(v) for k,v in (line.split() for line in file.read_text().splitlines())} if file.exists() else None
        def scalar(name):
            file=self.group/name
            return int(file.read_text().strip()) if file.exists() else None
        return dict(limit=self.limit,peak=scalar("memory.peak"),current=scalar("memory.current"),swap_peak=scalar("memory.swap.peak"),
                    memory_events=pairs("memory.events"),cpu_stat=pairs("cpu.stat"))

    def __exit__(self,*args):
        subprocess.run(["sudo","-n","rmdir",self.group],check=True)
