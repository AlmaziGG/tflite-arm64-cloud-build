"""Measure the native process, score on absolute sample time, export numerical evidence only."""
import array
import ctypes
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time

import phase33_setup as setup
from phase33_setup import D,ROOT,check,s
import speech31

def stats(seq):
    x=sorted(seq)
    def q(f,minimum):
        return x[math.ceil(len(x)*f)-1] if len(x)>=minimum else None
    return dict(n=len(x),total=sum(x),p50=q(.5,1),p95=q(.95,20),p99=q(.99,100),max=x[-1] if x else None)

def layout(name):
    """Frozen independent labels. The first two clips are adjacent on purpose."""
    pieces=[];bounds=[];position=0
    def add(data):
        nonlocal position
        pieces.append(data);position+=len(data)//2
    def clip(key):
        if s.RECORDINGS[key][4]:
            a,b=s.RECORDINGS[key][4]
            bounds.append([position+a*16,position+b*16])
        add((D/(key+".pcm")).read_bytes())
    if name in s.RECORDINGS:
        clip(name)
    elif name=="idle":
        add(bytes(32000*12))
    elif name=="noise":
        import random
        rng=random.Random(3301);add(array.array("h",(rng.randint(-600,600) for _ in range(16000*12))).tobytes())
    elif name=="quiet":
        clip("p01")
        pieces[0]=array.array("h",(int(x/4) for x in array.array("h",pieces[0]))).tobytes()
        add(bytes(64000))
    else:
        clip("n01");add(bytes(32000));clip("p01");clip("p02")
        if name!="dense":add(bytes(64000))
        clip("n02");clip("n03");add(bytes(32000));clip("p01");add(bytes(64000))
        if name=="mixed":add(bytes((60*16000-position)*2))
    return b"".join(pieces),bounds

def snapshot(pid):
    path=Path("/proc")/str(pid)
    try:
        text=(path/"status").read_text()+(path/"smaps_rollup").read_text()
        values={k:int(re.search(r"(?m)^"+k+r":\s+(\d+)",text)[1]) for k in
                ("VmRSS","VmHWM","Threads","Pss","Anonymous","Private_Dirty","RssFile")}
        values["fd"]=len(list((path/"fd").iterdir()))
        values["children"]=sum(len(f.read_text().split()) for f in (path/"task").glob("*/children"))
        ticks=[(f/"stat").read_text().rsplit(")",1)[1].split() for f in (path/"task").iterdir()]
        values["thread_cpu_ticks"]=sorted(int(v[11])+int(v[12]) for v in ticks)
        values["user_ticks"]=sum(int(v[11]) for v in ticks)
        values["system_ticks"]=sum(int(v[12]) for v in ticks)
        maps=(path/"maps").read_text()
        values["mapped_c_api"]=int("libsherpa-onnx-c-api.so" in maps)
        values["mapped_ort"]=int("libonnxruntime.so" in maps)
        return values
    except (FileNotFoundError,AttributeError,IndexError,ProcessLookupError,PermissionError):return None

def handoff_hash(blob):
    h=2166136261
    for v in memoryview(blob).cast("H"):h=((h^v)*16777619)&0xffffffff
    return h

def measured(lib,model,prefix,arch,threads,pace,case,repeat=1,endpoint=1,roll=20,guard=0,slow=0,affinity=False):
    cycle,truth=layout(case)
    cycle_n=len(cycle)//2
    intervals=[[a+i*cycle_n,b+i*cycle_n] for i in range(repeat) for a,b in truth]
    pcm=D/"fixture.pcm"
    with pcm.open("wb") as out:
        for _ in range(repeat):out.write(cycle)
    trace=D/"telemetry";events=D/"events"
    cmd=[*prefix,D/"continuous",arch,str(threads),str(int(pace)),str(endpoint),str(roll),str(guard),str(slow)]
    cpus=sorted(os.sched_getaffinity(0))
    if affinity:cmd=["taskset","-c",str(cpus[0]),*cmd]
    env=os.environ if prefix else dict(os.environ,LD_LIBRARY_PATH=str(lib))
    start=time.monotonic();mem=[];long=repeat*cycle_n>=16000*240
    timeout=180+repeat*cycle_n/16000*(3 if prefix else 1.4)
    with pcm.open("rb") as ins,trace.open("wb") as diag,events.open("wb") as ev:
        p=subprocess.Popen(cmd,cwd=model,env=env,stdin=ins,stdout=ev,stderr=diag)
        try:
            while p.poll() is None:
                age=time.monotonic()-start
                check(age<timeout,"run exceeded bounded wall time")
                m=snapshot(p.pid)
                if m and (not mem or age-mem[-1][0]>=(30 if long and age>3 else .1)):
                    mem.append([round(age,3),m])
                try:p.wait(timeout=1 if long and age>3 else .05)
                except subprocess.TimeoutExpired:pass
        finally:
            if p.poll() is None:p.kill();p.wait()
    block=[];decode=[];decode_cpu=[];lag=[];completion=[];approval=[];irow=z=None;voice=0
    for line in trace.read_text(errors="replace").splitlines():
        tag,_,v=line.partition(" ")
        if tag=="D":
            ms,c=map(float,v.split());decode.append(ms);decode_cpu.append(c)
        elif tag=="B":
            ms,l,done,active=map(float,v.split());block.append(ms);lag.append(l);completion.append(done);voice+=int(active)
        elif tag=="I":irow=list(map(float,v.split()))
        elif tag=="Z":z=list(map(float,v.split()))
    recovered={}
    with pcm.open("rb") as ins:
        for line in events.read_text().splitlines():
            tag,id_,policy,candidate,end,ingest,emitted,first,h=line.split()
            end,first=int(end),int(first);ins.seek(2*first)
            blob=ins.read(2*(end-first));key=hashlib.sha256(blob).digest()
            if key not in recovered:recovered[key]=handoff_hash(blob)
            check(tag=="E" and int(id_)==len(approval)+1 and recovered[key]==int(h),"handoff integrity")
            approval.append([int(policy),int(candidate),end,float(ingest),float(emitted)])
    metrics=[]
    for policy in range(3):
        hits=[e for e in approval if e[0]==policy]
        delays,fn,fp=speech31.match(intervals,[e[2] for e in hits])
        metrics.append(dict(tp=len(delays),fn=fn,fp=fp,events=len(hits),pcm_latency_ms=stats([d/16 for d in delays]),
                            emission_ms=stats([e[4]-e[2]/16 for e in hits]) if pace else None))
    res=dict(exit=p.returncode,mode=arch,threads=threads,pace=int(pace),endpoint=endpoint,roll=roll,guard=guard,
             affinity=[cpus[0]] if affinity else cpus,case=case,repeat=repeat,cycle_sha=s.sha(cycle),samples=cycle_n*repeat,
             processed=int(z[0]) if z else len(block)*320,wall_s=time.monotonic()-start,init=irow,
             finish=z,mem=mem,decode=stats(decode),decode_cpu=stats(decode_cpu),block=stats(block),
             backlog_ms=stats(lag),completion_ms=stats(completion),miss_20ms=sum(x>20 for x in completion),
             vad_active_blocks=voice,policy=metrics,first_events=approval[:12])
    if p.returncode==0:check(z and int(z[0])==cycle_n*repeat and len(block)==math.ceil(z[0]/320),"lost samples")
    else:check(p.returncode==9 and "overflow " in trace.read_text(errors="replace"),"unexpected runner exit")
    return res

def capped_probe(lib,model):
    """Transient cgroup v2, isolated CI worker. Read controller counters before cleanup."""
    unit="skat-p33-cap.service"
    env="LD_LIBRARY_PATH="+str(lib)
    probe=["sudo","systemd-run","--unit="+unit,"--pipe","--wait","--quiet","--service-type=exec",
           "--uid="+str(os.getuid()),"--property=RemainAfterExit=no","--property=MemoryMax=134217728",
           "--property=CPUQuota=100%","--working-directory="+str(model),"--setenv="+env]
    pcm,_=layout("dense")
    # Open the controller from inside the actual constrained service.
    script='g=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup); "$@" >/dev/null 2>/dev/null; rc=$?; cat "$g"/memory.max "$g"/memory.peak "$g"/cpu.max "$g"/memory.current "$g"/memory.events; exit "$rc"'
    res=subprocess.run([*probe,"/bin/bash","-c",script,"probe",D/"continuous","A","1","0","1","20","0","0"],
                       input=pcm,capture_output=True,timeout=90)
    lines=res.stdout.decode().splitlines()
    if len(lines)<5 or lines[0]!="134217728":return dict(enforced=0,exit=res.returncode)
    return dict(enforced=1,exit=res.returncode,limit=int(lines[0]),peak=int(lines[1]),
                cpu_quota=list(map(int,lines[2].split())),current_after=int(lines[3]),oom_kill=int(dict(v.split() for v in lines[4:])["oom_kill"]))

def main(job):
    guest=job=="guest"
    lib,model,inventory=setup.prepare("guest" if guest else "host")
    cpu_name=re.search(r"(?m)^model name\s*:\s*(.+)$",Path("/proc/cpuinfo").read_text())
    cc=ROOT/"work/armgnu103/bin/aarch64-none-linux-gnu-g++" if guest else "g++"
    machine=dict(kernel=platform.release(),cpu=cpu_name[1].strip() if cpu_name else "unknown",
                 clock_ticks=os.sysconf("SC_CLK_TCK"),compiler=subprocess.check_output([cc,"-dumpfullversion"],text=True).strip(),
                 qemu=subprocess.check_output(["qemu-aarch64","--version"],text=True).splitlines()[0] if guest else None)
    runtime=lib/"libonnxruntime.so"
    report=dict(commit=os.environ["GITHUB_SHA"],job=job,inventory=inventory,ort=[],cap={},machine=machine,
                archive_bytes={p.name:p.stat().st_size for p in D.glob("*.tar.bz2")},runs={})
    if guest:
        prefixes=setup.prefixes(lib)
    else:
        prefixes={"host":[]}
    for n,prefix in prefixes.items():
        env=os.environ if prefix else dict(os.environ,LD_LIBRARY_PATH=str(lib))
        subprocess.run([*prefix,D/"continuous","test"],env=env,check=True)
        version=subprocess.check_output([*prefix,D/"continuous","version"],env=env,text=True).strip()
        if version not in report["ort"]:report["ort"].append(version)
        baseline=setup.reproduce(model,lib,prefix)
        runs=[]
        def run(arch,t,pace,case,**kw):
            result=measured(lib,model,prefix,arch,t,pace,case,**kw)
            runs.append(result)
            return result
        if job.startswith("soak"):
            arch=job[-1]
            run(arch,1,True,"mixed",repeat=60,affinity=True)
            # Saturated accelerated stress. One process, no model reload on cycle boundaries.
            run(arch,1,False,"dense",repeat=400,affinity=True)
        elif guest:
            for arch in ("A","B"):
                run(arch,1,False,"mixed")
                run(arch,1,True,"mixed",repeat=5)
        else:
            report["cap"]=capped_probe(lib,model)
            for arch in ("A","B"):
                for t in (1,2):
                    for _ in range(3):run(arch,t,False,"dense")
                    run(arch,t,True,"dense")
                for case in [*s.RECORDINGS,"quiet","idle","noise","mixed"]:
                    run(arch,1,False,case)
                run(arch,1,False,"dense",endpoint=0,roll=0)
                run(arch,1,False,"p01",guard=1000000)
            overflow=run("A",1,True,"p01",slow=80)
            check(overflow["exit"]==9,"slow consumer undetected")
            broken=subprocess.run([D/"continuous","A","1","0","0","20","0","0"],input=b"x",cwd=model,
                                  env=env,capture_output=True)
            check(broken.returncode!=0 and not broken.stdout,"malformed PCM")
            broken=subprocess.run([D/"continuous","A","1","0","0","20","0","0"],input=b"",cwd=D,
                                  env=env,capture_output=True)
            check(broken.returncode!=0,"missing model accepted")
        report["runs"][n]=dict(baseline=baseline,measurements=runs)
    Path(job+".json").write_text(json.dumps(report,sort_keys=True,allow_nan=False))

if __name__=="__main__":main(sys.argv[1])
