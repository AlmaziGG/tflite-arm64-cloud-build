"""Native A/1 experiment, with short-gate progression and explicit measured failures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import references
import phase33 as old
import phase33_clips as clips
import phase33_holdout as fleurs
import phase33_setup as u
import platform_info
import stream
import handoff
from budget import Limit, bound

ROOT=Path("work/p34")
OUT=ROOT/"native.json"


def dump(obj):
    temp=OUT.with_suffix(".tmp")
    temp.write_text(json.dumps(obj,allow_nan=False,separators=(",",":")))
    temp.replace(OUT)


def periodic(pcm,labels,seconds):
    n=seconds*16000;cycle=len(pcm)//2;copies,tail=divmod(n,cycle)
    intervals=[[a+i*cycle,b+i*cycle] for i in range(copies) for a,b in labels]
    return pcm*copies+bytes(2*tail),intervals


def screen(row):
    lag=row["metrics"]["queue"]
    return (row["reason"]=="complete" and row["exit"]==0 and row["planned"]==row["completed"]==row["fed"]
            and row["queue_peak_samples"]<=16000 and
            (not row["paced"] or (lag["p95"]<=100 and lag["p99"]<=200 and row["last5s_queue_ms"]["p50"]<=100))
            and all(p["fn"]==p["fp"]==0 for p in row["policies"][:2]))


def audit(lib):
    libraries=[lib/"libonnxruntime.so",lib/"libsherpa-onnx-c-api.so"]
    results={}
    for ota in ("14","15"):
        root=Path(f"work/ota/capsule{ota}/rootfs").resolve()
        results[ota]={}
        for elf in [*libraries,u.D/"original",u.D/"continuous",u.D/"observed"]:
            args=[sys.executable,"scripts/verify_elf_abi.py",elf,root,"--allow-library",libraries[0],"--allow-library",libraries[1]]
            p=subprocess.run(args,capture_output=True,timeout=120)
            results[ota][elf.name]=p.returncode
            if p.returncode:
                detail=p.stderr.decode(errors="replace").splitlines()[-1:]
                print("ABI",ota,elf.name,p.returncode,[s.replace(str(u.ROOT),"<workspace>")[:450] for s in detail],flush=True)
        # Strict acceptance precedes a single new-instrumentation functional smoke.
        if not any(results[ota].values()):
            model=Path((u.D/"model-dir").read_text())
            cmd=["qemu-aarch64","-cpu","cortex-a35","-L",root,"-U","LD_PRELOAD","-U","LD_AUDIT","-E","LD_LIBRARY_PATH="+str(lib),
                 u.D/"observed","A","1","0","1","20","0","0"]
            p=subprocess.run(cmd,input=(u.D/"p01.pcm").read_bytes(),cwd=model,capture_output=True,timeout=100)
            ev=[int(l.split()[4]) for l in p.stdout.splitlines() if l.startswith(b"E ") and l.split()[2]==b"0"]
            results[ota]["qemu_functional"]=p.returncode==0 and ev==[44800]
            if not results[ota]["qemu_functional"]:
                err=[x for x in p.stderr.splitlines() if not x.startswith((b"D ",b"B ",b"P ",b"R ",b"T "))]
                print("Guest smoke",ota,"exit",p.returncode,"events",ev,"error",str(err[:3])[:300].replace(str(u.ROOT),"<workspace>"),flush=True)
    return results


def main(mode):
    lib=u.D/u.guest.SDK/"lib";model=Path((u.D/"model-dir").read_text())
    inventory=json.loads((ROOT/"deployment.json").read_text())
    observed=u.D/"observed";original=u.D/"continuous"
    native=platform_info.observe()
    u.check(native["classification"].startswith("NATIVE") and platform_info.elf_machine(original)==183,"not native ARM")
    version=subprocess.check_output([original,"version"],env=stream.clean(lib),text=True).strip()
    u.check(version=="1.28.2","loaded ORT changed")
    if mode=="audit":
        results=audit(lib);(ROOT/"audit.json").write_text(json.dumps(results))
        print("OTA results",results,flush=True)
        u.check(all(all(x==0 for k,x in v.items() if k!="qemu_functional") for v in results.values()),"strict ABI closure")
        return
    doc=dict(commit=os.environ["GITHUB_SHA"],platform=native,version=version,workloads={},caps={},errors=[],gates={})
    rows=doc["workloads"]
    def measure(key,pcm,labels,**kw):
        exe=kw.pop("exe",observed)
        row=stream.run(lib,model,exe,pcm,labels,expected=inventory["files"],**kw)
        rows[key]=row;dump(doc);print(key,row["reason"],row["exit"],row["completed"],flush=True)
        return row
    dense,bounds=old.layout("dense");mixed,mix_bounds=old.layout("mixed")
    for name in u.s.RECORDINGS:
        pcm,labels=old.layout(name);measure(name,pcm,labels,keep_events=True)
    pairs=[]
    for i in range(3):
        trial=[]
        for label,exe in (("baseline",original),("observed",observed)):
            r=measure(label+str(i),dense,bounds,exe=exe,keep_events=True)
            trial.append([[(a,b) for a,b,_ in g] for g in r["events"][:3]])
        pairs.append(trial[0]==trial[1])
    pcm,lengths=clips.fixture();edges=[];end=0
    for n in lengths:edges.append([end,end+n]);end+=n+32000
    row=measure("lexical42",pcm,edges,keep_events=True)
    prior=json.loads((ROOT/"refs/lexical"/clips.FILE).read_bytes())["guest"]["runs"]["14"]["A"]["events"]
    positions=[[[e[1] for e in row["events"][p]],[v for pol,v in prior if pol==p]] for p in range(3)]
    doc["offsets_equal"]=[a==b for a,b in positions]
    doc["gates"]["functional"]=all(pairs) and all(doc["offsets_equal"]) and row["policies"][1]["tp"]>=40 and row["policies"][1]["fp"]==0 and all(screen(rows[k]) for k in u.s.RECORDINGS)
    doc["gates"]["compute"]=all(rows["baseline"+str(i)]["finish"][3]*16/ (len(dense)//2)<1 for i in range(3))
    # Engineer a boundary 200 ms after annotated onset, with ordinary endpointing retained.
    # A second control below disables endpoint only to force the 20 s rollover deterministically.
    w,lb=old.layout("p01");pad=320000-lb[0][0]-3200
    for ep in (1,0):
        measure("straddle"+str(ep),bytes(2*pad)+w+bytes(64000),[[a+pad,b+pad] for a,b in lb],endpoint=ep,keep_events=True)
    fail=measure("slow",mixed,mix_bounds,paced=True,slow=85)
    u.check(fail["reason"]=="queue-overflow" and fail["completed"]<fail["planned"],"overflow not detected")
    measure("restart",*old.layout("p01"),split=True,keep_events=True)
    # A contiguous synthetic command marker starts immediately after the annotated
    # word. Deliberately put its first samples before the actual stable decision.
    w,lb=old.layout("p01")
    cmd_start=lb[0][1]
    import array
    marker=array.array("h",(((i*17)%101)-50 for i in range(16000))).tobytes()
    pair=w+bytes(64000)+w[:cmd_start*2]+marker+bytes(64000)
    offset=(len(w)+64000)//2
    shifted=[[a+offset,b+offset] for a,b in lb]
    hr=measure("guard-handoff",pair,shifted,guard=offset,split=True,keep_events=True,paced=True)
    stable=hr["events"][1]
    if len(stable)==1:
        doc["handoff"]=handoff.transport(pair,stable[0][0],stable[0][1],offset+cmd_start)
    else:
        doc["handoff"]=None
    doc["stall_rejected"]=handoff.test_stall()
    bad=subprocess.run([original,"A","1","0","1","20","0","0"],cwd=model,env=stream.clean(lib),input=b"x",capture_output=True,timeout=30)
    doc["malformed_exit"]=bad.returncode;u.check(bad.returncode and not bad.stdout,"malformed accepted")
    if doc["gates"]["functional"] and doc["gates"]["compute"]:
        for key,data,labels in (("mixed60",mixed,mix_bounds),("mixed300",*periodic(mixed,mix_bounds,300)),("dense300",*periodic(dense,bounds,300))):
            row=measure(key,data,labels,paced=True)
            doc["gates"][key]=screen(row);dump(doc)
            if not screen(row):break
        if doc["gates"].get("dense300"):
            measure("soak3600",mixed,mix_bounds,repeats=60,paced=True)
            doc["gates"]["soak3600"]=screen(rows["soak3600"]);dump(doc)
    p=ROOT/"fleurs";p.mkdir(exist_ok=True)
    fleurs.download("test.tsv",p/"labels",fleurs.TSV)
    selected=fleurs.labels((p/"labels").read_text(encoding="utf8"))
    fleurs.download("audio/test.tar.gz",p/"source",fleurs.AUDIO)
    joined,idx,ends,n=fleurs.prepare_pcm(p,p/"source",selected,shutil.which("ffmpeg") or "ffmpeg")
    u.check(fleurs.digest(idx)==fleurs.MANIFEST and u.sha(joined)==fleurs.PCM and n==fleurs.SAMPLES,"FLEURS PCM")
    neg=measure("fleurs",joined.read_bytes(),[])
    doc["gates"]["negative"]=neg["exit"]==0 and all(v["fp"]==0 for v in neg["policies"])
    doc["negative_upper_95"]=bound(n/(16000*3600))
    if doc["gates"].get("dense300"):
        load=subprocess.Popen([sys.executable,"-c","import time,os; os.sched_setaffinity(0,{min(os.sched_getaffinity(0))}); stop=time.monotonic()+65\nwhile time.monotonic()<stop:\n end=time.monotonic()+.025\n while time.monotonic()<end: pass\n time.sleep(.075)"])
        try:measure("contention60",mixed,mix_bounds,paced=True)
        finally:
            load.terminate();load.wait()
        for mib in (96,128,160):
            steps={}
            for seconds in (60,300):
                for fixture,body,lab in (("mixed",mixed,mix_bounds),("dense",dense,bounds)):
                    key=f"cap{mib}-{fixture}{seconds}"
                    try:
                        with Limit(mib) as cap:
                            row=measure(key,*periodic(body,lab,seconds),paced=True,cap=cap)
                            steps[key]=cap.measure()
                    except (OSError,RuntimeError,subprocess.CalledProcessError) as exc:
                        steps[key]={"unavailable":type(exc).__name__};break
                    if not screen(row) or steps[key]["memory_events"]["oom_kill"]:break
                else:continue
                break
            doc["caps"][str(mib)]=steps;dump(doc)
    dump(doc)


if __name__=="__main__":main(sys.argv[1])
