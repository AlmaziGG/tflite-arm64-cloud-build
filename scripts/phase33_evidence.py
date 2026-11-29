"""Strict numerical projection and deterministic aggregate report from run-bound artifacts."""
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import zipfile
import phase33_setup as u
import phase33_holdout as h
from phase2d import check

JOBS=("short","guest","soakA","soakB")
NAME="phase33-verified-evidence"
OUT=Path("public33")
FILES={j+".json" for j in JOBS}|{"PHASE-3.3-REPORT.md","source-pins.json","regression-results.json","speech-holdout.json"}
def archive(data,digest,names):
    check("sha256:"+u.s.sha(data)==digest,"archive digest")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        check(sorted(z.namelist())==sorted(names),"member allowlist")
        check(all(i.file_size<2000000 and not stat.S_ISLNK(i.external_attr>>16) for i in z.infolist()),"unsafe member")
        return {n:z.read(n) for n in names}
def keys(d,expected):check(set(d)==set(expected.split()),"invalid report fields")
def validate(job,d,commit):
    keys(d,"commit job inventory ort archive_bytes runs cap machine")
    keys(d["machine"],"kernel cpu clock_ticks compiler qemu")
    for key in ("kernel","cpu","compiler","qemu"):
        value=d["machine"][key]
        if key=="qemu" and job!="guest":check(value is None,"QEMU scope")
        else:check(isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9_.()+@ :~-]{1,130}",value),"machine metadata")
    check(type(d["machine"]["clock_ticks"]) is int and d["machine"]["clock_ticks"]>0,"clock ticks")
    if job=="short":
        cap=d["cap"]
        keys(cap,"enforced exit limit peak cpu_quota oom_kill current_after" if cap["enforced"] else "enforced exit")
        check(all(type(v) is int for k,v in cap.items() if k!="cpu_quota"),"controller values")
        if cap["enforced"]:check(cap["limit"]==134217728 and cap["cpu_quota"]==[100000,100000],"actual limits")
    else:check(d["cap"]=={},"unexpected limits")
    check(d["commit"]==commit and d["job"]==job,"run identity")
    check(set(d["inventory"])==set(u.MODEL_FILES)|{"libonnxruntime.so","libsherpa-onnx-c-api.so","continuous"},"file inventory")
    for h,n,size in d["inventory"].values():
        check(re.fullmatch("[a-f0-9]{64}",h) and type(n) is int and n>0 and type(size) is int and size>0,"file identity")
    check(all(re.fullmatch(r"1\.\d+\.\d+",v) for v in d["ort"]) and len(d["ort"])==1,"ORT version")
    check(set(d["archive_bytes"])=={n+".tar.bz2" for n in ([u.stt.SDK,u.stt.MODEL,u.guest.SDK] if job=="guest" else [u.stt.SDK,u.stt.MODEL])},"archive names")
    check(set(d["runs"])==({"14","15"} if job=="guest" else {"host"}),"environment coverage")
    for group in d["runs"].values():
        keys(group,"baseline measurements")
        check(group["baseline"]==dict(p01=44800,p02=33600,n01=None,n02=None,n03=None),"baseline mismatch")
        rows=group["measurements"]
        check(len(rows)==({"short":39,"guest":4,"soakA":2,"soakB":2}[job]),"measurement count")
        for r in rows:
            keys(r,"exit mode threads pace endpoint roll guard affinity case repeat cycle_sha samples processed wall_s init finish mem decode decode_cpu block backlog_ms completion_ms miss_20ms vad_active_blocks policy first_events")
            check(r["mode"] in ("A","B") and r["case"] in {*u.s.RECORDINGS,"dense","mixed","quiet","idle","noise"} and
                  re.fullmatch("[a-f0-9]{64}",r["cycle_sha"]) and r["threads"] in (1,2),"profile")
            if job.startswith("soak"):
                check(r["mode"]==job[-1] and (r["case"],r["repeat"],r["pace"]) in (("mixed",60,1),("dense",400,0)),"soak config")
            # The only public string values are the validated identifiers above.
            def numeric(x):
                if x is None:return
                if isinstance(x,list):
                    for v in x:numeric(v)
                else:check(type(x) in (int,float) and math.isfinite(x),"non-numeric measurement")
            for k in "exit threads pace endpoint roll guard affinity repeat samples processed wall_s init finish miss_20ms vad_active_blocks first_events".split():numeric(r[k])
            for t,m in r["mem"]:
                keys(m,"VmRSS VmHWM Threads Pss Anonymous Private_Dirty RssFile fd children thread_cpu_ticks user_ticks system_ticks mapped_c_api mapped_ort")
                numeric([t,*m.values()])
            def statcheck(st):
                keys(st,"n total p50 p95 p99 max");numeric(list(st.values()))
                check((st["p95"] is not None)==(st["n"]>=20) and (st["p99"] is not None)==(st["n"]>=100),"quantile sample count")
            for k in ("decode","decode_cpu","block","backlog_ms","completion_ms"):statcheck(r[k])
            check(len(r["policy"])==3 and r["decode"]["n"]==r["decode_cpu"]["n"],"metric domains")
            for p in r["policy"]:
                keys(p,"tp fn fp events pcm_latency_ms emission_ms")
                numeric([p["tp"],p["fn"],p["fp"],p["events"]]);statcheck(p["pcm_latency_ms"])
                if p["emission_ms"] is not None:statcheck(p["emission_ms"])
                check(p["events"]==p["tp"]+p["fp"] and p["tp"]==p["pcm_latency_ms"]["n"],"event accounting")
            check(r["exit"] in (0,9) and r["processed"]<=r["samples"],"runner exit")
            if r["exit"]==0:
                check(len(r["finish"])==9 and r["finish"][2]<=r["finish"][5] and 0<=r["finish"][8]<=r["finish"][1],"lifecycle counters")
                check(r["finish"][0]==r["samples"]==r["processed"] and r["block"]["n"]==math.ceil(r["samples"]/320),"incomplete input")
                if r["mode"]=="A":check(r["finish"][1]==r["processed"],"continuous feed gap")
                if r["pace"]:check(r["finish"][3]+1>=r["samples"]/16,"scaled clock")
def docs(parts,commit,commits=None):
    for j in JOBS:validate(j,parts[j],commits[j] if commits else commit)
    def dump(x):return (json.dumps(x,sort_keys=True,allow_nan=False)+"\n").encode()
    bodies={j+".json":dump(parts[j]) for j in JOBS}
    h.validate(parts["holdout"],commits["holdout"] if commits else commit)
    bodies["speech-holdout.json"]=dump(parts["holdout"])
    bodies["source-pins.json"]=dump(dict(base=u.BASE,reference=u.REFERENCE,host=u.stt.SDK_PIN,arm=u.guest.PIN,
        header=u.HEADER,vad=u.VAD,model=u.stt.PIN,pcm_source="CC BY 4.0 Tatoeba",authors=["fjay69","EugeneGS"]))
    bodies["regression-results.json"]=dump({"baseline_suites":[24,52,12,6,8,15,10,4,11,11],"baseline_total":153})
    lines=["# PHASE 3.3 measured runs","","Host soak, one recognizer, one allowed CPU, 1 inference thread.",
           "","|Mode|elapsed seconds|CPU seconds|actual decode calls|resets|TP/FN/FP|late blocks >20 ms|",
           "|---|---:|---:|---:|---:|---:|---:|"]
    for j in JOBS[2:]:
        r=parts[j]["runs"]["host"]["measurements"][0];p=r["policy"][0];z=r["finish"]
        lines.append(f"|{j[-1]}|{round(z[3]/1000,2) if z else 'incomplete'}|{round(z[4]/1000,2) if z else '-'}|{r['decode']['n']}|{z[2] if z else '-'}|{p['tp']}/{p['fn']}/{p['fp']}|{r['miss_20ms']}|")
    lines+=["","Times are monotonic wall times. Decode and block durations are in milliseconds. Memory samples are in KiB.",
            "No independent direct calls. Repeated public mentions are engineering stimuli. Physical device not tested."]
    bodies["PHASE-3.3-REPORT.md"]=("\n".join(lines)+"\n").encode()
    return bodies
def main(mode):
    env=os.environ; commit=env["GITHUB_SHA"]
    if mode in JOBS:
        validate(mode,json.loads(Path(mode+".json").read_bytes()),commit);return
    if mode=="assemble":
        parts={}
        for j in JOBS:
            data,digest=u.ref.p.ref.b.public.download(dict(env,ARTIFACT_ID=env[j.upper()+"_ID"]),name="phase33-"+j)
            parts[j]=json.loads(archive(data,digest,{j+".json"})[j+".json"])
        data,digest=u.ref.p.ref.b.public.download(dict(env,ARTIFACT_ID=env["HOLDOUT_ID"]),name="phase33-holdout")
        parts["holdout"]=json.loads(archive(data,digest,{"speech-holdout.json"})["speech-holdout.json"])
        files=docs(parts,commit)
        OUT.mkdir(exist_ok=True)
        for n,b in files.items():(OUT/n).write_bytes(b)
        (OUT/"SHA256SUMS").write_bytes(u.ref.p.sums(files))
    else:
        data,digest=u.ref.p.ref.b.public.download(env,name=NAME)
        files=archive(data,digest,FILES|{"SHA256SUMS"})
        check(files.pop("SHA256SUMS")==u.ref.p.sums(files),"inner manifest")
        parts={j:json.loads(files[j+".json"]) for j in JOBS}
        parts["holdout"]=json.loads(files["speech-holdout.json"])
        check(files==docs(parts,commit),"derived report mismatch")
        print("Verified",digest)
if __name__=="__main__":main(sys.argv[1])
