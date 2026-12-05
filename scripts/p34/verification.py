"""Public projection and numeric checks, independent of the native benchmark process."""
import json
import math
import re
import statistics
import references as ref

require=ref.check
MIB=1048576
FILES={"phase34-summary.json","native-measurements.json","deployment-manifest.json","address-handoff-summary.json",
       "regression-results.json","origins.json","PHASE-3.4-REPORT.md","MRC01-READONLY-AND-BACKUP-PLAN.md"}
MODEL_ARCHIVE="https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/"+ref.evidence.u.stt.MODEL+".tar.bz2"
SDK_ARCHIVE="https://github.com/k2-fsa/sherpa-onnx/releases/download/v1.13.8/"+ref.evidence.u.guest.SDK+".tar.bz2"


def numeric(obj):
    if obj is None:return
    if isinstance(obj,(list,tuple)):
        for v in obj:numeric(v)
    elif isinstance(obj,dict):
        for k,v in obj.items():
            require(k=="core_sched.force_idle_usec" or re.fullmatch(r"[a-zA-Z0-9_-]{1,50}",k),"unsafe numeric key")
            numeric(v)
    else:require(type(obj) in (int,float,bool) and math.isfinite(obj),"non-numeric value")


def exact(d,names):
    require(isinstance(d,dict) and set(d)==set(names.split()),"unexpected report schema")


def stat(d):
    exact(d,"n total p50 p95 p99 max");numeric(d);n=d["n"]
    require(type(n) is int and n>=0,"stat count")
    for key,minimum in (("p50",1),("p95",20),("p99",100),("max",1)):
        require((d[key] is not None)==(n>=minimum),"quantile support")
    vals=[d[k] for k in ("p50","p95","p99","max") if d[k] is not None]
    require(vals==sorted(vals),"quantile order")


def public_row(row,inventory):
    exact(row,"reason exit planned written completed read fed remaining blocked queue_peak_samples pipe_cap_bytes pipe_peak_bytes first5s_queue_ms last5s_queue_ms paced fixture_sha repeat snapshots init finish wall_s mem_before_kib mem_after_kib affinity providers metrics policies events exit_after_ready")
    require(row["reason"] in ("complete","startup-failure","queue-overflow","child-exit","watchdog"),"unknown exit")
    require(re.fullmatch("[a-f0-9]{64}",row["fixture_sha"]),"PCM hash")
    numeric({k:v for k,v in row.items() if k not in {"reason","fixture_sha","providers","metrics","policies"}})
    require(0<=row["completed"]<=row["written"]<=row["planned"] and row["remaining"]==row["planned"]-row["completed"],"frontiers")
    require(row["pipe_cap_bytes"]<=32000 and row["pipe_peak_bytes"]<=row["pipe_cap_bytes"],"pipe capacity")
    if row["providers"] is not None:
        exact(row["providers"],"loader libonnxruntime.so libsherpa-onnx-c-api.so")
        require(row["providers"]["loader"]==["ld-linux-aarch64.so.1"],"unrecognized ARM loader")
        for name in ("libonnxruntime.so","libsherpa-onnx-c-api.so"):
            require(row["providers"][name]==inventory[name][0],"provider digest")
    for key in ("first5s_queue_ms","last5s_queue_ms"):stat(row[key])
    exact(row["metrics"],"decode decode_cpu block arrival queue dequeue pipe delivery")
    for d in row["metrics"].values():stat(d)
    require(row["metrics"]["decode"]["n"]==row["metrics"]["decode_cpu"]["n"],"Decode accounting")
    if row["reason"]=="complete":
        finish=row["finish"]
        require(row["exit"]==0 and row["providers"] and len(finish)==9 and row["written"]==row["fed"]==finish[0]==finish[1]==row["planned"]==row["completed"],"incomplete run")
        require(row["metrics"]["block"]["n"]==(row["planned"]+319)//320,"block mismatch")
    for _,m in row["snapshots"]:
        exact(m,"VmRSS VmHWM Threads Pss Anonymous Private_Dirty RssFile fd children thread_cpu_ticks user_ticks system_ticks mapped_c_api mapped_ort minor_faults major_faults swap_kib")
    require(len(row["policies"])==4,"policy count")
    for p in row["policies"]:
        exact(p,"tp fp fn pcm_ms consumer_ms");numeric(p);stat(p["pcm_ms"])
        require(p["pcm_ms"]["n"]==p["tp"],"match count")
        if row["paced"]:stat(p["consumer_ms"])
        else:require(p["consumer_ms"] is None,"offline wall latency")
    if row["events"] is not None:
        for p,events in zip(row["policies"],row["events"],strict=True):
            require(len(events)==p["tp"]+p["fp"] and all(0<c<=t<=row["planned"] for c,t,_ in events),"event domains")


def screened(r):
    if not r or r["reason"]!="complete" or r["exit"]!=0:return False
    lag=r["metrics"]["queue"]
    return (r["planned"]==r["fed"]==r["completed"] and r["queue_peak_samples"]<=16000 and
            (not r["paced"] or (lag["p95"]<=100 and lag["p99"]<=200 and r["last5s_queue_ms"]["p50"]<=100)) and
            all(p["fn"]==p["fp"]==0 for p in r["policies"][:2]))


def memory(row):
    points=[(t,m) for t,m in row["snapshots"] if m["VmRSS"]>0]
    warm=[p for p in points if p[0]>=300]
    result={"samples":len(points),"peak_rss_mib":max((v["VmHWM"]/1024 for _,v in points),default=None)}
    if len(warm)>=2:
        x=[t/60 for t,_ in warm]
        for k in ("VmRSS","Pss"):
            y=[m[k]/1024 for _,m in warm]
            result[k]=dict(median_mib=statistics.median(y),delta_mib=y[-1]-y[0],slope_mib_min=statistics.linear_regression(x,y).slope)
        result["fds"]=[min(m["fd"] for _,m in warm),max(m["fd"] for _,m in warm)]
        result["threads"]=[min(m["Threads"] for _,m in warm),max(m["Threads"] for _,m in warm)]
    return result


def derive(native,deploy,prior,reg):
    rows=native["workloads"];files=deploy["files"]
    require(set(files)==set(prior) and all(files[n][:2]==prior[n][:2] for n in files if n!="continuous"),"inventory mismatch")
    require(deploy["identical"]==(files["continuous"][:2]==prior["continuous"][:2]),"binary identity")
    require(native["version"]=="1.28.2" and native["platform"]["elf_self"]==183 and native["platform"]["elf_pid1"]==183
            and native["platform"]["environment"]=="github-hosted" and native["platform"]["translated"] is False,"native provenance")
    for k,row in rows.items():
        require(re.fullmatch(r"p0[12]|n0[123]|(?:observed|baseline)[0-2]|lexical42|straddle[01]|slow|restart|guard-handoff|mixed60|mixed300|dense300|soak3600|fleurs|contention60|cap(?:96|128|160)-(?:mixed|dense)(?:60|300)",k),"unknown workload")
        public_row(row,files)
        if row["reason"]=="complete" and not k.startswith("baseline"):
            require(row["read"]==row["completed"],"observed read frontier")
    require(sum(v["ran"] for v in reg["legacy"])==153 and [v["ran"] for v in reg["phase33"]]==[11,5,10,10,10] and
            all(v["exit"]==v["skipped"]==0 for v in [*reg["legacy"],*reg["phase33"],reg["phase34"]]),"regression provenance")
    functional=all(k in rows and screened(rows[k]) for k in ("p01","p02","n01","n02","n03"))
    pairs=[]
    for i in range(3):
        a,b=(rows.get(k+str(i)) for k in ("baseline","observed"))
        pairs.append(a and b and [[e[:2] for e in g] for g in a["events"][:3]]==[[e[:2] for e in g] for g in b["events"][:3]])
    if "lexical42" in rows:
        lex=rows["lexical42"]["policies"][1]
        functional=bool(functional and all(pairs) and all(native["offsets_equal"]) and lex["tp"]>=40 and lex["fp"]==0)
    else:functional=False
    compute=all(rows.get("baseline"+str(i),{}).get("finish") and rows["baseline"+str(i)]["finish"][3]*16/rows["baseline"+str(i)]["planned"]<1 for i in range(3))
    if "functional" in native["gates"]:require(functional==native["gates"]["functional"] and compute==native["gates"]["compute"],"functional gate")
    paced=["mixed60","mixed300","dense300"]
    rt="FAIL" if any(k in rows and not screened(rows[k]) for k in paced) else ("PASS" if all(k in rows and screened(rows[k]) for k in paced) and compute else "NOT TESTED")
    soak=rows.get("soak3600");mem=memory(soak) if soak else {}
    stable=soak and screened(soak) and all(p["tp"]==180 for p in soak["policies"][:2]) and soak["planned"]==57600000 and soak["finish"][3]>=3599999 and "Pss" in mem and all(
        mem[k]["delta_mib"]<=5 and mem[k]["slope_mib_min"]<=.1 for k in ("Pss","VmRSS")) and mem["fds"][0]==mem["fds"][1] and mem["threads"][0]==mem["threads"][1]
    neg=rows.get("fleurs")
    negative=neg and neg["exit"]==0 and neg["planned"]==28825920 and neg["fixture_sha"]==ref.evidence.h.PCM and all(p["fp"]==0 for p in neg["policies"])
    return dict(functional=("PASS" if functional else "FAIL") if "lexical42" in rows else "NOT TESTED",real_time=rt,soak=("PASS" if stable else "FAIL") if soak else "NOT TESTED",
                memory=mem,negative=("PASS" if negative else "FAIL") if neg else "NOT TESTED",compute=bool(compute))


def sanitized(files):
    require(set(files)==FILES,"final allowlist")
    for name,body in files.items():
        require(len(body)<4_000_000,"size bound")
        text=body.decode("utf8")
        require(not re.search(r"(/home/runner/|/tmp/|[A-Za-z]:\\Users\\|github_pat_|gh[pousr]_[A-Za-z0-9]{20}|Bearer [A-Za-z0-9]|-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY)",text),"private material")
        if name.endswith(".json"):json.loads(text,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite")))
