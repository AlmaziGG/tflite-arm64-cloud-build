"""Reconstruct the public result exclusively from identified CI jobs and immutable inputs."""
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import lab
from lab import ref

BRANCH="codex/phase4-standalone-voice-agent-20261205"
REPO=ref.REPO
JOBS={
    "regression":(47513221278,"d1d60e5fea75e612ee6508a2d9db4762ebaf66d0","trial (regression)"),
    **{k:(47514074484,"14b621aa5617b132d4e613ea465e4bd86683c160",f"trial ({k})") for k in ("host","arm","abi")},
    **{k:(47515305455,"ea6102ff315ff47700c261618a511a7d76dac01b",f"supplement ({k})") for k in ("contracts","pressure")}
}
NAME="phase4-verified-evidence"
OFFLINE=(47516025672,"69f51d3de14b9197f818f7592443b2b3e18e7332")
ARCHIVES={
    "host":(15930591981,"f53261d4c918cbfada23bf2d026770fa1840a44291dbeb99eeb326279c2ca336"),
    "arm":(15930726070,"fa87e52862a8d6a62359caacdf685268bf5d068b9f4f00bbc2255f48a9a7c71b"),
    "abi":(15930193346,"846695e0ed1ff453f19fd47a05347694686440fb11a13fb88fd65d866cd652bc"),
    "regression":(15930535472,"183ab3feb3c0d21b6c7173226a77663ccccf7c43ddc5c3d78bc5711f1b9ae658"),
    "contracts":(15930915727,"cee25dbaea08616345190e4b87d61bc66ee034ad2d513cf1da15521b8aaf87f8"),
    "pressure":(15930627838,"37e9de441e0ee8937f12a3d18370eef461df698286fcf940d0860588315e69d3"),
}
FILES=set("PHASE-4-REPORT.md reuse-assessment.json api-contracts.json tests.json mock-e2e.json native-arm.json live-status.json resource-budget.json deployment-manifest.json origins.json".split())
def require(ok,reason):
    if not ok:raise ValueError(reason)
def encoded(o):
    return (json.dumps(o,indent=1,ensure_ascii=False,sort_keys=True,allow_nan=False)+"\n").encode()
def blob(name):
    return json.loads((Path("scripts/p4")/name).read_bytes())
def origin(run,sha,name,job=None):
    info=json.loads(ref.api(f"runs/{run}"))
    require(info["head_sha"]==sha and info["head_branch"]==BRANCH and info["event"]=="push","run identity")
    if job:
        jobs=json.loads(ref.api(f"runs/{run}/jobs?per_page=100"))["jobs"]
        matches=[j for j in jobs if j["name"]==job]
        require(len(matches)==1 and matches[0]["conclusion"]=="success","job incomplete: "+str(job))
    arts=json.loads(ref.api(f"runs/{run}/artifacts?per_page=100"))["artifacts"]
    matches=[a for a in arts if a["name"]==name]
    require(len(matches)==1,"artifact identity")
    a=matches[0]
    return (run,sha,a["id"],name,a["digest"].removeprefix("sha256:"))
def sources():
    data={};pins={}
    for role,(run,sha,job) in JOBS.items():
        pin=origin(run,sha,"phase4-"+role,job);pins[role]=pin
        require((pin[2],pin[4])==ARCHIVES[role],"unrecognized source artifact")
        raw,digest=ref.acquire(pin)
        member=pin[3]+".json"
        doc=json.loads(ref.evidence.archive(raw,digest,{member})[member])
        require(role=="regression" or doc["commit"]==sha,"report commit")
        data[role]=doc
    run,sha=OFFLINE
    info=json.loads(ref.api(f"runs/{run}"))
    require((info["head_sha"],info["head_branch"],info["conclusion"])==(sha,BRANCH,"success"),"offline run identity")
    job=next(j for j in json.loads(ref.api(f"runs/{run}/jobs"))["jobs"] if j["name"]=="offline_contracts")
    require(job["conclusion"]=="success","offline contract job")
    # gh refuses ANSI in job logs by default. Capture privately; publish only matched test names.
    log=subprocess.check_output(["gh","api","--allow-escape-sequences",
        f"repos/{REPO}/actions/jobs/{job['id']}/logs"],timeout=90).decode()
    passed=sorted(set(re.findall(r"--- PASS: (TestExtra[A-Za-z0-9/]+) ",log)))
    require(len(passed)==8 and "TestExtraStaleExitOverflow/overflow" in passed,"isolated contract counts")
    data["offline"]={"tests":passed,"run":run,"commit":sha,"job":job["id"],"network":"loopback only"}
    return data,pins
def validate_trial(d,n,samples=None):
    turns=d["turns"];m=d["requests"]
    require(samples is None or d["samples"]==samples,"source length")
    require(0<d["queue"]<=50 and len(turns)==n and all(m[k]==n for k in ("ASR","LLM","TTS")),"turn counters")
    previous=0
    for i,t in enumerate(turns,1):
        require(t["ID"]==i and t["Status"]=="OK" and t["OutputSamples"]==1600,"turn status")
        require(previous<=t["Start"]<=t["Candidate"]<t["Confirmed"]<t["End"]<=d["samples"],"PCM offsets")
        require(t["WakeMS"]<=t["ASRMS"]<=t["LLMMS"]<=t["TTSMS"]<=t["DrainMS"]<t["RearmMS"],"session timeline")
        require(re.fullmatch("[a-f0-9]{64}",t["InputSHA"]),"handoff digest")
        previous=t["End"]
    if n:
        require(m["Samples"]==turns[-1]["End"]-turns[-1]["Start"] and m["Hash"]==turns[-1]["InputSHA"],"receiver digest")
    else:require(m["Samples"]==0 and not m["Hash"],"unexpected upload")
def summary(values):
    vals=sorted(values)
    return dict(n=len(vals),minimum=vals[0],p50=vals[(len(vals)-1)//2],p95=vals[math.ceil(.95*len(vals))-1],maximum=vals[-1])
def docs(data,pins,dep,sha):
    a,h,abi=data["arm"],data["host"],data["abi"]
    require(a["platform"]["classification"]=="NATIVE ARM64" and a["platform"]["elf_self"]==183 and h["platform"]["arch"]=="x86_64","runner identity")
    for platform in (h,a):
        validate_trial(platform["negative"],0,160000);validate_trial(platform["positive"],1,160000);validate_trial(platform["initial"],1)
        t=platform["positive"]["turns"][0]
        require((t["Candidate"],t["Confirmed"],t["Start"],t["End"])==(44800,46400,28800,69120),"baseline lexical offsets")
        require(t["InputSHA"]=="2f32ac6430e0d6db38cf62fe5e72b6e8febc499b5c868d6cdb6cc8ea4f246c90","baseline handoff")
    validate_trial(a["soak"],60,9600000)
    require(a["soak"]["wall"]>=600 and abi["ota"]=={"14":"PASS","15":"PASS"},"soak or strict guest")
    require(abi["inventory"]==a["inventory"],"native and audited ELF identity")
    old=data["regression"]
    require(sum(x["ran"] for x in old["legacy"])==153 and [x["ran"] for x in old["phase33"]]==[11,5,10,10,10] and old["phase34"]["ran"]==13,"historic suite totals")
    for x in [*old["legacy"],*old["phase33"],old["phase34"]]:require(x["exit"]==x["skipped"]==0,"regression result")
    tests=data["contracts"]["tests"]
    require(all(tests[k]=="pass" for k in ("TestGrant","TestRecognitionContract","TestPersistentRecovery","TestFramedHandoff","TestTurns","TestCancellation","TestRingWindows","TestFragmentedAnswer","TestWave","TestText","TestProtocolFailures")) and set(tests.values())=={"pass"},"contract coverage")
    p=data["pressure"]["pressure"]
    for cap in (96,128,160):
        row=p[str(cap)];metric=row["metrics"]
        require(metric["limit"]==cap*1048576 and metric["peak"]>0,"memory cap")
        require((row["exit"]==0 and row["completed"]) or (row["exit"]!=0 and not row["completed"] and metric["memory_events"]["oom_kill"]>0),"unclassified constrained result")
    require(p["160"]["completed"],"upper limit recovery")
    files={n:v[:2] for n,v in dep["files"].items() if n!="continuous"}
    for n,v in a["inventory"].items():
        if n in files:require(files[n]==v,"changed shared library")
        files[n]=v
    total=sum(v[1] for v in files.values())
    resources=a["soak"]["resources"]; hz=a["clock_ticks"]; wall=a["soak"]["wall"]; cpu=sum(resources[k+"_cpu_ticks"] for k in ("agent","child"))/hz
    measurements=dict(group_peak_pss_mib=resources["group_pss_kib"]/1024,agent_peak_pss_mib=resources["agent_Pss"]/1024,
                      measured_cpu_seconds=cpu,one_core_percent=100*cpu/wall,wall_seconds=wall,queue_frames=a["soak"]["queue"],
                      per_process_peaks=resources,pressure=p,cache=data["pressure"]["cache"])
    turns=a["soak"]["turns"]
    timing={key:summary([t[key]-t["WakeMS"] for t in turns]) for key in ("ASRMS","LLMMS","TTSMS","DrainMS","RearmMS")}
    stage_intervals={
        "recognition_final_to_first_answer":summary([t["Marks"]["llm_first_answer"]-t["Marks"]["asr_final"] for t in turns]),
        "answer_complete_to_first_pcm":summary([t["Marks"]["tts_first_pcm"]-t["LLMMS"] for t in turns]),
        "end_of_captured_audio_to_sink_start":summary([t["Marks"]["sink_start"]-int(t["End"]*1000/16000) for t in turns]),
        "sink_start_to_drain":summary([t["DrainMS"]-t["Marks"]["sink_start"] for t in turns])}
    armplatform={k:a["platform"][k] for k in ("arch","classification","cpu_part","implementer","midr","kernel","distro","elf_self","elf_pid1","quota","affinity","glibc","mem_total_kib")}
    entries={"reuse-assessment":blob("reuse.json"),"api-contracts":blob("contracts.json"),
        "tests":{"historic":old,"baseline_evidence_tests":9,"go":data["contracts"],"offline":data["offline"],"pressure_native":p,"abi_qemu":abi["ota"]},
        "mock-e2e":{"host":{k:h[k] for k in ("initial","positive","negative")},"native":{k:a[k] for k in ("initial","positive","negative")},"soak":a["soak"]},
        "native-arm":{"platform":armplatform,"stage_milliseconds_since_wake":timing,"stage_intervals_ms":stage_intervals,"samples":a["soak"]["samples"],"audio_seconds":600,"turns":len(turns)},
        "live-status":{"authorization":"NOT GRANTED","asr":"NOT TESTED","llm":"NOT TESTED","tts":"NOT TESTED","external_requests":0,"paid_attempts":0,"measured_provider_billing":None},
        "resource-budget":measurements,"deployment-manifest":{"files":files,"total_bytes":total,"two_copies_bytes":2*total,
        "allocation_if_4k_blocks":sum(math.ceil(v[1]/4096)*4096 for v in files.values()),"sdk_model_pins":dep["additional_pins"],"additional_required":"licenses/notices; trusted CA, valid clock and free space unverified on MRC01","target_installation":"NOT PERFORMED"},
        "origins":{"repository":REPO,"branch":BRANCH,"report_commit":sha,"baseline":lab.PIN,"jobs":pins}}
    files={k+".json":encoded(v) for k,v in entries.items()}
    from phase4_report import render
    files["PHASE-4-REPORT.md"]=render(entries).encode()
    require(set(files)==FILES,"report allowlist")
    return files
def check_files(files,expected):
    require(set(files)==FILES|{"SHA256SUMS"},"unexpected archive member")
    for name,body in files.items():
        require(len(body)<500000,"oversized report")
        content=body.decode("utf-8")
        require(not re.search(r"(/home/runner/|/tmp/|[A-Za-z]:[\\/]Users[\\/]|github_pat_|gh[pousr]_[A-Za-z0-9]{20}|Bearer [A-Za-z0-9]|-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY|sk-[A-Za-z0-9]{16,})",content),"private material")
        if name.endswith(".json"):json.loads(content)
    require(files["SHA256SUMS"]==ref.ref.p.sums({k:files[k] for k in FILES}),"inner checksum")
    require(all(files[k]==expected[k] for k in FILES),"report differs from independent reconstruction")
def main():
    mode=sys.argv[1]; sha=os.environ["GITHUB_SHA"]
    subprocess.run(["git","diff","--exit-code",JOBS["host"][1],sha,"--","agent","scripts/p4/adapter.py","scripts/p4/lab.py"],check=True)
    d,p=sources()
    base=ref.checked_zip(lab.PIN,lab.prev.FILES)
    docs0=docs(d,p,json.loads(base["deployment-manifest.json"]),sha)
    expected={**docs0,"SHA256SUMS":ref.ref.p.sums(docs0)}
    check_files(expected,docs0)
    if mode=="assemble":
        ref.save(Path("verified-p4"),expected)
    elif mode=="verify":
        pin=origin(int(os.environ["GITHUB_RUN_ID"]),sha,NAME)
        raw,digest=ref.acquire(pin)
        require(len(raw)<500000,"oversized archive")
        files=ref.evidence.archive(raw,digest,FILES|{"SHA256SUMS"})
        check_files(files,docs0)
        for bad in ({**files,"secret.txt":b"unexpected"},{**files,"SHA256SUMS":b"bad"},{**docs0,"live-status.json":b'{"asr":"PASS"}'}):
            if "SHA256SUMS" not in bad:bad["SHA256SUMS"]=ref.ref.p.sums(bad)
            try:check_files(bad,docs0)
            except ValueError:pass
            else:raise ValueError("tampering accepted")
        if len(sys.argv)>2:ref.save(Path(sys.argv[2]),files)
        print("Verified",pin,len(files),"members; three mutations rejected.")
    else:raise ValueError("unknown mode")
if __name__=="__main__":main()
