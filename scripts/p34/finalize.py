"""Reconstruct the Phase 3.4 evidence from pinned GitHub ZIPs; verify a fresh download."""
import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess

import references as ref
import report
import verification as v

BRANCH="codex/phase3-4-native-arm-validation-20261129"
NAME="phase34-verified-evidence"
HERE=Path(__file__).resolve().parent
RAW={"native":{"native.json"},"build":{"deployment.json","audit.json"},
     "regressions":{"regression-results.json"},"guest":{"guest-control.json"},"live":{"live-handoff.json","platform.json"}}
SUPPLEMENTS=("negative","contention","96","128","160")
SOURCE_RESULTS={"native":"failure","build":"failure","regressions":"failure","live":"success","guest":"success",
                **{k:"failure" for k in ("96","128","160","contention")}}
FLAGS=["-march=armv8-a","-O2","-ffp-contract=off","-pthread"]
def encode(x):return (json.dumps(x,ensure_ascii=False,indent=1,sort_keys=True,allow_nan=False)+"\n").encode()
def get_json(path):return json.loads(path.read_bytes())
def git(*args):return subprocess.check_output(["git",*args],text=True).strip()
def read_pin(pin,members,cache,key,offline):
    path=cache/(key+".zip")
    if offline:
        data=path.read_bytes();digest="sha256:"+pin[-1]
    else:
        data,digest=ref.acquire(pin)
        path.write_bytes(data)
    return {n:json.loads(b) for n,b in ref.evidence.archive(data,digest,members).items()}


def validate_platform(p):
    v.exact(p,"classification arch runner environment label cpu_part implementer midr cpu_model features kernel distro elf_self elf_pid1 translated virtualization glibc cpus affinity quota memory_max memory_swap_max mem_total_kib mem_available_kib governor frequency_khz thermal_millidegrees storage_free_bytes")
    ref.check((p["classification"],p["arch"],p["runner"],p["environment"],p["label"],p["elf_self"],p["elf_pid1"],p["translated"])==
              ("NATIVE ARM64","aarch64","ARM64","github-hosted","ubuntu-24.04-arm",183,183,False),"platform provenance")
    for key in ("cpu_part","implementer","midr"):ref.check(re.fullmatch(r"0x[0-9a-f]{2,16}",p[key]),"cpu field")
    for key in ("features","affinity","thermal_millidegrees"):ref.check(isinstance(p[key],list) and len(p[key])<150,"platform array")
    for word in p["features"]:ref.check(re.fullmatch("[a-z0-9_]{1,18}",word),"feature name")
    for key in ("cpu_model","kernel","distro","virtualization","glibc","quota","governor","frequency_khz","memory_max","memory_swap_max","mem_total_kib","mem_available_kib"):
        ref.check(p[key] is None or re.fullmatch("[a-zA-Z0-9 ._+-]{1,65}",str(p[key])),"platform value")
    v.numeric({k:p[k] for k in ("cpus","affinity","thermal_millidegrees","storage_free_bytes")})


def strict(result):
    ref.check(set(result)=={"14","15"},"both OTA")
    for measures in result.values():
        v.exact(measures,"libonnxruntime.so libsherpa-onnx-c-api.so original continuous observed qemu_functional")
        for k,x in measures.items():
            if k=="qemu_functional":ref.check(type(x) is bool,"QEMU outcome")
            else:ref.check(type(x) is int and x==0,"strict provider audit")
    return all(a["qemu_functional"] for a in result.values())


def verify_live(live,deploy):
    v.exact(live,"binary commit events fixture guard_end outcome runner_exit sample_count stall_fail_closed transport_only")
    m=live["outcome"]
    v.exact(m,"before_eof candidate command_samples command_sha256 command_start confirmed consumer_start_dispatch_ms extra_leading_samples final_sample first id pcm_sha256 producer_at_event received result ring_object_bytes ring_payload session states")
    ref.check(live["binary"]==deploy["files"]["continuous"][0] and live["transport_only"] is True and live["runner_exit"]==0,"live binary")
    ref.check(live["fixture"]=="718e020aac8ca05e21832acb238971b813a798cb13a12273e9d30f8aa03d34f0" and m["pcm_sha256"]=="1e3ea021c2ef50c2cde036516c16499b3106514af4ca8223bf66e65b15635675" and m["command_sha256"]=="240c835e4702bc922a1b42a3ffe24cf97bd423a494fb6dc15783b295fc298a65","live fixture/receipt")
    ref.check(m["result"]=="PASS" and m["before_eof"] and live["stall_fail_closed"] and
              m["states"]==["IDLE","DETECTING","GUARDED","REARM","DETECTING","HANDOFF","REARM"],"live state")
    ref.check(live["guard_end"]<=m["first"]<=m["command_start"]<=m["candidate"]<=m["confirmed"]<=m["producer_at_event"]<m["final_sample"]==live["sample_count"]
              and m["received"]==m["final_sample"]-m["first"] and m["command_samples"]==m["final_sample"]-m["command_start"]
              and m["extra_leading_samples"]==m["command_start"]-m["first"] and m["ring_payload"]==64000
              and len(live["events"][1])==1 and live["events"][1][0][:2]==[m["candidate"],m["confirmed"]],"live sample reconciliation")


def decisions(n,metadata,guest,live_ok,artifact_verified):
    r=n["workloads"];fault=(r["slow"]["reason"]=="queue-overflow" and r["slow"]["remaining"]>0 and n["malformed_exit"]!=0 and n["stall_rejected"]
          and v.screened(r["restart"]) and v.screened(r["straddle1"]))
    prep=(fault and metadata["functional"]=="PASS" and metadata["negative"]=="PASS" and guest and live_ok and artifact_verified)
    return {"PHASE 3.4":"PARTIAL","PREPARATION SCOPE":"COMPLETE" if prep else "NOT COMPLETE","BASELINE VERIFICATION":"PASS",
            "NATIVE ARM64 AVAILABILITY":"AVAILABLE","NATIVE ARM64 FUNCTIONAL":metadata["functional"],
            "NATIVE ARM64 REAL-TIME":metadata["real_time"],"NATIVE ARM64 SOAK":metadata["soak"],
            **{"NATIVE CORTEX-A35 "+k:"NOT TESTED" for k in ("FUNCTIONAL","REAL-TIME","SOAK")},
            "RESOURCE BUDGET":"PARTIAL","DIRECT ADDRESS VALIDATION":"NOT TESTED","NEGATIVE SPEECH CONTROL":metadata["negative"],
            "HANDOFF TRANSPORT":"PASS" if live_ok else "FAIL","NATURAL COMMAND HANDOFF":"NOT TESTED",
            "VAD OPTIMIZATION":"DEFERRED","ON-DEMAND SHERPA":"DEFERRED","DEPLOYMENT MANIFEST":"VERIFIED",
            "HARDWARE DIAGNOSTIC PLAN":"READY FOR REVIEW","MRC01 EXACT HARDWARE":"NOT TESTED","FULL ORIGINAL BACKUP":"NOT PERFORMED",
            "RECOVERY VALIDATION":"NOT PERFORMED","MRC01 PRODUCTION READINESS":"NOT VALIDATED",
            "ARTIFACT VERIFICATION":"PASS" if artifact_verified else "NOT TESTED","CANDIDATE":"CONTINUOUS SHERPA 1 THREAD",
            "PRODUCTION SKAT CHANGED":"NO","MAIN CHANGED":"NO","PHYSICAL DEVICE CHANGED":"NO"}


def compose(cache,offline=False):
    cache.mkdir(parents=True,exist_ok=True)
    reference=cache/"references"
    origins=get_json(reference/"origins.json") if offline else ref.verify(reference)
    ref.check(origins["tree"]==git("rev-parse",ref.BASE+"^{tree}")=="40abe489683412b962b10f7758b471df256cae48","baseline tree")
    ref.check({k:list(p) for k,p in ref.PINS.items()}=={k:list(p) for k,p in origins["pins"].items()},"reference pins")
    parent=git("diff","--name-only","--diff-filter=CDMRTUXB",ref.BASE,"HEAD")
    ref.check(parent=="","mutated historical tree")
    pins=get_json(HERE/"evidence-inputs.json")
    ref.check(pins.keys()==set(RAW)|set(SUPPLEMENTS),"production source coverage")
    source={}; runs={}; job_results={}
    for k,pin in pins.items():
        if not offline:
            if pin[0] not in runs:runs[pin[0]]=json.loads(ref.api("runs/"+str(pin[0])))
            wr=runs[pin[0]]
            ref.check(wr["head_branch"]==BRANCH and wr["head_sha"]==pin[1] and wr["status"]=="completed" and wr["conclusion"]==SOURCE_RESULTS.get(k,"success"),"source run outcome "+k)
            if pin[0] not in job_results:
                job_results[pin[0]]={j["name"]:j["conclusion"] for j in json.loads(ref.api(f"runs/{pin[0]}/jobs?per_page=100"))["jobs"]}
            role={"native":"native","build":"native","live":"live_consumer","regressions":"baseline_and_harness","guest":"guest_control"}.get(k,"missing_native_trials ("+k+")")
            ref.check(job_results[pin[0]].get(role)==("failure" if k in ("native","build") else "success"),"job origin "+k)
        source[k]=read_pin(pin,RAW.get(k,{"supplement-"+k+".json"}),cache,k,offline)
    n=source["native"]["native.json"];v.exact(n,"commit platform version workloads caps errors gates offsets_equal handoff stall_rejected malformed_exit")
    ref.check(n["commit"]==pins["native"][1] and n["errors"]==[] and n["handoff"] is None,"primary source")
    validate_platform(n["platform"])
    n["supplement_platforms"]={}
    keys={"negative":{"fleurs"},"contention":{"contention60"}}
    for k in SUPPLEMENTS:
        s=source[k]["supplement-"+k+".json"]
        v.exact(s,"commit group observed_sha platform workloads caps")
        validate_platform(s["platform"])
        ref.check(s["commit"]==pins[k][1] and s["group"]==k and s["observed_sha"]==source["build"]["deployment.json"]["observed_sha"],"supplement identity")
        if k!="negative":ref.check(s["platform"]["cpu_part"]==n["platform"]["cpu_part"],"resource trial CPU class")
        planned=keys.get(k,{f"cap{k}-{kind}{sec}" for kind in ("mixed","dense") for sec in (60,300)})
        ref.check(s["workloads"] and set(s["workloads"])<=planned and not n["workloads"].keys()&s["workloads"].keys(),"trial overlap")
        if k in keys:ref.check(set(s["workloads"])==planned and not s["caps"],"supplement completeness")
        else:
            ref.check(set(s["caps"])=={k} and s["caps"][k].keys()==s["workloads"].keys(),"limit coverage")
            for name,cap in s["caps"][k].items():
                v.exact(cap,"limit peak current swap_peak memory_events cpu_stat");v.numeric(cap)
                ref.check(cap["limit"]==int(k)*1048576 and cap["memory_events"]["oom_kill"]>=0,"limit proof")
            if all(v.screened(row) for row in s["workloads"].values()):
                ref.check(set(s["workloads"])==planned,"successful cap missing scenarios")
        n["workloads"].update(s["workloads"]);n["caps"].update(s["caps"]);n["supplement_platforms"][k]=s["platform"]
    d=source["build"]["deployment.json"];reg=source["regressions"]["regression-results.json"]
    g=source["guest"]["guest-control.json"]
    v.exact(g,"observed_sha ota host baseline")
    ref.check(g["observed_sha"]==d["observed_sha"] and g["host"]=="x86_64" and g["baseline"]==d["files"]["continuous"][0],"guest binary")
    arm_guest=strict(source["build"]["audit.json"]);x86_guest=strict(g["ota"])
    ref.check(not arm_guest and x86_guest,"OTA smoke reproduction")
    baseline=get_json(reference/"core/guest.json");lex=get_json(reference/"lexical"/ref.clips.FILE)
    for ota in ("14","15"):
        for label,expected in baseline["runs"][ota]["baseline"].items():
            pos=[e[1] for e in n["workloads"][label]["events"][0]]
            ref.check(pos==([] if expected is None else [expected]),"golden event identity")
        for ix in range(3):
            pos=[e[1] for e in n["workloads"]["lexical42"]["events"][ix]]
            ref.check(pos==[e for p,e in lex["guest"]["runs"][ota]["A"]["events"] if p==ix],"lexical identity")
    ref.check(n["workloads"]["lexical42"]["fixture_sha"]==ref.clips.PCM,"lexical PCM")
    metadata=v.derive(n,d,baseline["inventory"],reg)
    for k in ("mixed60","mixed300","dense300","soak3600","contention60"):
        ref.check(n["workloads"][k]["planned"]==int(re.search(r"[0-9]+",k)[0])*16000,"paced duration")
    ref.check(n["workloads"]["straddle0"]["policies"][1]["fn"]==1 and n["workloads"]["guard-handoff"]["policies"][1]["tp"]==0,"documented negative controls")
    live=source["live"]["live-handoff.json"];validate_platform(source["live"]["platform.json"])
    ref.check(live["commit"]==pins["live"][1],"live origin");verify_live(live,d)
    status=decisions(n,metadata,x86_guest,True,True)
    origins.update(phase34=pins,source_run_outcomes={k:SOURCE_RESULTS.get(k,"success") for k in pins},
                   report_commit=git("rev-parse","HEAD"),branch=BRANCH)
    source_pins=get_json(reference/"core/source-pins.json")
    for key,name in (("arm",ref.evidence.u.guest.SDK),("host",ref.evidence.u.stt.SDK),("model",ref.evidence.u.stt.MODEL)):
        archive=name+".tar.bz2"
        ref.check(d["archives"][archive]==[baseline["archive_bytes"][archive],source_pins[key]],"SDK/model archive "+key)
    d.update(strict_and_guest={"arm_vm":source["build"]["audit.json"],"x86_vm":g["ota"]},source_commit=ref.BASE,
             sherpa_commit="11afbd009a7f8c08f4bcf2fc1b265d0df4670fbf",sherpa_version="1.13.8",ort=n["version"],
             sources={"model":v.MODEL_ARCHIVE,"sdk":v.SDK_ARCHIVE,"sherpa":"https://github.com/k2-fsa/sherpa-onnx/tree/11afbd009a7f8c08f4bcf2fc1b265d0df4670fbf",
                      "compiler":"https://developer.arm.com/-/media/Files/downloads/gnu-a/10.3-2021.07/binrel/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu.tar.xz"},
             compiler="Arm GNU 10.3-2021.07, GCC 10.3.1, GNU ld 2.36.1",flags=FLAGS,additional_pins=get_json(reference/"core/source-pins.json"),
             compiler_sha256="1e33d53dea59c8de823bbdfe0798280bdcd138636c7060da9d77a97ded095a84",
             abi="AArch64 ELF64; both OTA 44.90 closures audited. C API maxima GLIBC 2.17, GLIBCXX 3.4.19, CXXABI 1.3.7 (Phase 3.3).",
             licensing="Sherpa Apache-2.0; ORT MIT and third-party notices; source model Alpha Cephei Apache-2.0. Review converted model and bundled notices before distribution.",
             reconstruction=["scripts/p34/references.py","scripts/p34/prepare_arm.sh","scripts/p34/build_inputs.py","scripts/phase33_setup.py"])
    address=dict(live=live,live_platform=source["live"]["platform.json"],direct_address_trials=0,natural_command_trials=0,
                 lexical_clips=42,mention_trials=2,mention_speakers=1,negative_recordings=152,unique_negative_seconds=ref.evidence.h.SAMPLES/16000,
                 negative_upper_95_per_hour=-math.log(.05)*3600/(ref.evidence.h.SAMPLES/16000) if metadata["negative"]=="PASS" else None)
    files={k:encode(value) for k,value in {"phase34-summary.json":{"status":status,"measurements":metadata},"native-measurements.json":n,
           "deployment-manifest.json":d,"regression-results.json":reg,"origins.json":origins,"address-handoff-summary.json":address}.items()}
    files["native-measurements.json"]=(json.dumps(n,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    files["PHASE-3.4-REPORT.md"]=("\n\n".join(report.summarize(n,metadata,d,address,reg,origins,status))+"\n").encode()
    plan=subprocess.check_output(["git","show","HEAD:MRC01-READONLY-AND-BACKUP-PLAN.md"])
    files["MRC01-READONLY-AND-BACKUP-PLAN.md"]=plan
    v.sanitized(files)
    return files


def checked_package(data,digest,expected):
    files=ref.evidence.archive(data,digest,v.FILES|{"SHA256SUMS"})
    manifest=files.pop("SHA256SUMS")
    ref.check(manifest==ref.ref.p.sums(files),"inner SHA256SUMS")
    v.sanitized(files)
    ref.check(files==expected,"package differs from independently reconstructed sources")


def main():
    parser=argparse.ArgumentParser();parser.add_argument("mode",choices=["assemble","verify"])
    parser.add_argument("--cache",type=Path,default=Path("work/p34/evidence"));parser.add_argument("--offline-inputs",action="store_true")
    parser.add_argument("--out",type=Path,default=Path("work/p34/public"))
    args=parser.parse_args();files=compose(args.cache,args.offline_inputs)
    if args.mode=="assemble":
        ref.save(args.out,{**files,"SHA256SUMS":ref.ref.p.sums(files)})
        ref.check({p.name for p in args.out.iterdir()}==v.FILES|{"SHA256SUMS"},"published directory")
        return
    ident=int(os.environ["ARTIFACT_ID"]);run=int(os.environ["GITHUB_RUN_ID"]);sha=os.environ["GITHUB_SHA"]
    meta=json.loads(ref.api("artifacts/"+str(ident)))
    ref.check(sha==git("rev-parse","HEAD") and meta["workflow_run"]["head_branch"]==BRANCH,"final identity")
    digest=meta["digest"].removeprefix("sha256:")
    data,tag=ref.acquire((run,sha,ident,NAME,digest))
    checked_package(data,tag,files)
    args.out.mkdir(parents=True,exist_ok=True);(args.out/(NAME+".zip")).write_bytes(data)
    ref.save(args.out,{**files,"SHA256SUMS":ref.ref.p.sums(files)})
    print("Verified",run,sha,ident,tag,len(files)+1,"entries")


if __name__=="__main__":main()
