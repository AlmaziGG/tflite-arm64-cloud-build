"""Bind unchanged host experiments to their actual run, and a corrected guest to its own run."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import phase33_evidence as evidence
import phase33_setup as setup

HOST_RUN = 46293004290
HOST_SHA = "7432a8bdfa1d9438032e4642b96aeb0e00d36338"
BRANCH = "codex/phase3-3-sherpa-continuous-validation-20261129"
public = setup.ref.p.ref.b.public
check = setup.check
HOST_JOBS = {"baseline", "short", "soakA", "soakB", "holdout"}

def check_source():
    # Git blobs, including the full original 3.2 tree. Explicitly inspect the only
    # experimental build recipe change. The host binaries/flags are identical.
    files = subprocess.check_output(["git","ls-tree","-r","--name-only",HOST_SHA],text=True).splitlines()
    mutable = {"scripts/phase33_setup.py","scripts/phase33_evidence.py",
               ".github/workflows/phase3-3-sherpa-continuous-validation.yml"}
    subprocess.run(["git","diff","--exit-code",HOST_SHA,"HEAD","--",*(p for p in files if p not in mutable)],check=True)
    old = subprocess.check_output(["git","show",HOST_SHA+":scripts/phase33_setup.py"])
    anchor=b'*objects,*link,"-lonnxruntime","-o",exe]'
    new=b'*objects,*link,"-lonnxruntime",*(["-pthread"] if target=="guest" else []),"-o",exe]'
    check(old.count(anchor)==1 and old.replace(anchor,new)==Path("scripts/phase33_setup.py").read_bytes(),"host recipe changed")

def api(path):
    for attempt in range(5):
        try:return json.loads(public.request("https://api.github.com/repos/AlmaziGG/tflite-arm64-cloud-build/actions/"+path))
        except public.TemporarilyUnavailable:
            if attempt==4:raise
            time.sleep(5*(1+attempt))

def wait_jobs(names,minutes):
    origin=api("runs/"+str(HOST_RUN))
    check(origin["head_sha"]==HOST_SHA and origin["head_branch"]==BRANCH and
          origin["head_repository"]["id"]==int(os.environ["REPOSITORY_ID"]),"host run identity")
    deadline=time.monotonic()+minutes*60
    while True:
        jobs=api(f"runs/{HOST_RUN}/jobs?per_page=100")["jobs"]
        selected=[j for j in jobs if j["name"] in names]
        check(len({j["name"] for j in selected})==len(selected),"duplicate host job")
        for j in selected:
            if j["status"]=="completed":check(j["conclusion"]=="success","failed host measurement: "+j["name"])
        if len(selected)==len(names) and all(j["status"]=="completed" for j in selected):return
        check(time.monotonic()<deadline,"host evidence wait expired")
        time.sleep(45)

def assemble():
    wait_jobs(HOST_JOBS,95)
    rows=api(f"runs/{HOST_RUN}/artifacts?per_page=100")["artifacts"]
    parts={};origins={};commits={}
    for job in ("short","guest","soakA","soakB","holdout"):
        if job=="guest":
            run_id=int(os.environ["GITHUB_RUN_ID"]);commit=os.environ["GITHUB_SHA"]
            artifact=int(os.environ["GUEST_ID"])
        else:
            run_id=HOST_RUN;commit=HOST_SHA
            selected=[a for a in rows if a["name"]=="phase33-"+job and not a["expired"]]
            check(len(selected)==1,"ambiguous host artifact: "+job)
            artifact=selected[0]["id"]
        env=dict(os.environ,GITHUB_RUN_ID=str(run_id),GITHUB_SHA=commit,ARTIFACT_ID=str(artifact))
        data,digest=public.download(env,name="phase33-"+job)
        member="speech-holdout.json" if job=="holdout" else job+".json"
        parts[job]=json.loads(evidence.archive(data,digest,{member})[member])
        commits[job]=commit
        origins[job]=dict(run=run_id,commit=commit,id=artifact,digest=digest)
    files=evidence.docs(parts,os.environ["GITHUB_SHA"],commits)
    files["origins.json"]=(json.dumps(origins,sort_keys=True)+"\n").encode()
    files["SHA256SUMS"]=setup.ref.p.sums(files)
    return files

def main(mode):
    check_source()
    if mode=="gate":
        wait_jobs({"baseline","short"},40)
        return
    files=assemble()
    if mode=="assemble":
        evidence.OUT.mkdir(exist_ok=True)
        for n,b in files.items():(evidence.OUT/n).write_bytes(b)
    elif mode=="verify":
        data,digest=public.download(os.environ,name=evidence.NAME)
        check(files==evidence.archive(data,digest,set(files)),"independent merged evidence verification")
        print("Verified run",os.environ["GITHUB_RUN_ID"],"artifact",os.environ["ARTIFACT_ID"],digest)
    else:raise ValueError("unknown mode")

if __name__=="__main__":main(sys.argv[1])
