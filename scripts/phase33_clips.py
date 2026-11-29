"""Independent 42-clip lexical onset challenge; speakers and address intent are unknown."""
import concurrent.futures
import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import wave
import phase33_evidence as ev
import phase33_setup as u
import speech31 as speech

SOURCE="https://huggingface.co/datasets/noki1928/russian-wake-word-alisa-real-cc"
REV="9400c8d399bd283ba2695c46592c60bf183554e1"
CREDITS={"77lPgjqWApA":"Dark Spirit","2FgcidYO_TY":"Yariktut","oa5fZlEehBE":"Леонид Михайлов"}
META="3d2badbf3d0af1ac6600f223039ecc5af706336b06f406409c7b2d16bdf87707"
MANIFEST="7a0d019c45ee88360cc3b416867f4ba69c198d9c75199c8861797e53e6ffc8e2"
PCM="161588cc7a25d56ffa8b620da2f5140aea330fd8d86c483b3ef05c114c998c8f"
NAME="phase33-lexical-confirmation"
FILE="lexical-confirmation.json"
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def legacy():
    env=dict(os.environ,GITHUB_RUN_ID="45070190359",GITHUB_SHA="24f139c492318b75cc4b83ebf189b6bf3a10a1e5",ARTIFACT_ID="14772747505")
    data,digest=u.ref.p.ref.b.public.download(env,name="phase2d-evidence")
    u.check(digest=="sha256:cc6a62467302da84b90f4a57a715af3d1118ea0ac72d16e807b7a767e1cef0dc","2D ZIP")
    files=ev.archive(data,digest,{"phase2d-report.json","SHA256SUMS"})
    sums=files.pop("SHA256SUMS")
    u.check(sums==u.ref.p.sums(files) and u.s.sha(files["phase2d-report.json"])=="b1b654e3cbf630b073012536b7a9e2d9150cc3ac85906d6823ecf842f7d53289","2D evidence")
    p=u.D/"historic/public";p.mkdir(parents=True,exist_ok=True)
    (p/"phase2d-report.json").write_bytes(files["phase2d-report.json"])
    # The skipUnless is evaluated at test import time, with the verified data present.
    subprocess.run([sys.executable,u.ROOT/"scripts/test_phase2d.py","-v"],cwd=p.parent,check=True)
def fixture():
    meta=u.s.pinned(u.s.fetch(f"{SOURCE}/raw/{REV}/metadata.csv"),META)
    rows=[r for r in csv.DictReader(io.StringIO(meta.decode())) if r["video_id"] in CREDITS]
    u.check(len(rows)==42,"source count")
    def load(r):
        name=r["file_name"]
        u.check(re.fullmatch(r"audio/\d{4}\.wav",name) and r["text"].casefold()=="алиса" and
                r["license_checked"]=="2026-11-06" and r["source_license"]=="CC BY (YouTube)" and
                r["author"]==CREDITS[r["video_id"]],"recording attribution")
        body=u.s.fetch(f"{SOURCE}/resolve/{REV}/{name}")
        with wave.open(io.BytesIO(body)) as w:
            u.check((w.getnchannels(),w.getsampwidth(),w.getframerate(),w.getcomptype())==(1,2,16000,"NONE"),"PCM format")
            n=w.getnframes();pcm=w.readframes(n);u.check(len(pcm)==2*n,"PCM size")
        return dict(id=name,source=r["video_id"],samples=n,wav=u.s.sha(body),pcm=u.s.sha(pcm)),pcm
    with concurrent.futures.ThreadPoolExecutor(4) as workers:items=list(workers.map(load,rows))
    index=[r for r,_ in items];pcm=b"".join(b+bytes(64000) for _,b in items)
    u.check(u.s.sha(canonical(index))==MANIFEST and u.s.sha(pcm)==PCM,"pre-inference manifest/PCM identity")
    return pcm,[r["samples"] for r in index]
def score(lengths,events):
    bounds=[];t=0
    for n in lengths:
        bounds.append([t,t+n]);t+=n+32000
    scored=[]
    for i in range(3):
        samples=[sample for policy,sample in events if policy==i]
        delays,fn,fp=speech.match(bounds,samples)
        scored.append([len(delays),fn,fp])
    return scored
def run(target):
    pcm,lengths=fixture()
    lib,model,inventory=u.prepare(target)
    prefixes=u.prefixes(lib) if target=="guest" else {"host":[]}
    result=dict(commit=os.environ["GITHUB_SHA"],manifest=MANIFEST,pcm=PCM,lengths=lengths,
                executable=inventory["continuous"][0],ort=inventory["libonnxruntime.so"][0],runs={})
    for name,prefix in prefixes.items():
        env=os.environ if prefix else dict(os.environ,LD_LIBRARY_PATH=str(lib))
        modes={}
        for mode in "AB":
            # Offline correctness only. Allow initialization + translated execution.
            # Real-time queue/deadline limits belong to the separate paced runs.
            started=time.monotonic()
            timeout=120+6*len(pcm)/32000 if prefix else 120
            p=subprocess.run([*prefix,u.D/"continuous",mode,"1","0","1","20","0","0"],cwd=model,env=env,
                             input=pcm,capture_output=True,check=True,timeout=timeout)
            print("lexical",name,mode,"exit",p.returncode,"wall_seconds",round(time.monotonic()-started,2),flush=True)
            terminal=p.stderr.splitlines()[-1].split()
            u.check(terminal[0]==b"Z" and int(terminal[1])*2==len(pcm),"incomplete input")
            events=[]
            for i,line in enumerate(p.stdout.splitlines(),1):
                tag,num,policy,_,sample,*_=line.split()
                u.check(tag==b"E" and int(num)==i,"event order")
                events.append([int(policy),int(sample)])
            modes[mode]=dict(exit=p.returncode,samples=int(terminal[1]),fed=int(terminal[2]),events=events,
                             policies=score(lengths,events))
        result["runs"][name]=modes
    return result
def validate(d,commit):
    u.check(set(d)=={"host","guest"},"environment domains")
    for group,x in d.items():
        ev.keys(x,"commit manifest pcm lengths executable ort runs")
        u.check((x["commit"],x["manifest"],x["pcm"])==(commit,MANIFEST,PCM) and len(x["lengths"])==42 and
                all(type(n) is int and 0<n<32000 for n in x["lengths"]) and sum(x["lengths"])==301589 and
                all(re.fullmatch("[a-f0-9]{64}",x[k]) for k in ("executable","ort")),"input identifiers")
        u.check(set(x["runs"])==({"host"} if group=="host" else {"14","15"}),"coverage")
        for modes in x["runs"].values():
            u.check(set(modes)=={"A","B"},"mode coverage")
            for mode,r in modes.items():
                ev.keys(r,"exit samples fed events policies")
                u.check(r["exit"]==0 and r["samples"]==1645589 and 0<r["fed"]<=r["samples"] and
                        (mode!="A" or r["fed"]==r["samples"]),"sample accounting")
                u.check(all(len(e)==2 and all(type(v) is int for v in e) and e[0] in range(3) and
                            0<e[1]<=r["samples"] for e in r["events"]),"unsafe event")
                u.check(r["policies"]==score(x["lengths"],r["events"]),"derived counts")
def main(mode):
    commit=os.environ["GITHUB_SHA"]
    if mode=="legacy":legacy();return
    if mode=="verify":
        data,digest=u.ref.p.ref.b.public.download(os.environ,name=NAME)
        files=ev.archive(data,digest,{FILE,"SHA256SUMS"})
        manifest=files.pop("SHA256SUMS");u.check(manifest==u.ref.p.sums(files),"lexical manifest")
        validate(json.loads(files[FILE]),commit);print("Verified",os.environ["ARTIFACT_ID"],digest);return
    parts={group:run(group) for group in ("host","guest")}
    validate(parts,commit)
    p=Path("public-clips");p.mkdir()
    body=canonical(parts);(p/FILE).write_bytes(body);(p/"SHA256SUMS").write_bytes(u.ref.p.sums({FILE:body}))
if __name__=="__main__":main(sys.argv[1])
