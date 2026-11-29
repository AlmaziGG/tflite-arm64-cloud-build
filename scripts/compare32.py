"""Paired execution using the original public Rust API, frozen PCM and real interpreters."""
import io
import json
import os
import re
import struct
import sys
import wave
import zipfile
from pathlib import Path

import speech31 as old
from phase2d import check
from phase32.build import D, HOST

p, s = old.p, old.s
BASE = "1779b48443c72d970b9a8ad82850a0a8a73e7b3c"
REFERENCE = "8370ac3099e88565b316dfbcb50252d0ee14ef436d7ae910866373d8e93d1f97"
NAME = "phase32-comparison"
FILE = "comparison.json"
OUT = Path("public32")
LIB = D/"libtensorflowlite_c.so"

def baseline():
    env = dict(os.environ, ARTIFACT_ID="14776054475",GITHUB_RUN_ID="45080080776",GITHUB_SHA=BASE)
    data,digest = p.ref.b.public.download(env,name=old.NAME)
    check(digest=="sha256:"+REFERENCE,"historical artifact digest")
    old.verify(data,digest,BASE)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in old.FILES[1:3]:
            (D/name).write_bytes(z.read(name))

def rust(exe, cfg, paths):
    result = p.command([D/exe,cfg,LIB,*paths])
    values = {k:[] for k in ("row","batch","score","window")}
    for line in result.stderr.decode().splitlines():
        key,_,v = line.partition(" ")
        if key in values:
            values[key].append(json.loads(v))
    return result.stdout,values

def config(cutoff):
    cfg=json.loads(Path("work/model.json").read_bytes())
    cfg["model"]=str(Path("work/model").resolve())
    cfg["micro"]["probability_cutoff"]=cutoff
    dest=D/"config.json"
    dest.write_text(json.dumps(cfg))
    return dest

def causal(batches,scores,index):
    def replay(seq):
        return p.command([D/"replay","work/model"],b"".join(seq)).stdout
    check(replay(batches)==bytes(scores),"same-history replay")
    later=batches[index:]
    fresh=replay(later)
    zeros=replay([bytes([128])*120]*index+later)[index:]
    repeats=replay([batches[index]]*(index+1))
    return dict(index=index,original=scores[index],fresh=fresh[0],zero_history=zeros[0],
                repeated=repeats[-1],fresh_differences=sum(a!=b for a,b in zip(fresh,scores[index:])),
                later_distinct_batches=len(set(later)),fresh_sha=s.sha(fresh))

def measured(item,pcm,baseline_row):
    n=item["samples"]
    path=D/(item["id"]+".pcm")
    path.write_bytes(pcm)
    check(len(pcm)==n*2 and s.sha(pcm)==item["pcm_sha256"],"PCM identity")
    rows,metrics,events=p.candidate(D/"skat",["-"],160,pcm)
    prod=old.analyze(rows,n,metrics[0][2],len(events))
    check(all(v==baseline_row[k] for k,v in prod.items()),"host Skat vs archived ARM")
    cfg=config(.9)
    clean,_=rust("original",cfg,[path])
    observed,o=rust("observed",cfg,[path])
    fixed,f=rust("integer",cfg,[path])
    check(clean==observed,"instrumentation changes decision")
    end=f"end 0 {n} {n//160}\n".encode()
    check(clean.endswith(end) and fixed.endswith(end),"sample clock")
    repeat,trace=rust("observed",cfg,[path,path])
    check(trace["score"]==o["score"]*2 and trace["batch"]==o["batch"]*2,"reset repeatability")
    raw=[list(struct.unpack("<40H",r[:80])) for r in rows]
    check(raw==o["row"]==f["row"],"frontend divergence")
    batches=[b"".join(r[80:120] for r in rows[i:i+3]) for i in range(0,len(rows)-2,3)]
    rb=list(map(bytes,o["batch"]))
    check(list(map(bytes,f["batch"]))==batches and len(rb)==len(batches),"group boundaries")
    scores=[struct.unpack_from("<h",r,120)[0] for r in rows[2::3]]
    check(scores==f["score"],"integer Rust vs Skat scores")
    rs=o["score"]
    check(len(rs)==len(scores) and all(type(v) is int and 0<=v<=255 for v in rs),"real UINT8")
    # speech31.measure audited this guest executable and library on both OTAs.
    # Replay the *actual* Rust input bytes, including discrepancies with the Skat quantizer.
    arm_scores={}
    for ota in ("14","15"):
        root=p.ref.work/"ota"/("capsule"+ota)/"rootfs"
        p.audit(p.ref.lib,root)
        p.audit((p.P/"replay").resolve(),root)
        guest=p.command(["qemu-aarch64","-cpu","cortex-a35","-L",root,"-U","LD_PRELOAD","-U","LD_AUDIT",
                         "-E","LD_LIBRARY_PATH="+str(p.ref.art),p.P/"replay",p.ref.work/"model"],b"".join(rb)).stdout
        check(guest==bytes(rs),"ARM replay does not reproduce Rust host scores")
        arm_scores[ota]=s.sha(guest)
    sums=[sum(rs[max(0,i-9):i+1]) for i in range(len(rs))]
    check(all(abs(v-total/2560)<1e-7 for v,total in zip(o["window"],sums[9:],strict=True)),"Rust windows")
    differences=[(3*i+j//40,j%40,raw[3*i+j//40][j%40],a,b)
                 for i,(x,y) in enumerate(zip(rb,batches)) for j,(a,b) in enumerate(zip(x,y)) if a!=b]
    threshold={}
    for cut in (60,70,80,90):
        result,_=rust("original",config(cut/100),[path])
        hits=[int(line.split()[2]) for line in result.splitlines() if line.startswith(b"hit ")]
        check(hits==[800+480*i for i,t in enumerate(sums) if i>=9 and t/2560>cut/100],"event alignment")
        check(prod["peak_sum"]<=cut*25.5,"Skat diagnostic needs reset-aware rerun")
        threshold[str(cut)]=hits
    bounds=item["intervals"]
    region=[]
    state={}
    if bounds:
        a,b=bounds[0]
        for lo,hi in ((a-6400,a),(a,b+1),(b+1,b+6401)):
            indices=[i for i in range(len(rs)) if lo<=800+480*i<hi]
            region.append([max(rs[i] for i in indices),max(sums[i] for i in indices),
                           max(scores[i] for i in indices)])
        state=causal(rb,rs,max(0,(a-800)//480))
        pre=D/"preroll.pcm"
        pre.write_bytes(bytes(32000)+pcm)
        pe,pt=rust("observed",config(.9),[pre])
        state.update(preroll_peak=max(pt["score"]),preroll_hits=pe.count(b"hit "),
                     preroll_sha=s.sha(bytes(pt["score"])))
    resource_usage={}
    for backend,args in (("rust",[D/"original",config(.9),LIB,path]),("skat",[D/"skat","work/model","-","160",s.PRIVATE/(item["id"]+".wav")])):
        timed=p.command(["/usr/bin/time","-f","usage %M %U %S %e",*args])
        match=re.search(rb"(?m)^usage (\d+) ([.\d]+) ([.\d]+) ([.\d]+)$",timed.stderr)
        check(match,"resource metrics")
        resource_usage[backend]=[int(match[1]),*map(float,match.groups()[1:])]
    seq=D/"continuous.pcm"
    seq.write_bytes(pcm+pcm)
    _,cont=rust("observed",config(.9),[seq])
    return dict(samples=n,pcm_sha=item["pcm_sha256"],frames=len(rows),invokes=len(rs),
                tail_samples=n%160,raw_sha=s.sha(b"".join(r[:80] for r in rows)),
                inputs=[s.sha(b"".join(q)) for q in (rb,batches)],outputs=[s.sha(bytes(q)) for q in (rs,scores)],
                input_diffs=len(differences),first_positions=differences[:8],differing_bins=sorted({d[2] for d in differences}),
                output_diffs=sum(a!=b for a,b in zip(rs,scores)),peak=[max(rs),max(scores)],
                peak_sum=[max(sums),prod["peak_sum"]],last_nonzero=[max((i for i,v in enumerate(q) if v),default=-1) for q in (rs,scores)],
                continuous_invokes=len(cont["score"]),continuous_sha=s.sha(bytes(cont["score"])),arm_scores=arm_scores,
                process_usage=resource_usage,first_output_diff=next((i for i,(a,b) in enumerate(zip(rs,scores)) if a!=b),None),
                original_events=threshold,skat_events=prod["events"],regions=region,state=state)

def verify(data,digest,commit):
    check("sha256:"+s.sha(data)==digest,"ZIP digest")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        check(sorted(z.namelist())==sorted([FILE,"SHA256SUMS"]) and all(i.file_size<65536 for i in z.infolist()),"ZIP allowlist")
        body=z.read(FILE)
        check(z.read("SHA256SUMS")==p.sums({FILE:body}),"inner manifest")
    doc=json.loads(body)
    check(set(doc)=={"commit","reference","host_runtime","rust_source","model","samples","quantization","sherpa"} and
          doc["commit"]==commit and doc["reference"]==REFERENCE and doc["host_runtime"]==HOST and
          doc["model"]==p.previous.MODEL and doc["rust_source"]=="cf7006dccd3db4e04b85ff87cf38e15ab3ea329e","provenance")
    check(set(doc["samples"])==set(s.RECORDINGS),"sample allowlist")
    for name,row in doc["samples"].items():
        check(set(row)==set("samples pcm_sha frames invokes tail_samples raw_sha inputs outputs input_diffs first_positions differing_bins output_diffs peak peak_sum last_nonzero continuous_invokes continuous_sha original_events skat_events regions state arm_scores process_usage first_output_diff".split()),"sample schema")
        check(row["invokes"]==row["frames"]//3 and row["frames"]==row["samples"]//160-2,"frame accounting")
        check(row["arm_scores"]==dict.fromkeys(("14","15"),row["outputs"][0]),"ARM score parity")
        check(set(row["original_events"])=={"60","70","80","90"} and all(
            5120<=t<=row["samples"] and (t-800)%480==0
            for hits in row["original_events"].values() for t in hits),"event clock")
        check((row["outputs"][0]==row["outputs"][1])==(row["output_diffs"]==0),"output provenance")
    # Only digest strings or explicitly declared labels are permitted outside the public ASR hypothesis fields.
    def safe(obj):
        if isinstance(obj,str):
            check(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",obj),"unexpected string")
        elif isinstance(obj,list):
            for x in obj:safe(x)
        elif isinstance(obj,dict):
            for k,v in obj.items():
                check(re.fullmatch(r"[a-zA-Z0-9_]+",k),"unsafe key")
                safe(v)
        else:check(obj is None or type(obj) in (int,float,bool),"unsafe data")
    safe({k:v for k,v in doc.items() if k!="sherpa"})
    from sherpa32 import validate
    validate(doc["sherpa"])

def main():
    old.identity()
    manifest=json.loads((D/old.FILES[1]).read_bytes())
    ref=json.loads((D/old.FILES[2]).read_bytes())["14"]
    samples={}
    for name in s.RECORDINGS:
        item=s.info(name)
        check(item==next(r for r in manifest if r["id"]==name),"reference PCM")
        with wave.open(str(s.PRIVATE/(name+".wav"))) as stream:
            samples[name]=measured(item,stream.readframes(item["samples"]),ref[name])
    from sherpa32 import experiment
    doc=dict(commit=os.environ["GITHUB_SHA"],reference=REFERENCE,host_runtime=HOST,
             rust_source="cf7006dccd3db4e04b85ff87cf38e15ab3ea329e",model=p.previous.MODEL,samples=samples,
             quantization=p.rust_quantization(p.previous.graph(Path("work/model").read_bytes())["subgraphs"][0]["inputs"][0]["scale"][0],-128),
             sherpa=experiment())
    body=(json.dumps(doc,sort_keys=True)+"\n").encode()
    OUT.mkdir(exist_ok=True)
    (OUT/FILE).write_bytes(body)
    (OUT/"SHA256SUMS").write_bytes(p.sums({FILE:body}))

if __name__=="__main__":
    if sys.argv[1:]==["baseline"]:baseline()
    elif sys.argv[1:]==["verify"]:
        data,digest=p.ref.b.public.download(os.environ,name=NAME)
        verify(data,digest,os.environ["GITHUB_SHA"])
        print("Verified",digest)
    else:main()
