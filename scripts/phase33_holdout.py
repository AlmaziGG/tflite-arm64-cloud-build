"""Independent Russian negative speech. Freeze the labels and decoded PCM before ASR."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import time

import phase33_setup as u

REV = "70bb2e84b976b7e960aa89f1c648e09c59f894dd"
SOURCE = "https://huggingface.co/datasets/google/fleurs/resolve/" + REV
TSV = "cd54f261220f49afbb4c128633a737eca4a22f6c0a8233d3cc891478d06676e6"
AUDIO = "8a0d6a0d23c3421f50c575bcf65d875cd19dadae2f7cabb415024f81b65178b1"
LABELS = "45a91743b6e9ae75612208a729df56f46d98d6a032ae99fd17f222a3721f9743"
PCM = "3be75106dc8d3a55b78f3a4a59a7db62338e1da3f50b812e341a5f78988526dd"
MANIFEST = "2dc245e034b41d65d8cc49525b2d7fc39b1b8ebb9dd1fef79d87dbc55091c8ce"
SAMPLES = 28825920
def digest(obj):
    return hashlib.sha256(json.dumps(obj,separators=(",",":")).encode()).hexdigest()

def download(part,filename,pin):
    # Fresh URL avoids stale signed LFS redirects. Never log the signed redirect.
    subprocess.run(["curl","-fsSL","--connect-timeout","15","--max-time","360","--retry","2",
                    SOURCE+"/data/ru_ru/"+part+"?download=true&phase33="+str(time.time_ns()),
                    "-o",filename],check=True,timeout=1150)
    with open(filename,"rb") as fp:
        u.check(hashlib.file_digest(fp,"sha256").hexdigest()==pin,"source SHA")

def labels(body):
    selected=[];seen=set();samples=0
    for row in csv.reader(io.StringIO(body),delimiter="\t",quoting=csv.QUOTE_NONE):
        id_,name,raw,norm,_,count,gender=row
        if id_ in seen or any(re.search(r"\bалиса\b",txt,re.I) for txt in (raw,norm)):continue
        u.check(re.fullmatch(r"\d+\.wav",name) and gender in ("MALE","FEMALE","OTHER"),"invalid corpus row")
        selected.append([id_,name,int(count)]);seen.add(id_);samples+=int(count)
        if samples>=1800*16000:break
    u.check(len(selected)==152 and samples==SAMPLES and digest(selected)==LABELS,"frozen holdout changed")
    return selected

def validate(d,commit):
    u.check(set(d)==set("commit revision labels audio tsv pcm manifest samples recordings modes".split()),"holdout schema")
    u.check((d["commit"],d["revision"],d["labels"],d["audio"],d["tsv"],d["samples"],d["recordings"])==
            (commit,REV,LABELS,AUDIO,TSV,SAMPLES,152),"holdout identity")
    u.check(d["pcm"]==PCM and d["manifest"]==MANIFEST and set(d["modes"])=={"A","B"},"holdout fields")
    for v in d["modes"].values():
        u.check(set(v)=={"exit","processed","fed","resets","fps","fp_clips"} and v["exit"]==0 and
                v["processed"]==SAMPLES and 0<v["fed"]<=SAMPLES and type(v["resets"]) is int,"holdout accounting")
        u.check(all(len(v[k])==3 and all(type(n) is int and 0<=n<=SAMPLES//320 for n in v[k]) for k in ("fps","fp_clips"))
                and all(c<=min(152,n) for c,n in zip(v["fp_clips"],v["fps"])),"holdout event counts")
    u.check(d["modes"]["A"]["fed"]==SAMPLES,"continuous holdout gap")

def prepare_pcm(p,audio,selected,ffmpeg):
    joined=p/"holdout.pcm"
    wanted={n:count for _,n,count in selected};found=set();identity={}
    with tarfile.open(audio,"r|gz") as t:
        for member in t:
            name=member.name.rsplit("/",1)[-1]
            if name not in wanted:continue
            u.check(member.isfile() and name not in found and member.size<=wanted[name]*8+65536,"unexpected FLEURS member")
            found.add(name);wav=t.extractfile(member).read()
            pcm=subprocess.run([ffmpeg,"-nostdin","-v","error","-f","wav","-i","pipe:0","-map","0:a:0",
                                "-ac","1","-ar","16000","-f","s16le","pipe:1"],input=wav,capture_output=True,check=True).stdout
            u.check(len(pcm)==2*wanted[name],"decoded sample count")
            identity[name]=[u.s.sha(wav),u.s.sha(pcm)]
            (p/(name+".pcm")).write_bytes(pcm)
    u.check(found==set(wanted),"missing holdout speech")
    index=[];ends=[];end=0
    with joined.open("wb") as out:
        for id_,name,count in selected:
            out.write((p/(name+".pcm")).read_bytes())
            index.append([id_,name,count,*identity[name]]);end+=count;ends.append(end)
    (p/"frozen-pcm.json").write_text(json.dumps(index))
    return joined,index,ends,end

def main():
    import bisect
    p=u.D/"holdout";p.mkdir(mode=0o700)
    tsv=p/"test.tsv";audio=p/"test.tgz"
    download("test.tsv",tsv,TSV)
    selected=labels(tsv.read_text(encoding="utf-8"))
    download("audio/test.tar.gz",audio,AUDIO)
    joined,index,ends,end=prepare_pcm(p,audio,selected,u.s.PRIVATE.resolve()/"ffmpeg")
    d=dict(commit=os.environ["GITHUB_SHA"],revision=REV,tsv=TSV,audio=AUDIO,labels=LABELS,
           pcm=u.sha(joined),manifest=digest(index),samples=end,recordings=len(index),modes={})
    u.check(d["pcm"]==PCM and d["manifest"]==MANIFEST,"PCM differs from independently frozen pre-inference bytes")
    sdk=u.D/u.stt.SDK/"lib";model=Path((u.D/"model-dir").read_text())
    for mode in ("A","B"):
        with joined.open("rb") as ins,(p/"metrics").open("wb") as diag:
            proc=subprocess.run([u.D/"continuous",mode,"1","0","1","20","0","0"],stdin=ins,stdout=subprocess.PIPE,
                                stderr=diag,env=dict(os.environ,LD_LIBRARY_PATH=str(sdk)),cwd=model,timeout=300,check=True)
        ids=[[],[],[]]
        for i,line in enumerate(proc.stdout.splitlines(),1):
            tag,num,policy,_,sample,*_=line.split()
            u.check(tag==b"E" and int(num)==i and 0<int(sample)<=end,"holdout event")
            ids[int(policy)].append(bisect.bisect_left(ends,int(sample)))
        terminal=(p/"metrics").read_bytes().splitlines()[-1].split()
        u.check(terminal[0]==b"Z","holdout runner did not finish")
        d["modes"][mode]=dict(exit=proc.returncode,processed=int(terminal[1]),fed=int(terminal[2]),resets=int(terminal[3]),
                              fps=[len(v) for v in ids],fp_clips=[len(set(v)) for v in ids])
    validate(d,d["commit"])
    Path("speech-holdout.json").write_text(json.dumps(d,sort_keys=True))
if __name__=="__main__":main()
