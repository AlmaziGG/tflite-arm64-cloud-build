"""Verify the original GitHub archives and their individual producing runs."""
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import phase33_evidence as evidence
import phase33_clips as clips
import phase33_resume as resume
from phase33_setup import check, ref

BASE = "2f129721e89ab0136a92df93420188ec539bfc6f"
CORE = "424d5f1d3e88d0cd73e5dfd071d774aca7eb48ba"
REPO = "AlmaziGG/tflite-arm64-cloud-build"
PINS = {
 "core": (46293917325,CORE,15325657502,"phase33-verified-evidence","540efe7e5c5c87fb06b823114b19768f272947c35431e0b6ddd896b69238bbe1"),
 "lexical": (46295814180,BASE,15323803273,clips.NAME,"56a819986838bbe23b91c5522c8535ba809aa73aa4cb5c314954c9d4ae6c9ca3"),
 "p32": (46266516635,evidence.u.BASE,15312453344,ref.NAME,evidence.u.REFERENCE),
 "p31": (45080080776,ref.BASE,14776054475,ref.old.NAME,ref.REFERENCE),
 "p3": (45077139015,"d77444bf4364446b4b3d9cb725a3bba5523d020c",14775453332,"phase3-wakeword-evidence","1cbc4c9768b3c25a589c1675c77e3bca3f5e26393758ae152a2415e0e8694e66"),
 "p2d": (45070190359,"24f139c492318b75cc4b83ebf189b6bf3a10a1e5",14772747505,"phase2d-evidence","cc6a62467302da84b90f4a57a715af3d1118ea0ac72d16e807b7a767e1cef0dc"),
}
def api(route):
    for n in range(3):
        proc=subprocess.run(["gh","api","repos/"+REPO+"/actions/"+route],capture_output=True,timeout=90)
        if not proc.returncode:return proc.stdout
        if n<2:time.sleep(2**n)
    raise RuntimeError("GitHub read failed for "+route)


def acquire(pin):
    run,commit,ident,name,digest=pin
    row=json.loads(api("artifacts/"+str(ident)))
    wr=row["workflow_run"]
    check((row["id"],row["name"],row["digest"],row["expired"],wr["id"],wr["head_sha"]) ==
          (ident,name,"sha256:"+digest,False,run,commit),"archive origin mismatch")
    check(wr["repository_id"]==wr["head_repository_id"],"foreign repository")
    data=api(f"artifacts/{ident}/zip")
    check(hashlib.sha256(data).hexdigest()==digest,"download digest mismatch")
    return data,"sha256:"+digest


def checked_zip(pin,names):
    data,digest=acquire(pin)
    files=evidence.archive(data,digest,set(names)|{"SHA256SUMS"})
    check(files.pop("SHA256SUMS")==ref.p.sums(files),"inner manifest")
    return files


def save(directory,files):
    directory.mkdir(parents=True,exist_ok=True)
    for n,b in files.items():
        check(Path(n).name==n,"unsafe output name")
        (directory/n).write_bytes(b)


def verify(directory):
    files=checked_zip(PINS["core"],evidence.FILES|{"origins.json"})
    origins=json.loads(files.pop("origins.json"))
    parts={};commits={}
    check(set(origins)=={"short","holdout","soakA","soakB","guest"},"origin coverage")
    for job,m in origins.items():
        expected=(PINS["core"][0],CORE) if job=="guest" else (resume.HOST_RUN,resume.HOST_SHA)
        check((m["run"],m["commit"])==expected,"job identity")
        member="speech-holdout.json" if job=="holdout" else job+".json"
        raw,digest=acquire((*expected,m["id"],"phase33-"+job,m["digest"].removeprefix("sha256:")))
        parts[job]=json.loads(evidence.archive(raw,digest,{member})[member]);commits[job]=m["commit"]
    check(evidence.docs(parts,CORE,commits)==files,"core differs from source jobs")
    save(directory/"core",files)
    lex=checked_zip(PINS["lexical"],{clips.FILE});clips.validate(json.loads(lex[clips.FILE]),BASE)
    save(directory/"lexical",lex)
    for key,names,validator in (("p31",ref.old.FILES,ref.old.verify),("p32",{ref.FILE},ref.verify),
                                ("p3",ref.p.FILES,ref.p.verify_zip)):
        data,digest=acquire(PINS[key]);validator(data,digest,PINS[key][1])
        pack=evidence.archive(data,digest,set(names)|{"SHA256SUMS"})
        save(directory/key,pack)
    two=checked_zip(PINS["p2d"],{"phase2d-report.json"})
    check(hashlib.sha256(two["phase2d-report.json"]).hexdigest()=="b1b654e3cbf630b073012536b7a9e2d9150cc3ac85906d6823ecf842f7d53289","historical test fixture")
    save(directory/"p2d",two)
    result=dict(base=BASE,pins=PINS,origins=origins,tree=subprocess.check_output(["git","rev-parse",BASE+"^{tree}"],text=True).strip())
    (directory/"origins.json").write_text(json.dumps(result,sort_keys=True))
    return result


if __name__=="__main__":
    verify(Path(sys.argv[1]))
    print("Verified six historical ZIPs, five original jobs and baseline tree.")
