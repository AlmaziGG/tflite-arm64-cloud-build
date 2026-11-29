"""Run historic test entry points on their authenticated fixtures without replaying x86 soaks."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import references as refs
import phase33_setup as u


def suite(name,args,env=None):
    cmd=[sys.executable,*args]
    proc=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    hits=re.findall(r"(?m)^Ran (\d+) tests? in ",proc.stdout)
    if proc.returncode or len(hits)!=1 or re.search(r"\bskipped=\d+",proc.stdout):
        print(proc.stdout[-2500:]);raise RuntimeError("suite failed/skipped "+name)
    print(name,hits[0],"passed",flush=True)
    return dict(suite=name,ran=int(hits[0]),skipped=0,exit=proc.returncode)


def main():
    root=Path("work/p34/refs")
    for src,dest in (("p3","public"),("p31","public31"),("p32","public32"),("p2d","public")):
        target=Path(dest);target.mkdir(exist_ok=True)
        for p in (root/src).iterdir():
            if p.name!="SHA256SUMS":shutil.copyfile(p,target/p.name)
    u.D.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(root/"p31"/u.ref.old.FILES[1],u.D/u.ref.old.FILES[1])
    u.prepare("host")
    for job in ("short","guest","soakA","soakB"):
        shutil.copyfile(root/"core"/(job+".json"),job+".json")
    legacy=[]
    for name in ("verify_elf_abi","collect_bazel_toolchain","phase2b","phase2c","phase2d","speech31","phase3"):
        legacy.append(suite(name,["scripts/test_"+name+".py"]))
    legacy.append(suite("phase3 artifact",["scripts/test_phase3.py","ArtifactTests"]))
    legacy.append(suite("speech31 measured",["scripts/test_speech31.py","MeasuredTests"]))
    legacy.append(suite("compare32",["scripts/test_compare32.py"],dict(os.environ,GITHUB_SHA=refs.PINS["p32"][1])))
    u.check(sum(r["ran"] for r in legacy)==153,"historical count")
    previous=[suite("phase33 "+case,["scripts/phase33_tests.py",case]) for case in ("short","baseline","guest","soakA","soakB")]
    u.check([r["ran"] for r in previous]==[11,5,10,10,10],"phase33 method coverage")
    new=suite("phase34",["scripts/p34/test_native.py"])
    Path("regression-results.json").write_text(json.dumps(dict(legacy=legacy,phase33=previous,phase34=new),sort_keys=True))


if __name__=="__main__":main()
