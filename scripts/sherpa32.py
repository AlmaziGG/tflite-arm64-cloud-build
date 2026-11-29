"""Isolated host STT comparison. Only changed public hypotheses leave this process."""
import math
import os
import re
import subprocess
import tarfile
import time
from pathlib import Path

import speech31_samples as s
from phase2d import check

D=Path("work/p32").resolve()
SDK="sherpa-onnx-v1.13.8-linux-x64-shared"
MODEL="sherpa-onnx-streaming-zipformer-small-ru-vosk-int8-2025-08-16"
PIN="6ba68a01ff3c5445aaf2d61e9b97b026f1149dcc9049d11af3f44f55176341d8"
SDK_PIN="c0bdb7907d3a74bba1d55d22bf4d9fa75586cf1530614ebe88a27b9118e015c4"
def keyword(text):
    return bool(re.search(r"\bалиса\b",text,re.I))

def unpack(name,release,pin):
    url="https://github.com/k2-fsa/sherpa-onnx/releases/download/"+release+"/"+name+".tar.bz2"
    archive=D/(name+".tar.bz2")
    subprocess.run(["curl","-fsSL","--retry","3",url,"-o",archive],check=True)
    s.pinned(archive.read_bytes(),pin)
    with tarfile.open(archive) as tf:
        tf.extractall(D,filter="data")
    return D/name

def experiment():
    sdk=unpack(SDK,"v1.13.8",SDK_PIN)
    model=unpack(MODEL,"asr-models",PIN)
    enc,=model.rglob("encoder.int8.onnx")
    directory=enc.parent
    lib=sdk/"lib"
    subprocess.run(["gcc","-std=c11","-O2","-I"+str(sdk/"include"),"scripts/phase32/stt.c","-L"+str(lib),
                    "-lsherpa-onnx-c-api","-Wl,-rpath,"+str(lib),"-o",D/"stt"],check=True)
    results={}
    for name in s.RECORDINGS:
        before=time.monotonic()
        stream=subprocess.run(["/usr/bin/time","-f","usage %M %U %S",D/"stt"],cwd=directory,
                              input=(D/(name+".pcm")).read_bytes(),capture_output=True,check=True,
                              env=dict(os.environ,LD_LIBRARY_PATH=str(lib)),timeout=90)
        wall=time.monotonic()-before
        rss,user,kernel=re.search(rb"usage (\d+) ([\d.]+) ([\d.]+)",stream.stderr).groups()
        timing=[];changes=[];first=None
        for line in stream.stdout.decode().splitlines():
            kind,values=line.split(" ",1)
            if kind=="ms":timing.append(float(values))
            elif kind=="startup":startup=float(values)
            elif kind=="pss":pss=int(values)
            else:
                clock,txt=values.split(" ",1); clock=int(clock);txt=txt.lower().strip()
                if kind=="final":final=txt
                elif not changes or changes[-1][1]!=txt:
                    changes.append([clock,txt])
                    if first is None and keyword(txt):first=clock
        timing.sort()
        results[name]=dict(startup_ms=startup,wall_s=wall,cpu_s=float(user)+float(kernel),rss_kib=int(rss),pss_kib=pss,
                           p50_ms=timing[(len(timing)-1)//2],p95_ms=timing[math.ceil(len(timing)*.95)-1],
                           partial=changes,final=final,first_partial=first,final_match=keyword(final))
    from phase32.guest import evaluate
    guest=evaluate(directory,s.RECORDINGS)
    return dict(guest=guest,model_sha=PIN,sdk_sha=SDK_PIN,model_bytes=sum((directory/n).stat().st_size for n in
                ("encoder.int8.onnx","decoder.onnx","joiner.int8.onnx","tokens.txt")),
                lib_bytes=sum(p.stat().st_size for p in lib.glob("*.so*") if not p.is_symlink()),samples=results)

def validate(doc):
    from phase32.guest import PIN as arm_pin
    guest=doc["guest"]
    check(set(guest)=={"sdk","audits","events"} and guest["sdk"]==arm_pin and set(guest["audits"])=={"14","15"},"ARM SDK")
    for row in guest["audits"].values():
        check(set(row) in ({"c_api","onnxruntime"},{"c_api","onnxruntime","client"}),"ABI coverage")
        for entry in row.values():
            check(set(entry)=={"exit","missing","missing_provider"} and type(entry["exit"]) is int and
                  all(re.fullmatch(r"(?:GLIBCXX|GLIBC|CXXABI)_[0-9.]+",x) for x in entry["missing"]) and
                  all(re.fullmatch(r"[\w.+-]+",x) for x in entry["missing_provider"]),"ABI evidence")
    allowed=all("client" in row and all(x["exit"]==0 for x in row.values()) for row in guest["audits"].values())
    check(set(guest["events"])==({"14","15"} if allowed else set()),"ARM gate")
    for row in guest["events"].values():
        check(set(row)==set(s.RECORDINGS),"guest samples")
        for v in row.values():
            check(set(v)=={"exit","first"} and type(v["exit"]) is int and
                  (v["first"] is None or type(v["first"]) is int),"guest result")
    check(set(doc)=={"guest","model_sha","sdk_sha","model_bytes","lib_bytes","samples"} and doc["model_sha"]==PIN and
          doc["sdk_sha"]==SDK_PIN and set(doc["samples"])==set(s.RECORDINGS),"STT scope")
    for v in doc["samples"].values():
        check(set(v)==set("startup_ms wall_s cpu_s rss_kib pss_kib p50_ms p95_ms partial final first_partial final_match".split()),"STT schema")
        for txt in [v["final"],*(h[1] for h in v["partial"])]:
            check(re.fullmatch(r"[а-яё -]{0,300}",txt),"unexpected ASR characters")
        check(v["first_partial"]==next((t for t,txt in v["partial"] if keyword(txt)),None) and
              v["final_match"]==keyword(v["final"]),"STT keyword")
