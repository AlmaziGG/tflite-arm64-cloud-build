"""Reproducible assets/build setup. No private audio or model enters an artifact."""
import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import wave
import zipfile
import io
import ctypes

import compare32 as ref
import sherpa32 as stt
import speech31_samples as s
from phase32 import guest
from phase2d import check

BASE="02fd7595f08e188c8677f8c872e4781dd59981c2"
REFERENCE="195fa30f42281aa050c31a8af276f97944f27a9440d438a33e422b96034f3805"
REPORT="5a5cf962b8ea956bc320b28a216dae41db41943bd801f7911c1a06278d91ffcf"
VAD="f1bed2fb25b63fb7b1a55d64090c993c9c9167b28485ae0bcdd81cf6ede96aea"
HEADER="2a1b95084be8fd1deb3228fcad2fd3f7f0258b64582f7402281ec174c7b7f4ce"
ROOT=Path.cwd().resolve()
D=stt.D
MODEL_FILES=("encoder.int8.onnx","decoder.onnx","joiner.int8.onnx","tokens.txt")
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(argv,**kwargs):return subprocess.run(argv,check=True,**kwargs)
def references():
    D.mkdir(parents=True,exist_ok=True)
    ref.baseline()
    env=dict(os.environ,ARTIFACT_ID="15312453344",GITHUB_RUN_ID="46266516635",GITHUB_SHA=BASE)
    data,digest=ref.p.ref.b.public.download(env,name=ref.NAME)
    check(digest=="sha256:"+REFERENCE,"phase32 ZIP pin")
    ref.verify(data,digest,BASE)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        check(s.sha(z.read(ref.FILE))==REPORT,"phase32 report pin")
def prepare(target):
    s.prepare_public()
    manifest=json.loads((D/ref.old.FILES[1]).read_bytes())
    for name in s.RECORDINGS:
        check(s.info(name)==next(m for m in manifest if m["id"]==name),"input identity")
        with wave.open(str(s.PRIVATE/(name+".wav"))) as wav:
            (D/(name+".pcm")).write_bytes(wav.readframes(wav.getnframes()))
    host=stt.unpack(stt.SDK,"v1.13.8",stt.SDK_PIN)
    sdk=guest_sdk() if target=="guest" else host
    model=stt.unpack(stt.MODEL,"asr-models",stt.PIN)
    include=host/"include"
    check(sha(include/"sherpa-onnx/c-api/c-api.h")==HEADER,"C API pin")
    enc,=model.rglob("encoder.int8.onnx")
    (D/"model-dir").write_text(str(enc.parent))
    archive=D/"vad.tgz"
    url="https://files.pythonhosted.org/packages/89/34/e2de2d97f3288512b9ea56f92e7452f8207eb5a0096500badf9dfd48f5e6/webrtcvad-2.0.10.tar.gz"
    run(["curl","-fsSL","--retry","3",url,"-o",archive])
    check(sha(archive)==VAD,"VAD pin")
    with tarfile.open(archive) as t:t.extractall(D,filter="data")
    cbits=D/"webrtcvad-2.0.10/cbits"
    cc=str(ROOT/"work/armgnu103/bin/aarch64-none-linux-gnu-") if target=="guest" else ""
    flags=["-O2","-ffp-contract=off"]+(["-march=armv8-a"] if cc else [])
    objects=[]
    for area in ("vad","signal_processing"):
        for src in sorted((cbits/"webrtc/common_audio"/area).glob("*.c")):
            obj=D/(src.stem+".o")
            run([cc+"gcc",*flags,"-DWEBRTC_POSIX","-I"+str(cbits),"-c",src,"-o",obj])
            objects.append(obj)
    # C locale or guest-installed locales must not change Unicode word boundaries.
    groups=itertools.groupby(range(0x110000),lambda n:chr(n).isalnum() or n==95)
    ranges=[]
    for word,group in groups:
        lo=next(group);hi=lo
        for hi in group:pass
        if word:ranges.append("{%d,%d}"%(lo,hi))
    (D/"words.inc").write_text("static bool wordchar(char32_t c){static const char32_t r[][2]={"+
        ",".join(ranges)+"};auto p=std::lower_bound(std::begin(r),std::end(r),c,[](auto &x,char32_t v){return x[1]<v;});return p!=std::end(r)&&(*p)[0]<=c;}")
    lib=sdk/"lib";exe=D/"continuous"
    link=["-L"+str(lib),"-Wl,-rpath-link,"+str(lib),"-lsherpa-onnx-c-api"]
    run([cc+"g++",*flags,"-std=c++17","-I"+str(cbits),"-I"+str(D),"-I"+str(include),
         ROOT/"scripts/p33/continuous.cc",*objects,*link,"-lonnxruntime",*(["-pthread"] if target=="guest" else []),"-o",exe])
    run([cc+"gcc",*flags,"-I"+str(include),ROOT/"scripts/phase32/stt.c",*link,"-o",D/"original"])
    files=[*(enc.parent/f for f in MODEL_FILES),lib/"libonnxruntime.so",lib/"libsherpa-onnx-c-api.so",exe]
    inventory={f.name:[sha(f),f.stat().st_size,f.stat().st_blocks*512] for f in files}
    return lib,enc.parent,inventory

def guest_sdk():return stt.unpack(guest.SDK,"v1.13.8",guest.PIN)
def prefixes(lib):
    libs=[lib/"libonnxruntime.so",lib/"libsherpa-onnx-c-api.so"]
    result={}
    for n in ("14","15"):
        root=(ROOT/"work/ota"/("capsule"+n)/"rootfs").resolve()
        for elf in [*libs,D/"continuous",D/"original"]:
            run([sys.executable,"scripts/verify_elf_abi.py",elf,root,"--allow-library",libs[0],"--allow-library",libs[1]],
                stdout=subprocess.DEVNULL)
        result[n]=["qemu-aarch64","-cpu","cortex-a35","-L",root,"-U","LD_AUDIT","-U","LD_PRELOAD","-E","LD_LIBRARY_PATH="+str(lib)]
    return result

def reproduce(model,lib,prefix):
    found={}
    for n in s.RECORDINGS:
        result=run([*prefix,D/"original"],cwd=model,input=(D/(n+".pcm")).read_bytes(),capture_output=True,timeout=180,
                   env=os.environ if prefix else dict(os.environ,LD_LIBRARY_PATH=str(lib)))
        hits=[int(l.split(" ",2)[1]) for l in result.stdout.decode().splitlines() if
              l.startswith("partial ") and stt.keyword(l.split(" ",2)[2])]
        found[n]=next(iter(hits),None)
    check(found=={"p01":44800,"p02":33600,"n01":None,"n02":None,"n03":None},"Phase 3.2 reproduction")
    return found

if __name__=="__main__":references()
