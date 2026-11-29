"""Evaluate only the public ARM SDK and the diagnostic client against stock OTA roots."""
from pathlib import Path
import hashlib
import re
import subprocess
import sys

SDK = "sherpa-onnx-v1.13.8-linux-aarch64-shared-cpu"
PIN = "4e3734f82bc1379fd91f219f5869c7e9d03b7a4f7561907d8abca4849c51a789"

def evaluate(model, public_ids):
    from sherpa32 import D, SDK as HOST_SDK, unpack, keyword
    sdk = unpack(SDK,"v1.13.8",PIN)
    libs = sdk/"lib"
    api=libs/"libsherpa-onnx-c-api.so"
    ort=libs/"libonnxruntime.so"
    roots={n:Path("work/ota/capsule"+n+"/rootfs").resolve() for n in ("14","15")}
    report={"sdk":PIN,"audits":{},"events":{}}
    def audit(name,exe):
        for n,root in roots.items():
            result=subprocess.run([sys.executable,"scripts/verify_elf_abi.py",exe,root,
                                   "--allow-library",api,"--allow-library",ort],capture_output=True,text=True,timeout=120)
            detail=result.stdout+result.stderr
            report["audits"].setdefault(n,{})[name]=dict(exit=result.returncode,
                missing=sorted(set(re.findall(r"(?:GLIBCXX|GLIBC|CXXABI)_[0-9.]+", detail.partition("FAILED CLOSED:")[2]))),
                missing_provider=re.findall(r"(?:unresolved DT_NEEDED '|no provider for |^)([\w.+-]+)(?:'| at )",detail.partition("FAILED CLOSED:")[2].strip())[:1])
            if result.returncode:
                # Only public ELF names/version identifiers. Runner paths and full traces stay private.
                print("Capsule",n,name,"strict exit",result.returncode,"versions",report["audits"][n][name]["missing"])
    audit("c_api",api)
    audit("onnxruntime",ort)
    if any(v["exit"] for row in report["audits"].values() for v in row.values()):
        return report
    exe=D/"guest-stt"
    compiler=Path("work/armgnu103/bin/aarch64-none-linux-gnu-gcc")
    # The ARM release ships ELF libraries without headers. The v1.13.8 C header
    # is architecture-independent; its only include is the target's stdint.h.
    include=D/HOST_SDK/"include"
    header=include/"sherpa-onnx/c-api/c-api.h"
    assert hashlib.sha256(header.read_bytes()).hexdigest()=="2a1b95084be8fd1deb3228fcad2fd3f7f0258b64582f7402281ec174c7b7f4ce"
    subprocess.run([compiler,"-march=armv8-a","-std=c11","-O2","-I"+str(include),"scripts/phase32/stt.c",
                    "-L"+str(libs),"-Wl,-rpath-link,"+str(libs),"-lsherpa-onnx-c-api","-o",exe],check=True)
    audit("client",exe)
    if any(row["client"]["exit"] for row in report["audits"].values()):
        return report
    for n,root in roots.items():
        report["events"][n]={}
        for name in public_ids:
            run=subprocess.run(["qemu-aarch64","-cpu","cortex-a35","-L",root,"-U","LD_PRELOAD","-U","LD_AUDIT",
                                "-E","LD_LIBRARY_PATH="+str(libs),exe],input=(D/(name+".pcm")).read_bytes(),
                               cwd=model,capture_output=True,timeout=180)
            hits=[]
            for line in run.stdout.decode().splitlines():
                if line.startswith("partial "):
                    _,t,txt=line.split(" ",2)
                    if keyword(txt):hits.append(int(t))
            report["events"][n][name]=dict(exit=run.returncode,first=hits[0] if hits else None)
    return report
