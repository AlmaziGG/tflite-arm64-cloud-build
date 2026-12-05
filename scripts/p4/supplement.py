"""Isolated ARM resource and recovery probes; publish bounded numeric results."""
import json
import os
import subprocess
import sys
from pathlib import Path

import lab
from budget import Limit

def contracts():
    env = dict(os.environ, P4_LONG="1")
    proc = subprocess.run(["go","-C","agent","test","-race","-count=1","-json","./..."],
                          env=env, stdout=subprocess.PIPE, check=False)
    records = [json.loads(line) for line in proc.stdout.splitlines()]
    tests = {r["Test"]:r["Action"] for r in records if "Test" in r and r["Action"] in ("pass","skip","fail")}
    for name, result in tests.items():
        print(name, result, flush=True)
    if proc.returncode or not tests or set(tests.values())!={"pass"} or "TestPersistentRecovery" not in tests:
        raise RuntimeError("contract test incomplete")
    return {"tests": tests, "go": subprocess.check_output(["go","version"],text=True).strip(),
            "persistent_sessions":22,"injected_failures":5}

def pressure():
    lib = lab.build("arm")
    pcm = (lab.u.D/"p01.pcm").read_bytes()
    pcm += bytes(320000-len(pcm))
    cmd = [str(lab.W/"skat-agent"),"--detector",str(lab.W/"skat-wake"),"--model-dir",
           (lab.u.D/"model-dir").read_text(),"--policy","anywhere"]
    # Stop before exec so the agent and all its children inherit the bounded cgroup.
    prefix = [sys.executable,"-c","import os,signal,sys; os.kill(os.getpid(),signal.SIGSTOP); os.execv(sys.argv[1],sys.argv[1:])"]
    results={}
    for cap in (96,128,160):
        with Limit(cap) as group:
            with subprocess.Popen(prefix+cmd, stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                  env=dict(os.environ,LD_LIBRARY_PATH=str(lib))) as proc:
                try:
                    group.attach(proc)
                    data,_=proc.communicate(pcm,timeout=65)
                finally:
                    if proc.poll() is None:proc.kill();proc.wait()
            metrics=group.measure()
            killed=metrics["memory_events"]["oom_kill"]
            if proc.returncode==0:
                out=json.loads(data)
                assert len(out["Turns"])==1 and out["Turns"][0]["Status"]=="OK" and out["Samples"]==len(pcm)//2
            elif not killed:
                raise RuntimeError(f"unexpected exit {proc.returncode} at {cap}")
            results[str(cap)]={"exit":proc.returncode,"completed":proc.returncode==0,"metrics":metrics}
    assert results["160"]["completed"],"recovery/upper cap"
    return {"pressure":results,"cache":"fresh cgroup; shared page cache not forcibly evicted",
            "platform":lab.platform_info.observe()}

if __name__=="__main__":
    role=sys.argv[1]
    obj={"contracts":contracts,"pressure":pressure}[role]()
    obj["commit"]=os.environ["GITHUB_SHA"]
    Path(f"phase4-{role}.json").write_text(json.dumps(obj,sort_keys=True))
