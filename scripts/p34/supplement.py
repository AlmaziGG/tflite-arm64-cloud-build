"""Resume only missing native trials after the frozen hour and lexical screens."""
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import benchmark as b
import build_inputs
import platform_info
import references as ref
import stream
from budget import Limit

PRIMARY = (46309628681,"caf58c37cd898019b6705e6f58dbf2ca2dab8869",15332261017,
           "phase34-native-measurements","c04e66808ae2e4023103e41a85398430b2aa57112d42abd67ffbfa28b99bd088")
OBSERVED = "5044efb1372df952317c89d9b0319d635425f5351102d33d5f2b27082cb769de"


def resume(mode):
    data,digest=ref.acquire(PRIMARY)
    primary=json.loads(ref.evidence.archive(data,digest,{"native.json"})["native.json"])
    ref.check(all(primary["gates"][k] for k in ("functional","compute","mixed60","mixed300","dense300","soak3600")),"primary prerequisites")
    env=platform_info.observe()
    print("Native trial environment",mode,env["classification"],env["implementer"],env["cpu_part"],flush=True)
    ref.check(env["classification"]=="NATIVE ARM64","native provenance")
    # False activations on the frozen PCM are a functional control. Performance
    # comparisons under resource constraints still require the original CPU class.
    if mode!="negative":
        ref.check(env["cpu_part"]==primary["platform"]["cpu_part"],"different CPU class")
    lib=b.u.D/b.u.guest.SDK/"lib"
    model=Path((b.u.D/"model-dir").read_text())
    exe=b.u.D/"observed"
    inv=json.loads((b.ROOT/"deployment.json").read_bytes())
    ref.check(b.u.sha(exe)==OBSERVED and inv["identical"],"different benchmark ELF")
    doc=dict(commit=os.environ["GITHUB_SHA"],platform=env,observed_sha=OBSERVED,group=mode,workloads={},caps={})
    out=Path("supplement-"+mode+".json")
    def save():out.write_text(json.dumps(doc,allow_nan=False,separators=(",",":")))
    def measure(name,pcm,labels,**kwargs):
        row=stream.run(lib,model,exe,pcm,labels,expected=inv["files"],**kwargs)
        doc["workloads"][name]=row;save()
        print(name,row["reason"],row["exit"],row["completed"],flush=True)
        return row
    if mode=="negative":
        corpus=b.fleurs;stage=b.ROOT/"fleurs";stage.mkdir()
        corpus.download("test.tsv",stage/"labels",corpus.TSV)
        labels=corpus.labels((stage/"labels").read_text(encoding="utf8"))
        corpus.download("audio/test.tar.gz",stage/"source",corpus.AUDIO)
        decoder=b.u.s.PRIVATE.resolve()/"ffmpeg"
        # The previous fixture used this exact x86 decoder. The ARM recognizer runs directly.
        with patch("subprocess.run",build_inputs.build_command):
            pcm,index,_,samples=corpus.prepare_pcm(stage,stage/"source",labels,decoder)
        ref.check(corpus.digest(index)==corpus.MANIFEST and b.u.sha(pcm)==corpus.PCM and samples==corpus.SAMPLES,"FLEURS PCM pin")
        row=measure("fleurs",pcm.read_bytes(),[])
        ref.check(row["reason"]=="complete","FLEURS incomplete")
    elif mode=="contention":
        code=("import time,os\nos.sched_setaffinity(0,{min(os.sched_getaffinity(0))})\nstop=time.monotonic()+65\n"
              "while time.monotonic()<stop:\n end=time.monotonic()+.025\n while time.monotonic()<end:pass\n time.sleep(.075)")
        stress=subprocess.Popen([sys.executable,"-c",code])
        try:measure("contention60",*b.old.layout("mixed"),paced=True)
        finally:stress.terminate();stress.wait()
    else:
        limit=int(mode);ref.check(limit in (96,128,160),"unexpected budget")
        results=doc["caps"].setdefault(mode,{})
        for seconds in (60,300):
            for kind in ("mixed","dense"):
                key=f"cap{limit}-{kind}{seconds}"
                try:
                    with Limit(limit) as cap:
                        row=measure(key,*b.periodic(*b.old.layout(kind),seconds),paced=True,cap=cap)
                        results[key]=cap.measure()
                except (OSError,RuntimeError,subprocess.CalledProcessError) as error:
                    results[key]={"unavailable":type(error).__name__};save();raise
                save()
                if not b.screen(row) or results[key]["memory_events"]["oom_kill"]:return
    save()


if __name__=="__main__":resume(sys.argv[1])
