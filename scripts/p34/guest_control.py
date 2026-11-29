"""Short independent recheck of the exact instrumented ARM ELF on an x86 QEMU host."""
import json
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch

import build_inputs as b
import benchmark
import phase33_setup as u


def main():
    u.D.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(b.WORK/"refs/p31"/u.ref.old.FILES[1],u.D/u.ref.old.FILES[1])
    calls=[];original=u.run
    def record(argv,**kwargs):
        if str(argv[0]).endswith("-g++"):calls.append(list(argv))
        return original(argv,**kwargs)
    with patch.object(u,"run",record):lib,model,inventory=u.prepare("guest")
    src=u.ROOT/"scripts/p33/continuous.cc";variant=b.WORK/"observed.cc"
    variant.write_text(b.instrument(src.read_text()))
    cmd,=calls;cmd[cmd.index(src)]=variant;cmd[-1]=u.D/"observed"
    subprocess.run(cmd,check=True)
    sha=u.sha(u.D/"observed")
    u.check(sha=="5044efb1372df952317c89d9b0319d635425f5351102d33d5f2b27082cb769de","instrumented ELF changed")
    result=benchmark.audit(lib)
    print("isolated guest",result,flush=True)
    Path("guest-control.json").write_text(json.dumps(dict(observed_sha=sha,ota=result,host="x86_64",baseline=inventory["continuous"][0])))
    u.check(all(d.get("qemu_functional") and all(n==0 for k,n in d.items() if k!="qemu_functional") for d in result.values()),"guest result")


if __name__=="__main__":main()
