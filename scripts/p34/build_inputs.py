"""Build on the ARM VM; route only amd64 build programs through user-mode translation."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch
import references
import phase33_setup as u
import phase2b

WORK = Path("work/p34").resolve()
UNMODIFIED_RUN = subprocess.run


def build_command(argv, **kw):
    path = Path(argv[0]).absolute()
    compiler = path.is_relative_to(phase2b.SDK)
    ffmpeg = path == (u.s.PRIVATE/"ffmpeg").absolute()
    if compiler or ffmpeg:
        prefix = ["proot","-q","/usr/bin/qemu-x86_64","-r",str(WORK/"build-host"),
                  "-b",str(u.ROOT),"-b","/dev","-b","/proc","-b","/tmp","-w",str(Path.cwd())]
        argv = [*prefix,path,*argv[1:]]
        kw["env"]=dict(kw.get("env",os.environ),PROOT_NO_SECCOMP="1")
    return UNMODIFIED_RUN(argv,**kw)


def instrument(source):
    # Emit only counters, not partial transcripts. Preserve baseline source and decisions.
    changes = [
      ("auto epoch=Clock::now();", 'auto epoch=Clock::now(); fprintf(stderr,"T %lld\\n",(long long)std::chrono::duration_cast<std::chrono::nanoseconds>(epoch.time_since_epoch()).count());'),
      ("b.n=bytes/2;b.end=end+=b.n;", 'b.n=bytes/2;b.end=end+=b.n; fprintf(stderr,"R %lld %.5f\\n",(long long)end,elapsed(epoch));'),
      ("for(int policy=0;policy<3;++policy){", 'fprintf(stderr,"P %d %lld %d %d\\n",session.opens,(long long)end,w.initial,w.hits); for(int policy=0;policy<3;++policy){')]
    for old,new in changes:
        u.check(source.count(old)==1,"diagnostic anchor")
        source=source.replace(old,new)
    return source


def build():
    u.D.mkdir(parents=True,exist_ok=True)
    refdir=WORK/"refs"
    shutil.copyfile(refdir/"p31"/u.ref.old.FILES[1],u.D/u.ref.old.FILES[1])
    commands=[]
    def record(argv,**kw):
        if str(argv[0]).endswith("-g++"):commands.append(list(argv))
        return build_command(argv,**kw)
    with patch("subprocess.run",record):
        phase2b.sdk()
        lib,model,inventory=u.prepare("guest")
    expected=json.loads((refdir/"core/guest.json").read_bytes())["inventory"]
    for name,entry in inventory.items():
        if name!="continuous":u.check(entry[:2]==expected[name][:2],"deployment pin "+name)
    u.check(len(commands)==1,"compiler invocation")
    path=u.ROOT/"scripts/p33/continuous.cc"
    variant=WORK/"observed.cc";variant.write_text(instrument(path.read_text()))
    argv=commands[0]
    argv[argv.index(path)]=variant
    argv[-1]=u.D/"observed"
    build_command(argv,check=True)
    stat=dict(files=inventory,original_sha=u.sha(u.D/"original"),observed_sha=u.sha(u.D/"observed"),
              source=u.sha(path),observed_source=u.sha(variant),identical=inventory["continuous"][:2]==expected["continuous"][:2],
              archives={p.name:[p.stat().st_size,u.sha(p)] for p in u.D.glob("*.tar.bz2")})
    (WORK/"deployment.json").write_text(json.dumps(stat,sort_keys=True))
    print("Compiled exact recipe; reference executable identity:",stat["identical"],"diagnostic hash:",stat["observed_sha"])


if __name__=="__main__":build()
