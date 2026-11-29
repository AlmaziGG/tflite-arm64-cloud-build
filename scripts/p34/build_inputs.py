"""Build on the ARM VM; route only amd64 build programs through user-mode translation."""
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
from unittest.mock import patch
import references
import phase33_setup as u
import phase2b

WORK = Path("work/p34").resolve()
UNMODIFIED_RUN = subprocess.run


def wrap_build_tools():
    # Linux can exec these native shell launchers from qemu-user without binfmt,
    # chroot or privileged mounts. Keep every original compiler ELF byte-for-byte.
    root=WORK/"build-host"
    for item in root.rglob("*"):
        if item.is_symlink() and os.path.isabs(os.readlink(item)):
            relative=os.path.relpath(root/os.readlink(item).lstrip("/"),item.parent)
            item.unlink()
            item.symlink_to(relative)
    targets=set()
    for folder in ("bin", "libexec", phase2b.TRIPLE+"/bin"):
        for item in (phase2b.SDK/folder).rglob("*"):
            if ".so" in item.name or not item.is_file() or not os.access(item,os.X_OK):continue
            with item.open("rb") as fp:header=fp.read(20)
            if header[:6]==b"\x7fELF\x02\x01" and int.from_bytes(header[18:20],"little")==62:
                targets.add(item.resolve())
    u.check(targets,"no x86 build tools")
    for target in sorted(targets):
        original=target.with_name(target.name+".p34-host")
        target.rename(original)
        target.write_text('#!/bin/sh\nexec /usr/bin/qemu-x86_64 -L '+shlex.quote(str(WORK/"build-host"))+
                          ' -0 "$0" '+shlex.quote(str(original))+' "$@"\n')
        target.chmod(0o755)


def build_command(argv, **kw):
    path = Path(argv[0]).absolute()
    ffmpeg = path == (u.s.PRIVATE/"ffmpeg").absolute()
    if ffmpeg:
        argv = ["/usr/bin/qemu-x86_64","-L",str(WORK/"build-host"),path,*argv[1:]]
    try:
        return UNMODIFIED_RUN(argv,**kw)
    except subprocess.CalledProcessError as exc:
        if path.is_relative_to(phase2b.SDK) and exc.stderr:
            message=exc.stderr if isinstance(exc.stderr,str) else exc.stderr.decode(errors="replace")
            print("Compiler diagnostic:",message[-700:].replace(str(u.ROOT),"<workspace>"),flush=True)
        raise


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
    wrap_build_tools()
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
