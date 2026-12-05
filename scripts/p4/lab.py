"""Real offline wake event to loopback protocols. Publish only numbers and pinned hashes."""
import hashlib,json,os,subprocess,sys,time,shutil,wave,threading
from pathlib import Path
sys.path.insert(0,str(Path("scripts/p34").resolve()))
import references as ref
import verification as prev
import phase33_setup as u
import platform_info
import adapter

ROOT=Path.cwd(); W=ROOT/"work/p4";W.mkdir(parents=True,exist_ok=True)
BASE="77efd7b2f59d84681ca00e79fc1debaf3aa33bba"
PIN=(47509951099,BASE,15928666054,"phase34-verified-evidence","90dd2466a842c2a435376ea7851bd1183e4a79bd0f90d250949812860e521735")
def baseline():
    files=ref.checked_zip(PIN,prev.FILES);prev.sanitized(files)
    n=json.loads(files["native-measurements.json"]);dep=json.loads(files["deployment-manifest.json"])
    reg=json.loads(files["regression-results.json"])
    ref.verify(Path("work/p34/refs"))
    g=json.loads(Path("work/p34/refs/core/guest.json").read_bytes())
    assert prev.derive(n,dep,g["inventory"],reg)==json.loads(files["phase34-summary.json"])["measurements"]
    ref.save(W/"baseline",{**files,"SHA256SUMS":ref.ref.p.sums(files)})
def build(target):
    u.D.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(Path("work/p34/refs/p31")/u.ref.old.FILES[1],u.D/u.ref.old.FILES[1])
    native=target=="arm"
    if native:subprocess.run(["bash","scripts/p34/prepare_arm.sh"],check=True)
    else:u.prepare("host" if target=="host" else "guest")
    sdk=u.stt.SDK if target=="host" else u.guest.SDK;lib=u.D/sdk/"lib"
    cbits=u.D/"webrtcvad-2.0.10/cbits"
    src=W/"wake.cc";src.write_text(adapter.generate(ROOT/"scripts/p33/continuous.cc"))
    cc="g++" if target=="host" else str(ROOT/"work/armgnu103/bin/aarch64-none-linux-gnu-g++")
    cmd=[cc,"-O2","-ffp-contract=off",*([] if target=="host" else ["-march=armv8-a"]),"-std=c++17","-pthread","-I"+str(cbits),"-I"+str(u.D),"-I"+str(u.D/u.stt.SDK/"include"),src,*sorted(u.D.glob("*.o")),"-L"+str(lib),"-Wl,-rpath-link,"+str(lib),"-lsherpa-onnx-c-api","-lonnxruntime","-o",W/"skat-wake"]
    subprocess.run(cmd,check=True)
    subprocess.run(["go","-C","agent","build","-trimpath","-ldflags=-s -w","-o",str(W/"skat-agent"),"."],env=dict(os.environ,CGO_ENABLED="0",GOARCH="amd64" if target=="host" else "arm64"),check=True)
    return lib
def trial(lib,name,pcm,policy,expect):
    wav=W/(name+".wav");out=W/(name+"-reply.wav")
    with wave.open(str(wav),"wb") as w:w.setparams((1,2,16000,0,"NONE","NONE"));w.writeframes(pcm)
    cmd=[W/"skat-agent","--detector",W/"skat-wake","--model-dir",(u.D/"model-dir").read_text(),"--wav",wav,"--policy",policy,"--output",out]
    usage={}; clock=time.monotonic()
    with (W/"result").open("wb") as result:
        proc=subprocess.Popen(cmd,stdout=result,env=dict(os.environ,LD_LIBRARY_PATH=str(lib)))
        try:
            while proc.poll() is None:
                if time.monotonic()-clock>len(pcm)/32000+65:raise TimeoutError(name)
                try:
                    children=Path(f"/proc/{proc.pid}/task")
                    ids={int(v) for t in children.iterdir() for v in (t/"children").read_text().split()}
                    group={}
                    for pid in [proc.pid,*ids]:
                        root=Path("/proc")/str(pid);fields=(root/"stat").read_text().rsplit(")",1)[1].split()
                        mem=(root/"smaps_rollup").read_text().splitlines()
                        m={k:int(next(s.split()[1] for s in mem if s.startswith(k+":"))) for k in ("Pss","Rss")}
                        group[pid]=m["Pss"];label="agent" if pid==proc.pid else "child"
                        for k,x in {**m,"cpu_ticks":sum(int(v) for v in fields[11:13]),"fds":len(list((root/"fd").iterdir()))}.items():
                            key=label+"_"+k;usage[key]=max(usage.get(key,0),x)
                    usage["group_pss_kib"]=max(usage.get("group_pss_kib",0),sum(group.values()))
                except (OSError,StopIteration):pass
                time.sleep(.15)
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
        assert proc.returncode==0,name
    d=json.loads((W/"result").read_bytes()); assert d["Samples"]==len(pcm)//2 and d["QueueMax"]<=50
    turns=d["Turns"] or [];assert len(turns)==expect,(name,len(turns),expect)
    for i,t in enumerate(turns):
        assert t["Status"]=="OK" and 0<t["Candidate"]<=t["Confirmed"]<d["Samples"]
        assert hashlib.sha256(pcm[2*t["Start"]:2*t["End"]]).hexdigest()==t["InputSHA"]
        with wave.open(str(out) if i==0 else str(out)+f".{i+1}.wav","rb") as audio:
            assert audio.getnframes()==t["OutputSamples"]==1600 and audio.readframes(1600)==bytes(3200)
    m=d["Mock"];assert m["ASR"]==m["TTS"]==m["LLM"]==expect
    if turns:assert m["Hash"]==turns[-1]["InputSHA"] and m["Samples"]==turns[-1]["End"]-turns[-1]["Start"]
    print(name,len(turns),d["Samples"],flush=True)
    return dict(samples=d["Samples"],turns=turns,queue=d["QueueMax"],requests=m,resources=usage,wall=time.monotonic()-clock)
def main(target):
    lib=build(target)
    inventory={p.name:[u.sha(p),p.stat().st_size] for p in [W/"skat-agent",W/"skat-wake",lib/"libonnxruntime.so",lib/"libsherpa-onnx-c-api.so"]}
    doc=dict(commit=os.environ["GITHUB_SHA"],inventory=inventory)
    if target=="abi":
        header=subprocess.check_output(["readelf","-hlWd",W/"skat-agent"],text=True)
        assert "AArch64" in header and "INTERP" not in header and "(NEEDED)" not in header
        doc["ota"]={}
        for ota in ("14","15"):
            root=ROOT/"work/ota"/("capsule"+ota)/"rootfs"
            for elf in [W/"skat-wake",lib/"libonnxruntime.so",lib/"libsherpa-onnx-c-api.so"]:
                subprocess.run([sys.executable,"scripts/verify_elf_abi.py",elf,root,"--allow-library",lib/"libonnxruntime.so","--allow-library",lib/"libsherpa-onnx-c-api.so"],check=True,stdout=subprocess.DEVNULL)
            q=["qemu-aarch64","-cpu","cortex-a35","-L",root,"-E","LD_LIBRARY_PATH="+str(lib)]
            subprocess.run([*q,W/"skat-agent","--self-test"],check=True)
            pcm=(u.D/"p01.pcm").read_bytes()
            frames=b"".join(b"\x00"+(len(pcm[i:i+640])//2).to_bytes(2,"little")+pcm[i:i+640] for i in range(0,len(pcm),640))
            res=subprocess.run([*q,W/"skat-wake","anywhere","1","0","1","20","0","0"],input=frames,capture_output=True,cwd=Path((u.D/"model-dir").read_text()),check=True,timeout=90)
            assert b"FRAME 46400 44800\n" in res.stdout
            doc["ota"][ota]="PASS"
    else:
        detector=[W/"skat-wake","initial","1","0","1","20","0","0"]
        probe=subprocess.run(detector,input=b"\x00\x40\x01"+bytes(640),capture_output=True,
                             cwd=Path((u.D/"model-dir").read_text()),env=dict(os.environ,LD_LIBRARY_PATH=str(lib)),timeout=30)
        print("framing self-check",probe.returncode,probe.stdout[:90],flush=True)
        if probe.returncode:print("startup diagnostic",probe.stderr[-240:],flush=True)
        assert probe.returncode==0 and probe.stdout.splitlines()==[b"READY 1 1.28.2",b"FRAME 320 0"]
        doc["platform"]=platform_info.observe() if target=="arm" else {"arch":os.uname().machine}
        if target=="arm":assert doc["platform"]["classification"].startswith("NATIVE")
        pcm=(u.D/"p01.pcm").read_bytes();cycle=pcm+bytes(320000-len(pcm))
        doc["negative"]=trial(lib,"mention",cycle,"initial",0)
        doc["positive"]=trial(lib,"lexical",cycle,"anywhere",1)
        clips,lengths=ref.clips.fixture();doc["initial"]=trial(lib,"initial",clips[:lengths[0]*2]+bytes(160000),"initial",1)
        if target=="arm":doc["soak"]=trial(lib,"soak",cycle*60,"anywhere",60)
        doc["clock_ticks"]=os.sysconf("SC_CLK_TCK")
    Path("phase4-"+target+".json").write_text(json.dumps(doc))
if __name__=="__main__":
    if sys.argv[1]=="base":baseline()
    else:main(sys.argv[1])
