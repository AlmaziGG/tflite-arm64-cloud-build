"""External absolute-deadline producer, bounded OS pipe and independent event/telemetry readers."""
import array
import collections
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import termios
import threading
import time

import references
import phase33 as old
from phase33_setup import check

RATE=16000
BLOCK=320
CAP=16000
NS=1_000_000_000
clock=time.monotonic_ns
SKIP=frozenset(("LD_AUDIT","LD_PRELOAD","LD_LIBRARY_PATH","QEMU_LD_PREFIX","QEMU_CPU","PROOT_NO_SECCOMP"))


def clean(lib):
    return dict({k:v for k,v in os.environ.items() if k not in SKIP},LD_LIBRARY_PATH=str(lib))


class InitialStable:
    def __init__(self):
        self.session=0
        self.pending=None
        self.consumed=False
        self.last=-RATE

    def poll(self,session,end,initial,guard=False):
        if session<self.session:return None
        if session!=self.session:
            self.session=session;self.consumed=False;self.pending=None
        if guard:
            if initial:self.consumed=True
            self.pending=None
        elif not initial:self.pending=None
        elif not self.consumed:
            if self.pending is not None and end-self.pending==5*BLOCK:
                self.consumed=True
                if end-self.last>=RATE:
                    self.last=end
                    return self.pending,end
            self.pending=end
        return None


def score(bounds,events):
    used=set();lat=[];delivery=[]
    for a,b in bounds:
        for i,e in enumerate(events):
            if i not in used and a-6400<=e[1]<=b+22400:
                used.add(i);lat.append((e[1]-b)/16)
                delivery.append(e[2]-b/16)
                break
    return dict(tp=len(used),fn=len(bounds)-len(used),fp=len(events)-len(used),
                pcm_ms=old.stats(lat),consumer_ms=old.stats(delivery))


def meminfo():
    return int(next(s.split()[1] for s in Path("/proc/meminfo").read_text().splitlines() if s.startswith("MemAvailable:")))


def per_process(pid):
    m=old.snapshot(pid)
    if not m:return None
    try:
        proc=Path("/proc")/str(pid)
        fields=(proc/"stat").read_text().rsplit(")",1)[1].split()
        m["minor_faults"]=int(fields[7]);m["major_faults"]=int(fields[9])
        m["swap_kib"]=int(next(x.split()[1] for x in (proc/"status").read_text().splitlines() if x.startswith("VmSwap:")))
    except (OSError,IndexError,StopIteration):return None
    return m


def providers(pid,lib,expected):
    maps=(Path("/proc")/str(pid)/"maps").read_text().splitlines()
    sources={Path(s.split(None,5)[5]).resolve() for s in maps if len(s.split(None,5))==6 and s.split(None,5)[5].startswith("/")}
    result={}
    for name in ("libonnxruntime.so","libsherpa-onnx-c-api.so"):
        supplied=(lib/name).resolve(strict=True)
        matches=[p for p in sources if p.name.startswith(name)]
        check(matches==[supplied] and old.setup.sha(supplied)==expected[name][0],"loaded provider mismatch")
        result[name]=expected[name][0]
    result["loader"]=[p.name for p in sources if p.name.startswith("ld-linux") or p.name.startswith("ld-2.")]
    check(len(result["loader"])==1,"ambiguous ELF loader")
    return result


def queue_state(due,sent,ack):
    check(0<=ack<=sent<=due,"invalid PCM frontiers")
    return due-ack


def run(lib,model,exe,pcm,bounds,repeats=1,paced=False,slow=0,guard=0,roll=20,endpoint=1,
        cap=None,expected=None,keep_events=False,split=False,listener=None):
    view=memoryview(pcm)
    total=len(view)//2*repeats
    check(len(view)>0 and len(view)%2==0 and total<=RATE*4000,"PCM extent")
    intervals=[(a+i*len(view)//2,b+i*len(view)//2) for i in range(repeats) for a,b in bounds]
    cmd=[str(exe),"A","1","0",str(endpoint),str(roll),str(guard),str(slow)]
    cpu=min(os.sched_getaffinity(0))
    cmd=["taskset","-c",str(cpu),*cmd]
    if cap:
        cmd=[sys.executable,"-c","import os,signal,sys;os.kill(os.getpid(),signal.SIGSTOP);os.execvp(sys.argv[1],sys.argv[1:])",*cmd]
    started=clock();available=meminfo()
    proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        cwd=model,env=clean(lib),bufsize=-1,start_new_session=True)
    fd=proc.stdin.fileno()
    pipe_size=fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,4096)
    os.set_blocking(fd,False)
    numeric={k:array.array("d") for k in ("decode","decode_cpu","block","arrival","queue","dequeue","pipe","delivery")}
    ready=threading.Event();errors=[];policy=InitialStable();found=[[] for _ in range(4)];snap=[]
    state=dict(ack=0,blocks=0,epoch=None,initial=None,finish=None,read=0,terminal=0,last_poll=0)
    last_window=collections.deque(maxlen=250);early_window=[]
    stop=threading.Event()
    def diag():
        for line in proc.stderr:
            tag,*v=line.split()
            if tag==b"T":state["epoch"]=int(v[0])
            elif tag==b"I":
                state["initial"]=list(map(float,v))
                if state["epoch"] is None:state["epoch"]=clock()
                ready.set()
            elif tag==b"R":
                end=int(v[0]);check(state["read"]<end and end-state["read"]<=BLOCK,"read sequence")
                state["read"]=end
                if paced:numeric["dequeue"].append(float(v[1])-end/16)
            elif tag==b"P":
                session,end,initial,_=map(int,v)
                check(end>state["last_poll"],"partial clock");state["last_poll"]=end
                event=policy.poll(session,end,initial,end<=guard)
                if event:found[3].append([*event,(clock()-state["epoch"])/1e6])
            elif tag==b"D":
                ms,cpu_ms=map(float,v);numeric["decode"].append(ms);numeric["decode_cpu"].append(cpu_ms)
            elif tag==b"B":
                state["blocks"]+=1;state["ack"]=min(total,state["blocks"]*BLOCK)
                numeric["block"].append(float(v[0]))
            elif tag==b"Z":state["finish"]=list(map(float,v))
    def events():
        next_id=1
        for line in proc.stdout:
            tag,i,p,c,e,arrival,emitted,first,h=line.split()
            check(tag==b"E" and int(i)==next_id and 0<=int(p)<3,"event order")
            next_id+=1
            t=clock();epoch=state["epoch"]
            check(epoch is not None,"event before READY")
            rec=(t-epoch)/1e6
            found[int(p)].append([int(c),int(e),rec])
            if listener is not None and int(p)==1:
                listener.event(int(i),int(c),int(e))
            if exe.name=="observed":numeric["delivery"].append(rec-float(emitted))
    def monitor():
        while not stop.is_set():
            m=per_process(proc.pid)
            if m:snap.append([(clock()-started)/NS,m])
            stop.wait(.12 if (clock()-started)/NS<3 else (15 if total>RATE*300 else 1))
    def protect(fn):
        try:fn()
        except Exception as err:errors.append(type(err).__name__+": "+str(err));ready.set()
    readers=[threading.Thread(target=protect,args=(fn,),daemon=True) for fn in (diag,events,monitor)]
    for t in readers:t.start()
    written=blocked=high=pipe_peak=0
    why="complete";loaded=None;epoch=None;produced=0;offset=0
    try:
        if cap:cap.attach(proc)
        deadline=time.monotonic()+30
        while not ready.wait(.05) and proc.poll() is None and time.monotonic()<deadline:pass
        if not state["initial"]:why="startup-failure"
        if state["initial"]:
            epoch=state["epoch"]
            if expected:loaded=providers(proc.pid,lib,expected)
            # Hash provider files before starting a paced workload; producer time zero is explicit.
            origin=clock()
            delta=(origin-epoch)/1e6
            while written<total*2 and not errors:
                if clock()-origin>(40*NS+total*(3 if paced else 6)*NS//RATE):
                    why="watchdog";break
                end=min(total,(written//(BLOCK*2)+1)*BLOCK)
                target=origin+end*NS//RATE if paced else origin
                now=clock()
                if now<target:
                    time.sleep((target-now)/NS);now=clock()
                due=min(total,(now-origin)*RATE//NS) if paced else end
                due=max(end,due)
                if paced:
                    lag=queue_state(due,written//2,state["ack"])
                    high=max(high,lag)
                    if lag>CAP:why="queue-overflow";break
                nbytes=min(end*2-written,len(view)-offset)
                if split:nbytes=min(nbytes,158)
                try:
                    size=os.write(fd,view[offset:offset+nbytes])
                except BlockingIOError:
                    blocked+=1;select.select([],[fd],[],.005);continue
                except BrokenPipeError:
                    why="child-exit";break
                if listener is not None:
                    listener.feed(written//2,view[offset:offset+size])
                written+=size;offset=(offset+size)%len(view)
                if written==end*2:
                    produced=end
                    if paced:
                        arrival=(clock()-target)/1e6;numeric["arrival"].append(arrival)
                        numeric["queue"].append(lag/16);last_window.append(lag/16)
                        if len(early_window)<250:early_window.append(lag/16)
                        buf=array.array("i",[0]);fcntl.ioctl(fd,termios.FIONREAD,buf,True)
                        pipe_peak=max(pipe_peak,buf[0])
            if listener is not None:listener.eof()
            proc.stdin.close()
            if why=="complete" and not errors:proc.wait(timeout=30)
        if errors:raise RuntimeError(errors[0])
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=10)
        stop.set()
        for t in readers:t.join(timeout=3)
        for pipe in (proc.stdin,proc.stdout,proc.stderr):pipe.close()
    check(not errors and all(not t.is_alive() for t in readers),"telemetry drain "+str(errors[:1]))
    finish=state["finish"];exitcode=proc.returncode
    if why=="complete" and (exitcode or not finish):why="child-exit"
    if why=="complete":
        check(written==2*total and int(finish[0])==int(finish[1])==total and state["blocks"]==math.ceil(total/BLOCK),"PCM accounting")
    offset_ms=delta if epoch is not None else 0
    for group in found:
        for e in group:e[2]-=offset_ms
    summary=[score(intervals,group) for group in found]
    if not paced:
        for policy_result in summary:policy_result["consumer_ms"]=None
    if paced and numeric["dequeue"]:
        numeric["dequeue"]=array.array("d",(v-offset_ms for v in numeric["dequeue"]))
    wall=(clock()-started)/NS
    return dict(reason=why,exit=exitcode,planned=total,written=written//2,completed=state["ack"],read=state["read"],
                fed=int(finish[1]) if finish else None,remaining=total-state["ack"],blocked=blocked,queue_peak_samples=high,
                pipe_cap_bytes=pipe_size,pipe_peak_bytes=pipe_peak,first5s_queue_ms=old.stats(early_window),
                last5s_queue_ms=old.stats(last_window),paced=paced,fixture_sha=hashlib.sha256(view).hexdigest(),repeat=repeats,
                snapshots=snap,init=state["initial"],finish=finish,wall_s=wall,mem_before_kib=available,mem_after_kib=meminfo(),
                affinity=cpu,providers=loaded,metrics={k:old.stats(v) for k,v in numeric.items()},policies=summary,
                events=found if keep_events else None,exit_after_ready=epoch is not None)
