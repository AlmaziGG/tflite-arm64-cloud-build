"""Live handoff transport on actual extended stdout and PCM pipes with bounded buffering."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import fcntl

import references
import phase33 as old
import phase33_setup as u
import handoff
import stream


class Bridge:
    def __init__(self,guard,session):
        self.guard=guard
        self.session=session
        self.ring=handoff.History()
        self.lock=threading.Lock()
        self.consumer=None
        self.pending=None
        self.meta=None
        self.pos=0;self.final=False
        self.stage="IDLE"
        self.transitions=["IDLE"]
        self.stage_to("DETECTING")

    def stage_to(self,name):
        self.stage=name;self.transitions.append(name)

    def event(self,ident,candidate,confirmed):
        with self.lock:
            if self.final or candidate<=self.guard or self.pending or self.consumer:
                raise ValueError("stale or duplicate handoff")
            self.pending=(ident,candidate,confirmed,time.monotonic_ns())
            self.activate()

    def send(self,body):
        handoff.transmit(self.consumer.stdin.fileno(),handoff.HEADER.pack(self.session,self.meta["id"],self.pos,len(body))+body,time.monotonic()+.25)
        self.pos+=len(body)//2

    def activate(self):
        if self.pending is None or self.ring.end<self.pending[2]:return
        ident,candidate,confirmed,received=self.pending;self.pending=None
        self.pos=max(0,self.ring.end-handoff.SAMPLES)
        self.meta=dict(id=ident,candidate=candidate,confirmed=confirmed,first=self.pos,
                       producer_at_event=self.ring.end,before_eof=not self.final)
        self.consumer=subprocess.Popen([sys.executable,handoff.__file__,"consumer",str(self.session),str(ident),str(self.pos)],
                                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        fd=self.consumer.stdin.fileno();fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,4096);os.set_blocking(fd,False)
        self.stage_to("HANDOFF")
        while self.pos<self.ring.end:self.send(self.ring.read(self.pos,min(self.pos+320,self.ring.end)))
        self.meta["consumer_start_dispatch_ms"]=(time.monotonic_ns()-received)/1e6

    def feed(self,start,body):
        with self.lock:
            if self.final:raise ValueError("feed after EOF")
            self.ring.feed(start,body)
            if self.stage=="DETECTING" and start<self.guard:self.stage_to("GUARDED")
            if self.stage=="GUARDED" and start>=self.guard:self.stage_to("REARM");self.stage_to("DETECTING")
            if self.consumer:self.send(body)
            else:self.activate()

    def eof(self):
        with self.lock:
            self.final=True
            if self.consumer:
                self.send(b"");self.consumer.stdin.close()

    def close(self):
        if self.consumer and self.consumer.poll() is None:self.consumer.kill();self.consumer.wait()
        if self.consumer:
            self.consumer.stdin.close();self.consumer.stdout.close()

    def verify(self,pcm,command_start):
        if self.consumer is None:return {"result":"NO LIVE EVENT","states":self.transitions}
        self.consumer.wait(timeout=5)
        u.check(self.consumer.returncode==0,"consumer exit")
        receipt=json.loads(self.consumer.stdout.read())
        first=self.meta["first"];end=len(pcm)//2
        u.check(receipt["first"]==first and receipt["end"]==self.pos==end and
                receipt["sha256"]==hashlib.sha256(pcm[2*first:]).hexdigest(),"consumer byte coverage")
        u.check(first<=command_start<=self.meta["confirmed"]<end and self.meta["before_eof"],"command start coverage")
        self.stage_to("REARM")
        return dict(result="PASS",states=self.transitions,**self.meta,session=self.session,received=end-first,final_sample=end,
                    pcm_sha256=receipt["sha256"],command_start=command_start,extra_leading_samples=command_start-first,
                    command_samples=end-command_start,command_sha256=hashlib.sha256(pcm[2*command_start:]).hexdigest(),
                    ring_payload=len(self.ring.data),ring_object_bytes=sys.getsizeof(self.ring.data)+sys.getsizeof(self.ring)+sys.getsizeof(self.ring.__dict__))


def main():
    lib=u.D/u.guest.SDK/"lib";model=Path((u.D/"model-dir").read_text())
    inv=json.loads(Path("work/p34/deployment.json").read_bytes())
    # The original 3.3 runner here is bitwise identical, the instrumented ELF also
    # has an independently established strict audit before use.
    u.check(inv["identical"],"historical runtime hash")
    w,lb=old.layout("p01")
    offset=(len(w)+64000)//2
    start=offset+lb[0][1]
    pcm=w+bytes(64000)+w+bytes(range(128))*250+bytes(32000)
    active=Bridge(guard=offset,session=1)
    try:
        row=stream.run(lib,model,u.D/"continuous",pcm,[[offset+a,offset+b] for a,b in lb],paced=True,
                       guard=offset,expected=inv["files"],keep_events=True,split=True,listener=active)
        output=active.verify(pcm,start)
    finally:active.close()
    result=dict(commit=os.environ["GITHUB_SHA"],binary=inv["files"]["continuous"][0],fixture=hashlib.sha256(pcm).hexdigest(),
                sample_count=len(pcm)//2,runner_exit=row["exit"],events=row["events"][:3],outcome=output,
                stall_fail_closed=handoff.test_stall(),guard_end=offset,transport_only=True)
    Path("live-handoff.json").write_text(json.dumps(result,sort_keys=True))
    u.check(output["result"]=="PASS" and row["exit"]==0 and result["stall_fail_closed"],"live transfer gate")


if __name__=="__main__":main()
