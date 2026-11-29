"""Diagnostic bounded PCM handoff. One producer owns the ring; the consumer owns a single request."""
import hashlib
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time

HEADER=struct.Struct("<QQQI")
SAMPLES=32000


class History:
    def __init__(self):
        self.data=bytearray(2*SAMPLES);self.end=0

    def feed(self,start,pcm):
        if start!=self.end or len(pcm)%2 or len(pcm)>len(self.data):raise ValueError("PCM sequence")
        at=2*(start%SAMPLES);split=min(len(pcm),len(self.data)-at)
        self.data[at:at+split]=pcm[:split]
        self.data[:len(pcm)-split]=pcm[split:]
        self.end+=len(pcm)//2

    def read(self,start,end):
        if not max(0,self.end-SAMPLES)<=start<=end<=self.end:raise ValueError("history expired")
        at=2*(start%SAMPLES);size=(end-start)*2;n=min(size,len(self.data)-at)
        return bytes(self.data[at:at+n]+self.data[:size-n])


def exact(fd,size):
    value=bytearray()
    while len(value)<size:
        b=os.read(fd,min(137,size-len(value)))
        if not b:raise ValueError("short handoff")
        value.extend(b)
    return value


def receive(fd,session,event,start):
    digest=hashlib.sha256();pos=start
    while True:
        s,e,offset,size=HEADER.unpack(exact(fd,HEADER.size))
        if (s,e,offset)!=(session,event,pos) or size>640 or size%2:raise ValueError("stale/out-of-order handoff")
        if size==0:break
        body=exact(fd,size);digest.update(body);pos+=size//2
    return {"first":start,"end":pos,"sha256":digest.hexdigest()}


def transmit(fd,data,deadline):
    view=memoryview(data)
    while view:
        if time.monotonic()>deadline:raise TimeoutError("consumer backpressure")
        try:n=os.write(fd,view[:151]);view=view[n:]
        except BlockingIOError:select.select([],[fd],[],.005)


def transport(pcm,start,confirmed,command_start):
    # Stream actual ordered PCM. Word boundary is known only to the independent scorer.
    import fcntl
    ring=History();session,event=2,1
    for i in range(0,2*confirmed,640):
        ring.feed(i//2,pcm[i:min(i+640,2*confirmed)])
    first=max(0,confirmed-SAMPLES)
    p=subprocess.Popen([sys.executable,__file__,"consumer",str(session),str(event),str(first)],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    fd=p.stdin.fileno();fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,4096);os.set_blocking(fd,False)
    d=time.monotonic()+8;pos=first
    def send(body):
        nonlocal pos
        transmit(fd,HEADER.pack(session,event,pos,len(body))+body,d);pos+=len(body)//2
    try:
        while pos<confirmed:send(ring.read(pos,min(pos+320,confirmed)))
        for byte in range(2*confirmed,len(pcm),640):send(pcm[byte:byte+640])
        send(b"");p.stdin.close()
        p.wait(timeout=8)
        if p.returncode:raise ValueError("consumer failed")
        result=json.loads(p.stdout.read())
    finally:
        if p.poll() is None:p.kill();p.wait()
        if not p.stdin.closed:p.stdin.close()
        p.stdout.close()
    expected=hashlib.sha256(pcm[2*first:]).hexdigest()
    if result!={"first":first,"end":len(pcm)//2,"sha256":expected} or not first<=command_start<=confirmed:
        raise ValueError("incomplete command coverage")
    return dict(**result,command_start=command_start,leading_samples=command_start-first,
                command_samples=len(pcm)//2-command_start,command_sha256=hashlib.sha256(pcm[2*command_start:]).hexdigest(),
                candidate_sample=start,confirmation_sample=confirmed,ring_payload=len(ring.data),
                ring_python_bytes=sys.getsizeof(ring)+sys.getsizeof(ring.__dict__)+sys.getsizeof(ring.data),
                pipe_bytes=4096,session=session,event=event)


def test_stall():
    import fcntl
    r,w=os.pipe()
    try:
        fcntl.fcntl(w,fcntl.F_SETPIPE_SZ,4096);os.set_blocking(w,False)
        try:transmit(w,bytes(8192),time.monotonic()+.07)
        except TimeoutError:return True
        return False
    finally:os.close(w);os.close(r)


if __name__=="__main__" and sys.argv[1]=="consumer":
    print(json.dumps(receive(0,*map(int,sys.argv[2:]))))
