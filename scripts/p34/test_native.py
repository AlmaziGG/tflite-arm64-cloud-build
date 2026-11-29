import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

import benchmark
import budget
import handoff
import platform_info
import references
import stream


class Contract(unittest.TestCase):
    def test_platform(self):
        args=["aarch64","ARM64","github-hosted",183,183,False,"0x41","0xd49"]
        self.assertEqual(platform_info.classify(*args),"NATIVE ARM64")
        args[-1]="0xd04";self.assertEqual(platform_info.classify(*args),"NATIVE CORTEX-A35")
        args[5]=True;self.assertEqual(platform_info.classify(*args),"EMULATED")
        args[5]=False;args[4]=62;self.assertEqual(platform_info.classify(*args),"UNCONFIRMED")

    def test_pins_and_provider(self):
        with self.assertRaises(ValueError):references.evidence.u.s.pinned(b"unrelated","0"*64)
        with tempfile.TemporaryDirectory() as directory:
            lib=Path(directory)
            (lib/"libonnxruntime.so").write_bytes(b"unexpected provider")
            with self.assertRaisesRegex(ValueError,"loaded provider mismatch"):
                stream.providers(os.getpid(),lib,{"libonnxruntime.so":["0"*64]})

    def test_queue(self):
        self.assertEqual(stream.queue_state(320,320,0),320)
        self.assertGreater(stream.queue_state(16001,8000,0),stream.CAP)
        with self.assertRaises(ValueError):stream.queue_state(320,0,320)

    def test_rollback(self):
        p=stream.InitialStable()
        self.assertIsNone(p.poll(1,1600,1));self.assertIsNone(p.poll(1,3200,0))
        self.assertIsNone(p.poll(1,4800,1));self.assertEqual(p.poll(1,6400,1),(4800,6400))
        self.assertIsNone(p.poll(1,8000,1))

    def test_guard_rearm_and_stale(self):
        p=stream.InitialStable()
        self.assertIsNone(p.poll(1,1600,1,True));self.assertIsNone(p.poll(1,3200,1))
        self.assertIsNone(p.poll(2,19200,1));self.assertIsNone(p.poll(1,20800,1))
        self.assertEqual(p.poll(2,20800,1),(19200,20800))
        self.assertIsNone(p.poll(3,22400,1));self.assertIsNone(p.poll(3,24000,1))

    def test_timing(self):
        a=stream.clock();time.sleep(.003);self.assertGreater(stream.clock(),a)
        row=stream.score([[8000,16000]],[[16000,17600,1200.]])
        self.assertEqual((row["tp"],row["pcm_ms"]["p50"],row["consumer_ms"]["p50"]),(1,100,200))

    def test_ring_wrap(self):
        ring=handoff.History();data=bytes(range(256))*300
        for i in range(0,len(data),640):ring.feed(i//2,data[i:i+640])
        self.assertEqual(ring.read(ring.end-32000,ring.end),data[-64000:])
        with self.assertRaises(ValueError):ring.read(0,1)
        with self.assertRaises(ValueError):ring.feed(0,b"x")

    def test_split_real_pipe(self):
        data=bytes(range(254))*440
        r=handoff.transport(data,34560,36160,32000)
        self.assertEqual(r["command_sha256"],hashlib.sha256(data[64000:]).hexdigest())
        self.assertLessEqual(r["first"],32000)
        self.assertTrue(handoff.test_stall())

    def test_stale_and_truncation(self):
        for payload in (handoff.HEADER.pack(1,1,0,0),handoff.HEADER.pack(2,1,0,2)+b"x"):
            p=subprocess.run([sys.executable,handoff.__file__,"consumer","2","1","0"],input=payload,capture_output=True,timeout=4)
            self.assertNotEqual(p.returncode,0)
        p=subprocess.run([sys.executable,handoff.__file__,"consumer","2","1","0"],input=handoff.HEADER.pack(2,1,0,0),capture_output=True,timeout=4)
        self.assertEqual(p.returncode,0)

    def test_budget_and_exposure(self):
        self.assertEqual(budget.budget(256,150,20,100)["margin_mib"],-8.400000000000006)
        with self.assertRaises(ValueError):budget.budget(128,150,0,90)
        with self.assertRaises(ValueError):budget.bound(0)
        self.assertAlmostEqual(budget.bound(.5),5.9914645471)
        with self.assertRaises(ValueError):budget.Limit(8)

    def test_artifact_members(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:z.writestr("../x",b"x")
        data=buf.getvalue();digest="sha256:"+hashlib.sha256(data).hexdigest()
        for h in (digest,"sha256:"+"0"*64):
            with self.assertRaises(ValueError):references.evidence.archive(data,h,{"native.json"})

    def test_screen_requires_full_pcm(self):
        p=dict(fn=0,fp=0);d=dict(reason="complete",exit=0,planned=320,fed=320,completed=320,queue_peak_samples=0,
                                   paced=False,policies=[p,p],metrics={"queue":{}})
        self.assertTrue(benchmark.screen(d))
        for k,v in (("exit",9),("reason","startup-failure"),("completed",100),("queue_peak_samples",16001)):
            self.assertFalse(benchmark.screen(dict(d,**{k:v})))

    def test_duration_and_labels(self):
        data,labels=benchmark.periodic(bytes(640),[[1,90]],1)
        self.assertEqual(len(data),32000);self.assertEqual(labels[-1],[15681,15770])


if __name__=="__main__":unittest.main()
