"""Tests on measured results plus negative tests of the public verifier."""
import copy
import io
import json
import os
import select
import subprocess
from pathlib import Path
import sys
import unittest
import zipfile

import phase33 as run
import phase33_evidence as ev
import phase33_setup as u

class Logic(unittest.TestCase):
    def test_observation_counts(self):
        self.assertIsNone(run.stats([])["p50"])
        self.assertIsNone(run.stats(range(19))["p95"])
        self.assertEqual(run.stats(range(20))["p95"],18)
        self.assertIsNone(run.stats(range(99))["p99"])
        self.assertEqual(run.stats(range(100))["p99"],98)
    def test_unsafe_member(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:z.writestr("../leak","")
        data=buf.getvalue()
        with self.assertRaises(ValueError):ev.archive(data,"sha256:"+u.s.sha(data),{"short.json"})
    def test_wrong_zip_digest(self):
        with self.assertRaises(ValueError):ev.archive(b"test","sha256:"+"0"*64,set())
    def test_checksums(self):
        with self.assertRaises(ValueError):u.s.pinned(b"foreign",u.VAD)
    def test_separate_occurrences(self):
        self.assertEqual(run.speech31.match([[8000,16000]],[16000,17600]),([0],0,1))

class Measured(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads(Path(job+".json").read_bytes())
    def test_reference(self):
        for d in self.doc["runs"].values():self.assertEqual(d["baseline"],dict(p01=44800,p02=33600,n01=None,n02=None,n03=None))
    def test_private_report_refused(self):
        bad=copy.deepcopy(self.doc)
        next(iter(bad["runs"].values()))["measurements"][0]["transcript"]="private"
        with self.assertRaises(ValueError):ev.validate(job,bad,bad["commit"])
    def test_wrong_sample_count(self):
        bad=copy.deepcopy(self.doc)
        row=next(r for r in next(iter(bad["runs"].values()))["measurements"] if r["exit"]==0)
        row["samples"]+=10
        with self.assertRaises(ValueError):ev.validate(job,bad,bad["commit"])
    def test_no_eof_as_live(self):
        for g in self.doc["runs"].values():
            for r in g["measurements"]:
                for policy,candidate,accepted,ingest,emitted in r["first_events"]:
                    self.assertLessEqual(candidate,accepted)
                    self.assertEqual(accepted%320,0)
                    self.assertGreaterEqual(emitted,ingest)
    def test_guards(self):
        for g in self.doc["runs"].values():
            for r in g["measurements"]:
                if r["guard"]:self.assertTrue(all(p["events"]==0 for p in r["policy"]))
                if r["case"]=="idle" and r["mode"]=="B":self.assertEqual(r["decode"]["n"],0)

class LivePipe(unittest.TestCase):
    def test_partial_writes_deliver_before_eof_and_restart(self):
        model=Path((u.D/"model-dir").read_text())
        command=[u.D/"continuous","A","1","0","1","20","0","0"]
        env=dict(os.environ,LD_LIBRARY_PATH=str(u.D/u.stt.SDK/"lib"))
        pcm=(u.D/"p01.pcm").read_bytes()
        def spawn():
            return subprocess.Popen(command,cwd=model,env=env,stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        with spawn() as proc:
            try:
                for offset in range(0,len(pcm),157):
                    proc.stdin.write(pcm[offset:offset+157])
                self.assertTrue(select.select([proc.stdout],[],[],15)[0],"event delayed until EOF")
                first=proc.stdout.readline().split()
                self.assertEqual(first[:3],[b"E",b"1",b"0"])
                proc.terminate()
                self.assertEqual(proc.wait(timeout=10),-15)
            finally:
                if proc.poll() is None:proc.kill()
        with spawn() as restarted:
            out,_=restarted.communicate(pcm,timeout=20)
            self.assertEqual(restarted.returncode,0)
            self.assertEqual(out.splitlines()[0].split()[:5],first[:5])

if __name__=="__main__":
    job=sys.argv.pop()
    if job=="baseline":
        doc=json.loads((u.ref.OUT/u.ref.FILE).read_bytes())
        expected=dict(p01=44800,p02=33600,n01=None,n02=None,n03=None)
        stt=doc["sherpa"]
        assert {k:v["first_partial"] for k,v in stt["samples"].items()}==expected
        for n in ("14","15"):
            data=stt["guest"]["events"][n]
            assert all(r["exit"]==0 for r in data.values())
            assert {k:v["first"] for k,v in data.items()}==expected
        unittest.main(defaultTest="Logic")
    elif job=="logic":unittest.main(defaultTest="Logic")
    else:unittest.main(defaultTest=["Logic","Measured"]+(["LivePipe"] if job=="short" else []))
