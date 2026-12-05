"""Negative controls for the public ZIP and the interpretation of actual run evidence."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

import finalize as f
import verification as v


def archive(files):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as z:
        for name,body in files.items():z.writestr(name,body)
    data=stream.getvalue()
    return data,"sha256:"+hashlib.sha256(data).hexdigest()


class PackageTests(unittest.TestCase):
    def test_correct_members(self):
        f.checked_package(*archive(self.package),self.files)

    def test_bad_digest(self):
        data,_=archive(self.package)
        with self.assertRaises(ValueError):f.checked_package(data,"sha256:"+"0"*64,self.files)

    def test_changed_checksum(self):
        with self.assertRaises(ValueError):f.checked_package(*archive(dict(self.package,SHA256SUMS=b"")),self.files)

    def test_changed_claim_rehashed(self):
        modified=dict(self.files)
        summary=json.loads(modified["phase34-summary.json"])
        summary["status"]["MRC01 PRODUCTION READINESS"]="PASS"
        modified["phase34-summary.json"]=f.encode(summary)
        with self.assertRaises(ValueError):
            f.checked_package(*archive({**modified,"SHA256SUMS":f.ref.ref.p.sums(modified)}),self.files)

    def test_private_entry_and_path(self):
        for key in ("x.wav","../note.txt"):
            with self.subTest(key=key),self.assertRaises(ValueError):
                f.checked_package(*archive({**self.package,key:b"private"}),self.files)

    def test_missing_run_is_not_pass(self):
        n=json.loads(self.files["native-measurements.json"])
        d=json.loads(self.files["deployment-manifest.json"])
        reg=json.loads(self.files["regression-results.json"])
        n.update(workloads={},gates={})
        s=v.derive(n,d,d["files"],reg)
        self.assertEqual([s[k] for k in ("functional","real_time","soak","negative")],["NOT TESTED"]*4)

    def test_incomplete_paced_run_is_failure(self):
        n=json.loads(self.files["native-measurements.json"])
        r=n["workloads"]["dense300"];r["reason"]="queue-overflow";r["exit"]=-9;r["finish"]=None
        d=json.loads(self.files["deployment-manifest.json"])
        self.assertEqual(v.derive(n,d,d["files"],json.loads(self.files["regression-results.json"]))["real_time"],"FAIL")

    def test_wrong_loaded_sdk(self):
        n=json.loads(self.files["native-measurements.json"])
        r=n["workloads"]["p01"];r["providers"]["libonnxruntime.so"]="0"*64
        with self.assertRaises(ValueError):v.public_row(r,json.loads(self.files["deployment-manifest.json"])["files"])

    def test_wrong_event_frontier(self):
        a=json.loads(self.files["address-handoff-summary.json"])
        a["live"]["outcome"]["command_start"]+=1
        with self.assertRaises(ValueError):f.verify_live(a["live"],json.loads(self.files["deployment-manifest.json"]))


if __name__=="__main__":
    directory=Path(sys.argv.pop(1))
    PackageTests.files={k:(directory/k).read_bytes() for k in v.FILES}
    PackageTests.package={**PackageTests.files,"SHA256SUMS":(directory/"SHA256SUMS").read_bytes()}
    unittest.main()
