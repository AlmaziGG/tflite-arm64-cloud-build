import io
import json
import os
import unittest
import zipfile

import compare32 as c
from sherpa32 import keyword

class Comparison(unittest.TestCase):
    def setUp(self):
        self.body=(c.OUT/c.FILE).read_bytes()
        self.doc=json.loads(self.body)

    def archive(self,extra=False):
        buf=io.BytesIO()
        body=json.dumps(self.doc).encode()
        with zipfile.ZipFile(buf,"w") as z:
            z.writestr(c.FILE,body)
            z.writestr("SHA256SUMS",c.p.sums({c.FILE:body}))
            if extra:z.writestr("trace","private")
        return buf.getvalue()

    def verify(self,extra=False):
        data=self.archive(extra)
        c.verify(data,"sha256:"+c.s.sha(data),os.environ["GITHUB_SHA"])

    def test_measured_schema(self):
        self.verify()

    def test_private_member(self):
        with self.assertRaises(ValueError):self.verify(True)

    def test_wrong_runtime(self):
        self.doc["host_runtime"]="0"*64
        with self.assertRaises(ValueError):self.verify()

    def test_private_sample(self):
        self.doc["samples"]["q01"]={}
        with self.assertRaises(ValueError):self.verify()

    def test_no_cross_profile_substitution(self):
        self.doc["samples"]["p01"]["invokes"]+=1
        with self.assertRaises(ValueError):self.verify()

    def test_keyword_form(self):
        self.assertTrue(keyword("Привет, Алиса!"))
        self.assertFalse(keyword("у Алисы"))

    def test_wrong_output_comparison(self):
        self.doc["samples"]["p01"]["output_diffs"]=0
        with self.assertRaises(ValueError):self.verify()

    def test_guest_provenance(self):
        self.doc["samples"]["n01"]["arm_scores"]["14"]="0"*64
        with self.assertRaises(ValueError):self.verify()

    def test_early_rust_event(self):
        self.doc["samples"]["p02"]["original_events"]["70"]=[800]
        with self.assertRaises(ValueError):self.verify()

    def test_no_qemu_after_failed_audit(self):
        guest=self.doc["sherpa"]["guest"]
        guest["audits"]["14"]["c_api"]["exit"]=1
        guest["events"]["14"]={}
        with self.assertRaises(ValueError):self.verify()

    def test_final_only_cannot_be_live_event(self):
        self.doc["sherpa"]["samples"]["n01"]["first_partial"]=160
        with self.assertRaises(ValueError):self.verify()

if __name__=="__main__":unittest.main()
