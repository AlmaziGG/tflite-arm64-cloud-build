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

if __name__=="__main__":unittest.main()
