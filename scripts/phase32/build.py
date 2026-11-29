"""Build isolated reference executables from the verified phase3 source archive."""
import os
import re
import shutil
import subprocess
from pathlib import Path
from hashlib import sha256

D = Path("work/p32").resolve()
R = Path("work/p3/rust").resolve()
HOST = "25465edb5cd7aadd00249d4d28f1d922ce5cc90195ad4403458111dd63493bae"

def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("upstream source anchor changed")
    return text.replace(old, new)

def main():
    D.mkdir(parents=True, exist_ok=True)
    library = R/"runtime/linux-x86_64/libtensorflowlite_c-2.17.1.so"
    assert sha256(library.read_bytes()).hexdigest() == HOST
    (D/"libtensorflowlite_c.so").symlink_to(library)
    vendor = R/"native/vendor"
    units = re.findall(r'"([\w]+\.cc)",', (R/"build.rs").read_text())
    assert len(units) == 16
    sources = [R/"native/frontend_bridge.cc", vendor/"kissfft/kiss_fft.cc", vendor/"kissfft/tools/kiss_fftr.cc",
               *(vendor/"tensorflow/lite/experimental/microfrontend/lib"/u for u in units)]
    common = ["-O2","-Iwork/include", "-L"+str(D), "-Wl,-rpath,"+str(D)]
    subprocess.run(["g++",*common,"-std=c++17","-ffp-contract=off","-DFIXED_POINT=16","-I"+str(vendor),
                    "-I"+str(vendor/"kissfft"),"scripts/phase3-runner.cc",*sources,"-ltensorflowlite_c","-o",D/"skat"],check=True)
    subprocess.run(["gcc",*common,"scripts/phase3-replay.c","-ltensorflowlite_c","-o",D/"replay"],check=True)
    crate = D/"crate"
    shutil.copytree(R,crate)
    shutil.copyfile("scripts/phase32/probe.rs", crate/"examples/probe.rs")
    source = crate/"src/detector.rs"
    original = source.read_text()
    trace = once(original,"self.feature_rows.push(features);",
                 'eprintln!("row {:?}", features);\n        self.feature_rows.push(features);')
    trace = once(trace,"            }\n        }\n        self.feature_rows.clear();",
                 '            }\n            eprintln!("batch {:?}", destination);\n        }\n        self.feature_rows.clear();')
    trace = once(trace,"self.probabilities.push_back(probability);",
                 'eprintln!("score {}", probability * 256.0);\n        self.probabilities.push_back(probability);')
    trace = once(trace,"        Ok(\n            passes_cutoff", '        eprintln!("window {}", probability);\n        Ok(\n            passes_cutoff')
    fixed = once(trace,"*target = quantized as u8;", "*target = (((i32::from(feature)*256+333)/666-128).min(127) as i8) as u8;")
    for name, code in [("original", original),("observed",trace),("integer",fixed)]:
        source.write_text(code)
        subprocess.run(["cargo","+1.90.0","build","--locked","--release","--example","probe","--no-default-features"],
                       cwd=crate,env=dict(os.environ,CXXFLAGS="-ffp-contract=off"),check=True)
        shutil.copyfile(crate/"target/release/examples/probe",D/name)
        (D/name).chmod(0o700)

if __name__ == "__main__":
    main()
