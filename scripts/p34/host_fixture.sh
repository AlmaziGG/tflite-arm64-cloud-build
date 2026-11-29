#!/usr/bin/env bash
set -Eeuo pipefail
# Only the original FEATURES_ONLY binary is needed by HostTests in Phase 3.
mkdir -p work/p3/rust
curl -fsSL --retry 3 https://codeload.github.com/akash-kamat/microwakeword-rs/tar.gz/cf7006dccd3db4e04b85ff87cf38e15ab3ea329e -o work/p3/rust.tgz
echo '317932eb28a977e5c336063bf1c157b8c7c20de2910f15dd86fc78b928cb42fb  work/p3/rust.tgz' | sha256sum -c -
tar -xzf work/p3/rust.tgz --strip-components=1 -C work/p3/rust
v=work/p3/rust/native/vendor
src="$v/tensorflow/lite/experimental/microfrontend/lib"
units=(kiss_fft_int16 fft fft_util filterbank filterbank_util frontend frontend_util log_lut log_scale log_scale_util noise_reduction noise_reduction_util pcan_gain_control pcan_gain_control_util window window_util)
sources=(work/p3/rust/native/frontend_bridge.cc "$v/kissfft/kiss_fft.cc" "$v/kissfft/tools/kiss_fftr.cc")
for u in "${units[@]}"; do sources+=("$src/$u.cc"); done
g++ -O2 -std=c++17 -DFIXED_POINT=16 -I"$v" -I"$v/kissfft" -DFEATURES_ONLY scripts/phase3-runner.cc "${sources[@]}" -o work/p3/host
