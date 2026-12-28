#!/usr/bin/env bash
# Build self-contained Metal tools from the same verified revision as Linux.
set -euo pipefail
[[ "$(uname -sm)" == "Darwin arm64" ]]
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out"
git clone --depth 1 --branch "$(cat "$here/LLAMA_CPP_REF")" https://github.com/ggml-org/llama.cpp.git "$work/src"
[[ "$(git -C "$work/src" rev-parse HEAD)" == "$(cat "$here/LLAMA_CPP_COMMIT")" ]]
cmake -S "$work/src" -B "$work/build" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF \
  -DGGML_METAL=ON -DGGML_METAL_EMBED_LIBRARY=ON -DLLAMA_OPENSSL=OFF \
  -DLLAMA_BUILD_TESTS=OFF -DLLAMA_USE_PREBUILT_UI=OFF
cmake --build "$work/build" --parallel 3 --target llama-bench llama-server
for tool in llama-bench llama-server; do
  binary="$out/$tool-darwin-arm64"
  install -m 755 "$work/build/bin/$tool" "$binary"
  [[ "$(lipo -archs "$binary")" == arm64 ]]
  codesign --force --sign - "$binary"
  codesign --verify --strict "$binary"
  "$binary" --help >/dev/null
done
