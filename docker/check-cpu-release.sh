#!/bin/sh
# Scan the final filesystem without importing packages or requiring a GPU.
set -eu
export LC_ALL=C
paths=$(mktemp)
trap 'rm -f "$paths"' EXIT
find "${1:-/}" -xdev \( -ipath '*/site-packages/nvidia' -o -iname 'nvidia[-_]*.dist-info' \
  -o -iname 'cuda[-_]toolkit*.dist-info' -o -ipath '*/usr/local/cuda' -o -ipath '*/usr/local/cuda-[0-9]*' -o -ipath '*/opt/cuda' -o -ipath '*/opt/cuda-[0-9]*' \
  -o -iname 'libcuda*.so*' -o -iname 'libcublas*.so*' -o -iname 'libcudnn*.so*' \
  -o -iname 'libnccl*.so*' -o -iname 'libnvrtc*.so*' -o -iname 'libtorch_cuda*.so*' \
  -o -iname 'libc10_cuda*.so*' -o -iname 'nvcc' \) -print >"$paths"
if [ -s "$paths" ]; then
  head -n 20 "$paths" >&2
  echo "Unexpected NVIDIA/CUDA payload in CPU release image" >&2
  exit 1
fi
