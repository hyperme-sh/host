# syntax=docker/dockerfile:1
ARG BACKEND=llama-cpp-cpu
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS llama-cpp-cpu
FROM llama-cpp-cpu AS llama-cpp-vulkan
RUN apt-get update && apt-get install -y --no-install-recommends libvulkan-dev glslc spirv-headers mesa-vulkan-drivers && rm -rf /var/lib/apt/lists/*
FROM rocm/dev-ubuntu-24.04:7.2.4-complete@sha256:92f309c51b52cef8762867848f1529dee821624f23cd5df38455e819538f762f AS hip-rocm
ENV PATH="/opt/rocm/bin:${PATH}"
FROM ${BACKEND} AS build
ARG BACKEND
ARG LLAMA_CPP_REF
ARG LLAMA_CPP_COMMIT
LABEL sh.hyperme.runtime.backend="${BACKEND}"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential ca-certificates cmake git ninja-build python3 && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$BACKEND" in \
        llama-cpp-cpu) set -- -DGGML_CPU_ARM_ARCH=armv8-a ;; \
        llama-cpp-vulkan) set -- -DGGML_VULKAN=ON ;; \
        hip-rocm) set -- -DGGML_HIP=ON -DAMDGPU_TARGETS=gfx1151 -DCMAKE_C_COMPILER=/opt/rocm/llvm/bin/clang -DCMAKE_CXX_COMPILER=/opt/rocm/llvm/bin/clang++ ;; \
        *) exit 1 ;; \
    esac; \
    git clone --depth 1 --branch "$LLAMA_CPP_REF" https://github.com/ggml-org/llama.cpp.git /src; \
    test "$(git -C /src rev-parse HEAD)" = "$LLAMA_CPP_COMMIT"; \
    cmake -G Ninja -S /src -B /build -DGGML_NATIVE=OFF -DCMAKE_BUILD_TYPE=Release \
      -DLLAMA_BUILD_TESTS=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_USE_PREBUILT_UI=OFF "$@"; \
    cmake --build /build --parallel 2 --target llama-server llama-bench; \
    install /build/bin/llama-server /build/bin/llama-bench /usr/local/bin/; \
    cp -a /build/bin/lib*.so* /usr/local/lib/; ldconfig; \
    rm -rf /src /build; \
    llama-server --version; llama-bench --help >/dev/null
# Host mounts a root-owned 0600 GGUF read-only. The workload drops all
# capabilities and uses no-new-privileges and a read-only root filesystem.
ENTRYPOINT ["llama-server"]
