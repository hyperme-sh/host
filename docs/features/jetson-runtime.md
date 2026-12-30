# Jetson runtime admission

[System design](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

The Jetson publisher builds llama-server and llama-bench from the same pinned
source and labels the image with the cuda-jetson backend. Model weights stay on
the host. The default entry point serves requests. The benchmark tool is
installed at /usr/local/bin/llama-bench.

For official tagged llama-runtime images, Host creates the container without
starting it, inspects the selected image by ID and checks Linux, the host CPU
architecture, the requested backend and the source revision. Signature
verification binds the selected image ID to the publisher before Docker starts
the container. A mismatch removes the unstarted container.

The publisher signs the Linux ARM64 platform manifest digest alongside its
configuration ID. Docker can report either identity for the base image,
depending on its image store. For an image index the publisher records the
selected ARM64 child manifest. Older proofs still require the configuration
ID. Explicit fleet approvals and backend variant checks remain unchanged.

For compatibility with previously signed Jetson releases, a missing backend
label on ARM64 means cuda-jetson only. Other backends require their own label.
The cuda-sm87 alias resolves to cuda-jetson.
Digest-only references to the official repository use the signed release at
the selected revision. Each additional Linux image has its own digest and
configuration ID in the same signed manifest. Plane selects the digest for
the backend. Jetson keeps the latest channel. Native binaries are separate.

Portable images default to UID and GID 65532. For private model files Host
runs the isolated process as the file owner so a root-owned 0600 model
remains readable without broadening host permissions. Docker still drops
all capabilities. AMD devices use the numeric render groups from the host.

Jetson fleet benchmarks allow up to 15 minutes for Docker to fetch and unpack
the CUDA image within the job deadline. Lease pulls and other Docker commands
retain their two-minute limit.

The JetPack 7.2 fleet uses CUDA 13.2. The Jetson build uses the matching
CUDA 13.2.1 development image. NVIDIA rejected the CUDA 13.5 image on both
Orin hosts before llama-server could start. Runtime compatibility checks
remain enabled.

## CPU portability

The Jetson build sets `GGML_NATIVE=OFF` for llama-server and llama-bench.
The ARM64 build runner can support CPU instructions that the lab Jetsons
lack. CUDA compilation still targets SM 87 and 110. A successful image
build does not establish device readiness. Check the automatic fleet
benchmark result and scorecard for each device.
