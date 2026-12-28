# Benchmark runtime selection

[Plane handoff](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Plane supplies the catalog ID, model hash, backend and runtime image for
certification. The Jetson TEST channel is ghcr.io/hyperme-sh/llama-runtime:latest.
Use the resolved signed digest for a sustained job. Host has no local catalog
pack or tag lookup. Thor and Dragon Q8B are detected separately and remain
pending physical qualification.
Dragon Q8B uses the Linux ARM64 CPU profile even when Vulkan is detected.
