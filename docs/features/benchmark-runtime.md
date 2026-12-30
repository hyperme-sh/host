# Benchmark runtime selection

[Plane handoff](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

Plane supplies the catalog ID, model hash, backend and runtime image for
certification. The Jetson TEST channel is ghcr.io/hyperme-sh/llama-runtime:latest.
Use the resolved signed digest for a sustained job. Host has no local catalog
pack or tag lookup. Thor and Dragon Q8B are detected separately and remain
pending physical qualification.
Dragon Q8B uses the Linux ARM64 CPU profile even when Vulkan is detected.

## Assignment polling

Plane can restrict a Host to recertification while no assignment is
dispatchable. Host logs this specific response at debug level and waits
for its next poll. It does not mark a heartbeat or certification successful.
Other denials remain errors. On HTTP 502 or HTTP 503 with a one-second
Retry-After (Plane database admission busy), the agent waits one second and
retries the job GET once for the same device. Cancellation stops the wait.
Both responses share one retry. Other 503 responses go back to normal polling.
This retry never repeats workload execution or result submission.
