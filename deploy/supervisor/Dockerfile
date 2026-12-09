# hypermesh-supervisor: one image, three placements.
# HYPERMESH_SUPERVISOR_PLACEMENT=outside | host | renter
# outside — off the network; restarts the local runtime.
# host — enrolls and heartbeats as a supervisor host; refuses lease_start.
# renter — POST /v1/chat/completions on the chat gateway, not the control-plane stub.
# The runtime image is Alpine. The binary is CGO_ENABLED=0.
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/hypermesh-supervisor ./cmd/hypermesh-supervisor

FROM alpine:3.24
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 supervisor \
    && adduser -S -D -H -u 10001 -G supervisor supervisor \
    && mkdir -p /var/lib/hypermesh \
    && chown supervisor:supervisor /var/lib/hypermesh \
    && chmod 0700 /var/lib/hypermesh
COPY --from=build /out/hypermesh-supervisor /usr/local/bin/hypermesh-supervisor
ENV HYPERMESH_SUPERVISOR_PLACEMENT=outside
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/hypermesh-supervisor"]
