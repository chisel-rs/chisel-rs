# One image for every container of the topology (docs/e2e-containers.md): the two chisel
# binaries and the probe, which is the targets and the checks. The base must have a glibc at least
# as new as the one the Rust binary was built against: ubuntu:24.04 is CI's runner; set
# E2E_BASE_IMAGE for a newer host.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
# iproute2: the TUN tests give the client's device its address and routes (crs-33o6), and the
# WAN routers shape their links with tc. iptables and conntrack: the routers' NAT, and forgetting its flows (crs-sh8q).
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables conntrack && rm -rf /var/lib/apt/lists/*
COPY bin/chisel-rs bin/chisel-go bin/probe /usr/local/bin/
CMD ["sleep", "infinity"]
