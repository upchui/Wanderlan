# The measuring tools of scripts/bench.sh, the same for every commit
# measured: they run in containers that share the network namespace of a
# client, a site or the router of the topology (tests/bench/compose.yml).
ARG DEBIAN_IMAGE=debian:trixie-slim
FROM ${DEBIAN_IMAGE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iperf3 bpftool perl jq iproute2 procps ethtool util-linux \
 && rm -rf /var/lib/apt/lists/*
COPY conn.pl bench-tool /usr/local/bin/
CMD ["sleep", "infinity"]
