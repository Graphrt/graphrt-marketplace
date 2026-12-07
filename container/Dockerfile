# The scanner and feeds Lambda functions (one image, two entry points; template.yaml picks with ImageConfig).
#
# The binaries are built by CI (`cargo build --release --features engine --bin scanner --bin feeds`, glibc of
# ubuntu-latest) and copied to container/bin/ before `docker build --platform linux/amd64 --provenance=false`
# (Lambda does not accept an image index with attestations). The base image is pinned by digest and updated by hand.
#
# Debian 13 carries ClamAV 1.4 (an LTS line); older lines stop accepting the current signature databases.
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
 && apt-get install -y --no-install-recommends clamav clamav-freshclam ca-certificates \
 && rm -rf /var/lib/apt/lists/* /var/lib/clamav/* /var/log/clamav/*

COPY bin/scanner /usr/local/bin/scanner
COPY bin/feeds /usr/local/bin/feeds

# Lambda runs the image as an unprivileged user with only /tmp writable.
ENTRYPOINT ["/usr/local/bin/scanner"]
