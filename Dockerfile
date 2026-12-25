# Runs the check in a small container with the right tools (OpenSSL 3.5, GNU date, nslookup), on any computer with Docker.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates coreutils curl openssl bind9-dnsutils \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 esc
COPY esc_check.sh /usr/local/bin/esc_check.sh
USER esc
ENTRYPOINT ["bash", "/usr/local/bin/esc_check.sh"]
