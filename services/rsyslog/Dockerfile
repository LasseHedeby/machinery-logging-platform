FROM debian:13-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends rsyslog rsyslog-gnutls \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/mlp/incoming /var/log/mlp/rsyslog-queue /etc/rsyslog.d /etc/rsyslog/certs

COPY services/rsyslog/rsyslog.conf /etc/rsyslog.conf

# rsyslog receives machine syslog on :514 (udp+tcp) and writes one
# tab-separated line per message to /var/log/mlp/incoming/syslog.log
# (durable disk-assisted queue). Parsing/classification happens in
# the event-router service.
CMD ["rsyslogd", "-n", "-f", "/etc/rsyslog.conf"]
