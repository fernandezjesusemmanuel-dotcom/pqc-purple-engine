# Deliberately "classical" lab target: RSA-2048, no hybrid PQC, a few weak-ish options
# so the scanner has real findings to report. NEVER expose this container publicly.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends nginx openssh-server openssl \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/nginx/certs /run/sshd && ssh-keygen -A \
    && openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
       -keyout /etc/nginx/certs/server.key -out /etc/nginx/certs/server.crt -subj "/CN=target"
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY sshd_lab.conf /etc/ssh/sshd_config.d/lab.conf
RUN rm -f /etc/nginx/sites-enabled/default
EXPOSE 22 443
CMD ["sh", "-c", "/usr/sbin/sshd && exec nginx -g 'daemon off;'"]
