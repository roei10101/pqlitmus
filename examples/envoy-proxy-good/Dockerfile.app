# The application behind the proxy: a TLS server that was migrated to accept
# only the hybrid post-quantum group (OpenSSL 3.5 from Ubuntu 26.04), so it
# answers a request only when the proxy offers X25519MLKEM768 upstream.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /app \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /app/key.pem -out /app/cert.pem -subj /CN=app -days 3650 \
 && chmod 0444 /app/key.pem
USER nobody
EXPOSE 9443
# -www answers every request with 200 and a status page.
ENTRYPOINT ["openssl", "s_server", "-accept", "9443", "-cert", "/app/cert.pem", \
            "-key", "/app/key.pem", "-tls1_3", "-groups", "X25519MLKEM768", "-www"]
