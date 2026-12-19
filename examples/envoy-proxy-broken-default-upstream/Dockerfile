# BROKEN: Envoy 1.40 (BoringSSL) as a TLS-terminating reverse proxy in front of the
# application, official envoyproxy/envoy image.
FROM mirror.gcr.io/envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb
RUN mkdir -p /etc/envoy/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/envoy/tls/key.pem -out /etc/envoy/tls/cert.pem \
      -subj /CN=envoy-example -days 3650 \
 && chmod 0444 /etc/envoy/tls/key.pem
COPY envoy.yaml /etc/envoy/pqassay.yaml
USER envoy
EXPOSE 8443
ENTRYPOINT ["envoy", "-c", "/etc/envoy/pqassay.yaml", "--disable-hot-restart", "--log-level", "warn"]
