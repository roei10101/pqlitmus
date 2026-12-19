Reverse proxy examples with Envoy 1.40: `envoy-proxy-good` and
`envoy-proxy-broken-default-upstream`. Envoy offers clients the hybrid
group by default, but its upstream connections allow TLS 1.2 at most
unless the cluster sets `tls_maximum_protocol_version: TLSv1_3`, so an
application that accepts only the hybrid group gets no requests.
