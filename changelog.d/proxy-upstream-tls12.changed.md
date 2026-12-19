`server.proxy-upstream-group` names a TLS 1.2 maximum on the proxy's
connection to the application ("offered at most TLS 1.2"), with the
setting to change, instead of only "classical groups": the hybrid group
exists only in TLS 1.3, so no group list fixes it. Envoy 1.40 does this by
default for upstream connections (`tls_maximum_protocol_version` is
`TLSv1_2` for clients).
