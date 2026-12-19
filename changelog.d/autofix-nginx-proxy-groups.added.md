Verified fixes for nginx in front of an application:
`proxy_ssl_conf_command Groups` (the groups nginx offers the proxied
application) gets the hybrid group first, as `ssl_conf_command Groups`
already did for nginx's clients (examples `proxy-broken-upstream-groups`
and the strict `proxy-weak-upstream-classical`).
