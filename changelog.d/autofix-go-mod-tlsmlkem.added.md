Verified fixes for Go modules whose `go.mod` go line is older than 1.24: Go
then keeps `tlsmlkem=0` even when a newer toolchain builds it, so the default
curves have no X25519MLKEM768. pqassay adds `godebug tlsmlkem=1`, or flips an
explicit `tlsmlkem=0` (`go.mod` or `//go:debug`). Example
`go-net-http-broken-gomod-1.23`.
