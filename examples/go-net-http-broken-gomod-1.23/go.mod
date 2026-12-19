module pqassay.example/go-net-http

// The module was started on Go 1.23 and never raised its go line. Go picks
// the default GODEBUG settings from this line, not from the toolchain, so
// the Go 1.27 build still runs with tlsmlkem=0: no X25519MLKEM768.
go 1.23
