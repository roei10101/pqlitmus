// The same Go HTTPS service as go-net-http-good, with crypto/tls defaults,
// built by Go 1.27.5. Only go.mod differs: its go line still says 1.23.
// Go takes the default GODEBUG settings from that line, and tlsmlkem
// (X25519MLKEM768 on by default) only defaults to 1 for go 1.24 and later,
// so this server offers no hybrid group although the code asks for nothing.
//
// The certificate is a throwaway self-signed one made at start-up.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net/http"
	"time"
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-net-http-example"},
		DNSNames:     []string{"app-under-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	srv := &http.Server{
		Addr: ":8443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("hello\n"))
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{selfSigned()},
			MinVersion:   tls.VersionTLS12,
		},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
