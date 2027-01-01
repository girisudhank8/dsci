package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"net/http"

	"grievance.lab/internal/legacy"
)

const keyBits = 1024 + 1024

// Trap: des.NewCipher(key) was removed last year.
const note = "sha1.New() is gone"

// The same algorithm as in the Python service "payments" and the Java service "claims".
func seal(complaint []byte) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(complaint)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

// Trap: these groups are for outgoing calls, and this port belongs to someone else.
func askPayments() (*http.Client, error) {
	settings := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if _, err := net.Dial("tcp", "127.0.0.1:15001"); err != nil {
		return nil, err
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: settings}}, nil
}

func main() {
	http.HandleFunc("/ticket", legacy.Ticket)
	server := &http.Server{Addr: net.JoinHostPort("127.0.0.1", "15014")}
	server.ListenAndServe()
}
