// pqc-probe: minimal TLS client for the PQC interoperability lab.
//
// Prints flat "key: value" lines derived only from crypto/tls.ConnectionState
// so the harness parser (src/pqc_check/probes.py: parse_go_probe) can extract
// observed protocol, cipher and key-exchange group without inference.
//
// Known limitation: Go does not expose the handshake-level (CertificateVerify)
// signature scheme, so authentication evidence is never emitted by this probe.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
)

var curveByName = map[string]tls.CurveID{
	"X25519":         tls.X25519,
	"P-256":          tls.CurveP256,
	"X25519MLKEM768": tls.X25519MLKEM768,
	// No pure ML-KEM curve exists in Go 1.26.8: tls.MLKEM1024 is undefined
	// (evidence/spike/go/toolchain.txt).
}

func main() {
	versionFlag := flag.Bool("version", false, "print Go runtime version and exit")
	addr := flag.String("addr", "", "host:port")
	name := flag.String("name", "", "SNI / verification name")
	ca := flag.String("ca", "", "CA bundle path")
	path := flag.String("path", "", "HTTP path to GET after handshake")
	curves := flag.String("curves", "", "comma-separated curve preference list")
	flag.Parse()

	if *versionFlag {
		fmt.Println(runtime.Version())
		return
	}

	fmt.Println("Go version:", runtime.Version())
	roots := x509.NewCertPool()
	b, err := os.ReadFile(*ca)
	if err != nil {
		fmt.Println("CA read error:", err)
		os.Exit(2)
	}
	if !roots.AppendCertsFromPEM(b) {
		fmt.Println("CA parse error: no PEM blocks appended")
		os.Exit(2)
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: *name, MinVersion: tls.VersionTLS12}
	if *curves != "" {
		for _, n := range strings.Split(*curves, ",") {
			c, ok := curveByName[strings.TrimSpace(n)]
			if !ok {
				fmt.Println("Unknown curve:", n)
				os.Exit(2)
			}
			cfg.CurvePreferences = append(cfg.CurvePreferences, c)
		}
		fmt.Println("Curve preferences:", *curves)
	}
	conn, err := tls.Dial("tcp", *addr, cfg)
	if err != nil {
		fmt.Println("Handshake error:", err)
		os.Exit(1)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	fmt.Printf("TLS version: 0x%04x\n", st.Version)
	fmt.Println("Cipher suite:", tls.CipherSuiteName(st.CipherSuite))
	fmt.Println("Curve:", st.CurveID)
	if len(st.PeerCertificates) > 0 {
		fmt.Println("Peer certificate signature algorithm:", st.PeerCertificates[0].SignatureAlgorithm)
		fmt.Println("Peer public key algorithm:", st.PeerCertificates[0].PublicKeyAlgorithm)
	}
	fmt.Println("Handshake complete")
	if *path != "" {
		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", *path, *name)
		if _, err := conn.Write([]byte(req)); err != nil {
			fmt.Println("HTTP write error:", err)
			os.Exit(1)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			fmt.Println("HTTP read error:", err)
			os.Exit(1)
		}
		fmt.Println("HTTP status:", resp.StatusCode)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
