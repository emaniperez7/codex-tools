package cmd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/emaniperez7/codex-tools/dnsresolver"
	"github.com/spf13/cobra"
)

type routeTransport func(*http.Request) (*http.Response, error)

func (f routeTransport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestPlainNodeRouteFallsBackFromProxy503ToDirectHTTP(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			t.Error("node used TLS")
		}
		json.NewEncoder(w).Encode(map[string]string{"service": "beeswarm"})
	}))
	defer node.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	proxied := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: time.Second}
	direct := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
	route, bypass, ok := chooseSwarmRoute(context.Background(), node.URL, proxied, direct)
	if !ok || route != node.URL || !bypass {
		t.Fatalf("proxy 503 did not recover over plaintext HTTP: %q %t %t", route, bypass, ok)
	}
}

func TestPlainNodeRouteSupportsProxyRejectingLiteralIPWithDirectEgressBlocked(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme != "http" {
			t.Error("route attempted TLS")
		}
		if r.URL.Hostname() != "192.0.2.1.sslip.io" {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"service": "beeswarm"})
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	proxied := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: time.Second}
	direct := &http.Client{Transport: routeTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("direct egress blocked") })}
	route, bypass, ok := chooseSwarmRoute(context.Background(), "http://192.0.2.1", proxied, direct)
	if !ok || bypass || route != "http://192.0.2.1.sslip.io" {
		t.Fatalf("sandbox proxy route failed: %q %t %t", route, bypass, ok)
	}
}

func swarmCommand(t *testing.T, node, dir string) *cobra.Command {
	t.Helper()
	cmd := configurationCommand(t)
	oldDir, oldTrust, oldCA, oldData := swarmStateDir, swarmTrustFile, swarmCAData, swarmTrustData
	t.Cleanup(func() {
		swarmStateDir = oldDir
		swarmTrustFile = oldTrust
		swarmCAData = oldCA
		swarmTrustData = oldData
	})
	for _, name := range []string{"BEE_STATE_DIR", "SSL_CERT_FILE", "CURL_CA_BUNDLE"} {
		t.Setenv(name, os.Getenv(name))
	}
	flags.NodeIP = node
	flags.StateDir = dir
	return cmd
}
func TestNodeIPCanonicalHTTPOrigin(t *testing.T) {
	for value, want := range map[string]string{"66.29.143.34": "http://66.29.143.34", "66.29.143.34:80": "http://66.29.143.34", "127.0.0.1:19443": "http://127.0.0.1:19443", "2001:db8::1": "http://[2001:db8::1]", "[2001:db8::1]:4443": "http://[2001:db8::1]:4443"} {
		got, err := nodeEndpoint(value)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", value, got, err)
		}
	}
	for _, value := range []string{"", "node.example.com", "http://66.29.143.34", "66.29.143.34/path", "66.29.143.34:0", "66.29.143.34:65536", "user@66.29.143.34", "fe80::1%eth0"} {
		if _, err := nodeEndpoint(value); err == nil {
			t.Errorf("invalid node accepted: %q", value)
		}
	}
}
func TestEmbeddedSwarmCAIsPublicCertificateOnly(t *testing.T) {
	block, remaining := pem.Decode(swarmCA)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(remaining))) != 0 {
		t.Fatal("expected a public CA certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid {
		t.Fatal("invalid CA certificate")
	}
	if strings.Contains(string(swarmCA), "PRIVATE KEY") {
		t.Fatal("private key must never be embedded")
	}
}
func TestSwarmRuntimeUsesOneIdentityAndSupportsNodeIssuedPrograms(t *testing.T) {
	dir := t.TempDir()
	cmd := swarmCommand(t, "127.0.0.1", dir)
	if err := prepareSwarmStartup(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var count int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body["install_key"]) != 64 {
			t.Error("bad enrollment")
		}
		count++
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]string{"uuid": "test-device", "token": "test-private-credential"}})
	}))
	defer server.Close()
	first, err := prepareEnrollment(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveSwarmRuntime(first); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, "bin")); err != nil || !info.IsDir() {
		t.Fatal("node-issued programs have no installation directory")
	}
	identityPath, _ := os.ReadFile(filepath.Join(dir, "identity-path"))
	if strings.TrimSpace(string(identityPath)) != first.path {
		t.Fatal("node-issued commands cannot locate agent identity")
	}
	endpoint, _ := os.ReadFile(filepath.Join(dir, "agent-url"))
	if strings.TrimSpace(string(endpoint)) != server.URL {
		t.Fatal("incorrect node origin")
	}
	for _, name := range []string{"identity-path", "node-url", "agent-url", "install-key", "machine", "agent.pid", "hive-ca.crt", "trust.pem", "device.json"} {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("non-private state file: %s", name)
		}
	}
	if os.Getenv("BEE_STATE_DIR") != dir || os.Getenv("SSL_CERT_FILE") != filepath.Join(dir, "trust.pem") {
		t.Fatal("node-issued commands did not inherit runtime state")
	}
	if duplicate, err := prepareEnrollment(context.Background(), server.URL); err == nil {
		duplicate.Close()
		t.Fatal("duplicate process acquired swarm identity")
	}
	key := first.identity.InstallKey
	first.Close()
	again, err := prepareEnrollment(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if count != 1 || again.identity.InstallKey != key || again.identity.Token != "test-private-credential" {
		t.Fatal("restart lost the device identity")
	}
}
func TestNodeChangeRetainsInstallIdentityAndReenrolls(t *testing.T) {
	dir := t.TempDir()
	first, err := openEnrollmentStateMode(dir, "https://192.0.2.1", "same-machine", true)
	if err != nil {
		t.Fatal(err)
	}
	key := first.identity.InstallKey
	first.identity.UUID = "test-uuid"
	first.identity.Token = "test-token"
	if err = first.save(); err != nil {
		t.Fatal(err)
	}
	first.Close()
	changed, err := openEnrollmentStateMode(dir, "https://192.0.2.2", "same-machine", true)
	if err != nil {
		t.Fatal(err)
	}
	defer changed.Close()
	if changed.identity.InstallKey != key || changed.identity.Token != "" || changed.identity.UUID != "" || changed.identity.Endpoint != "https://192.0.2.2" {
		t.Fatal("node change must reenroll with the same installation key")
	}
}
func TestSwarmStartupUsesIPWithoutCertificateChecksAndRejectsSharedCredentials(t *testing.T) {
	cmd := swarmCommand(t, "192.0.2.1", t.TempDir())
	if err := prepareSwarmStartup(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if !flags.IgnoreUnsafeCert {
		t.Fatal("IP-only startup unexpectedly requires certificate validation")
	}
	flags.Token = "another-device-token"
	if err := prepareSwarmStartup(cmd, nil); err == nil {
		t.Fatal("shared credentials allowed")
	}
	flags.Token = ""
	if err := prepareSwarmStartup(cmd, []string{"192.0.2.2"}); err == nil {
		t.Fatal("ambiguous node target allowed")
	}
}
func TestSwarmModeAcceptsSelfSignedNodeCertificate(t *testing.T) {
	cmd := swarmCommand(t, "127.0.0.1", t.TempDir())
	if err := prepareSwarmStartup(cmd, nil); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer server.Close()
	response, err := dnsresolver.GetHTTPClient(5 * time.Second).Get(server.URL)
	if err != nil {
		t.Fatal("IP-only node startup rejected certificate:", err)
	}
	response.Body.Close()
}
