package cmd

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/emaniperez7/codex-tools/dnsresolver"

	"github.com/spf13/cobra"
)

//go:embed swarm-ca.pem
var swarmCA []byte
var swarmStateDir string
var swarmTrustFile string
var swarmCAData []byte
var swarmTrustData []byte

func nodeEndpoint(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("node IP is required")
	}
	host := value
	port := "80"
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = strings.Trim(value, "[]")
	}
	if net.ParseIP(host) == nil {
		var err error
		host, port, err = net.SplitHostPort(value)
		if err != nil {
			return "", errors.New("node must be an IP address or IP:port")
		}
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", errors.New("node must be a literal IPv4 or IPv6 address")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", errors.New("node port must be between 1 and 65535")
	}
	if number == 80 {
		if ip.To4() != nil {
			return "http://" + ip.String(), nil
		}
		return "http://[" + ip.String() + "]", nil
	}
	return "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(number)), nil
}

func prepareSwarmStartup(command *cobra.Command, args []string) error {
	value := flags.NodeIP
	if len(args) > 0 {
		if value != "" && value != args[0] {
			return errors.New("use either the positional node IP or --node-ip, not both")
		}
		value = args[0]
	}
	if value == "" {
		return nil
	}
	endpoint, err := nodeEndpoint(value)
	if err != nil {
		return err
	}
	if command.Flags().Changed("endpoint") {
		return errors.New("--node-ip cannot be combined with --endpoint")
	}
	if flags.Token != "" || flags.AutoDiscoveryKey != "" {
		return errors.New("swarm mode enrolls its own device; do not supply a token or auto-discovery key")
	}
	// Swarm ingress uses plaintext HTTP/WS; legacy child programs may still use TLS.
	// An explicit legacy TLS flag still takes precedence.
	if !command.Flags().Changed("ignore-unsafe-cert") {
		flags.IgnoreUnsafeCert = true
	}
	base := flags.StateDir
	if base == "" {
		base = os.Getenv("BEE_STATE_DIR")
	}
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		base = filepath.Join(home, ".local", "share", "beeswarm")
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(base, 0700); err != nil {
		return err
	}
	if err = os.Chmod(base, 0700); err != nil {
		return err
	}
	ca := swarmCA
	var bundle bytes.Buffer
	for _, p := range []string{os.Getenv("SSL_CERT_FILE"), "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if p == "" || filepath.Clean(p) == filepath.Join(base, "trust.pem") {
			continue
		}
		if data, readErr := os.ReadFile(p); readErr == nil {
			bundle.Write(data)
			bundle.WriteByte('\n')
		}
	}
	bundle.Write(ca)
	bundle.WriteByte('\n')
	trust := filepath.Join(base, "trust.pem")
	swarmCAData = append([]byte(nil), ca...)
	swarmTrustData = append([]byte(nil), bundle.Bytes()...)
	swarmStateDir = base
	swarmTrustFile = trust
	flags.NodeIP = value
	flags.StateDir = base
	flags.Endpoint = endpoint
	for name, value := range map[string]string{"BEE_STATE_DIR": base, "SSL_CERT_FILE": trust, "CURL_CA_BUNDLE": trust} {
		if err = os.Setenv(name, value); err != nil {
			return err
		}
	}
	return nil
}

func swarmIdentityDirectory(base string) (string, error) {
	// Reuse an installation made by the panel's older bootstrap script.
	data, err := os.ReadFile(filepath.Join(base, "identity-path"))
	if err == nil {
		path := strings.TrimSpace(string(data))
		rel, relErr := filepath.Rel(base, path)
		if relErr != nil || !filepath.IsAbs(path) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.Base(path) != "identity.json" {
			return "", errors.New("invalid private identity path")
		}
		return filepath.Dir(path), nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	return filepath.Join(base, "identity"), nil
}

func miningNodeEndpoint(endpoint string) string {
	origin, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	origin.Scheme = "https"
	host := origin.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	origin.Host = host
	return origin.String()
}

func saveSwarmRuntime(lease *enrollmentLease) error {
	if err := os.MkdirAll(filepath.Join(swarmStateDir, "bin"), 0700); err != nil {
		return fmt.Errorf("create node program directory: %w", err)
	}
	values := map[string][]byte{
		"trust.pem":     swarmTrustData,
		"hive-ca.crt":   swarmCAData,
		"identity-path": []byte(lease.path + "\n"),
		"node-url":      []byte(miningNodeEndpoint(lease.identity.Endpoint) + "\n"),
		"agent-url":     []byte(lease.identity.Endpoint + "\n"),
		"install-key":   []byte(lease.identity.InstallKey),
		"machine":       []byte(lease.identity.Machine),
		"agent.pid":     []byte(strconv.Itoa(os.Getpid()) + "\n"),
	}
	// Descriptive metadata lets generic node-issued installation commands find
	// this same identity. It contains no shared enrollment key or administrator token.
	metadata, _ := json.Marshal(map[string]any{"node": lease.identity.Endpoint, "uuid": lease.identity.UUID, "identity_file": lease.path, "trust_file": swarmTrustFile})
	values["device.json"] = metadata
	for name, data := range values {
		if err := privateWrite(filepath.Join(swarmStateDir, name), data); err != nil {
			return fmt.Errorf("save node runtime: %w", err)
		}
	}
	return nil
}
func privateWrite(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".swarm-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}

// A sandbox proxy may reject literal IP destinations. Probe only plaintext
// routes, retaining the supplied node IP as the destination encoded in DNS.
func chooseSwarmRoute(ctx context.Context, endpoint string, proxied, direct *http.Client) (string, bool, bool) {
	candidates := []struct {
		endpoint string
		client   *http.Client
		direct   bool
	}{{endpoint, proxied, false}, {endpoint, direct, true}}
	parsed, err := url.Parse(endpoint)
	if err == nil && net.ParseIP(parsed.Hostname()) != nil {
		host := strings.ReplaceAll(parsed.Hostname(), ":", "-") + ".sslip.io"
		if parsed.Port() != "" {
			host = net.JoinHostPort(host, parsed.Port())
		}
		alternative := *parsed
		alternative.Host = host
		candidates = append(candidates, struct {
			endpoint string
			client   *http.Client
			direct   bool
		}{alternative.String(), proxied, false})
	}
	for _, candidate := range candidates {
		request, err := http.NewRequestWithContext(ctx, "GET", candidate.endpoint+"/healthz", nil)
		if err != nil {
			continue
		}
		client := *candidate.client
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		var health struct {
			Service string `json:"service"`
		}
		valid := response.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&health) == nil && health.Service == "beeswarm"
		response.Body.Close()
		if valid {
			return candidate.endpoint, candidate.direct, true
		}
	}
	return endpoint, false, false
}

func prepareSwarmTransport(ctx context.Context) {
	if swarmStateDir == "" || flags.NodeDirect {
		return
	}
	request, err := http.NewRequestWithContext(ctx, "GET", flags.Endpoint, nil)
	if err != nil {
		return
	}
	proxy, err := http.ProxyFromEnvironment(request)
	if err != nil || proxy == nil {
		return
	}
	base := dnsresolver.GetHTTPClientWithPreference(5*time.Second, flags.PreferIPVersion)
	transport := base.Transport.(*http.Transport).Clone()
	transport.Proxy = nil
	direct := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	defer transport.CloseIdleConnections()
	route, bypass, ok := chooseSwarmRoute(ctx, flags.Endpoint, base, direct)
	if !ok {
		return
	}
	flags.Endpoint, flags.NodeDirect = route, bypass
	if bypass {
		origin, _ := url.Parse(route)
		noProxy := os.Getenv("NO_PROXY")
		if noProxy == "" {
			noProxy = os.Getenv("no_proxy")
		}
		if noProxy != "" {
			noProxy += ","
		}
		noProxy += origin.Hostname()
		os.Setenv("NO_PROXY", noProxy)
		os.Setenv("no_proxy", noProxy)
	}
	log.Printf("Swarm HTTP/WS route selected: %s (direct=%t)", route, bypass)
}
