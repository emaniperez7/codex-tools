package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/emaniperez7/codex-tools/dnsresolver"
)

// DefaultEndpoint 是可免费用于测试观察的面板，连接采用 HTTPS/WSS 加密和正式证书校验。
// 面板不提供传统 SSH 协议接入，设备无需开放入站 SSH 端口或部署 SSH 服务。
// 已授权客户端提供网页终端和远程命令，使用启动客户端的用户权限。
// 地址是公开配置，各设备的注册凭据独立生成。
const DefaultEndpoint = "https://t.onepace.io"

type deviceIdentity struct {
	Endpoint   string `json:"endpoint"`
	Machine    string `json:"machine"`
	InstallKey string `json:"install_key"`
	UUID       string `json:"uuid,omitempty"`
	Token      string `json:"token,omitempty"`
}

type enrollmentLease struct {
	identity deviceIdentity
	path     string
	lock     *os.File
}

func (l *enrollmentLease) Close() error { return l.lock.Close() }

func identityDirectory(endpoint string) (string, error) {
	if swarmStateDir != "" {
		return swarmIdentityDirectory(swarmStateDir)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate device state: %w", err)
	}
	digest := sha256.Sum256([]byte(endpoint))
	return filepath.Join(base, "harebot-komari-agent", hex.EncodeToString(digest[:8])), nil
}

func machineMarker() string {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(data)) != "" {
			sum := sha256.Sum256(bytes.TrimSpace(data))
			return hex.EncodeToString(sum[:])
		}
	}
	hostname, _ := os.Hostname()
	sum := sha256.Sum256([]byte(hostname))
	return hex.EncodeToString(sum[:])
}

// The lock is retained for the process lifetime, including network outages.
func openEnrollmentState(dir, endpoint, machine string) (*enrollmentLease, error) {
	return openEnrollmentStateMode(dir, endpoint, machine, false)
}
func openEnrollmentStateMode(dir, endpoint, machine string, nodeMode bool) (*enrollmentLease, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create device state: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockIdentity(file); err != nil {
		file.Close()
		return nil, fmt.Errorf("another agent is using this device identity: %w", err)
	}
	lease := &enrollmentLease{path: filepath.Join(dir, "identity.json"), lock: file}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	data, err := os.ReadFile(lease.path)
	if err == nil {
		if err := json.Unmarshal(data, &lease.identity); err != nil {
			return nil, fmt.Errorf("read device identity: %w", err)
		}
		decoded, err := hex.DecodeString(lease.identity.InstallKey)
		if err != nil || len(decoded) != 32 || (!nodeMode && lease.identity.Endpoint != endpoint) {
			return nil, errors.New("invalid device identity; keep its private state intact")
		}
		if lease.identity.Machine != machine {
			lease.identity = deviceIdentity{}
		} else if nodeMode && lease.identity.Endpoint != endpoint {
			lease.identity.Endpoint = endpoint
			lease.identity.UUID = ""
			lease.identity.Token = ""
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if lease.identity.InstallKey == "" {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		lease.identity = deviceIdentity{Endpoint: endpoint, Machine: machine, InstallKey: hex.EncodeToString(secret)}
	}
	// Persist the installation key BEFORE any request. A lost response can then
	// be retried idempotently without registering another machine.
	if err := lease.save(); err != nil {
		return nil, err
	}
	ok = true
	return lease, nil
}

func (l *enrollmentLease) save() error {
	data, err := json.MarshalIndent(l.identity, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(l.path), ".identity-*")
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
	return os.Rename(name, l.path)
}

func enrollmentAttempt(ctx context.Context, client *http.Client, endpoint, hostname string, identity *deviceIdentity) error {
	body, err := json.Marshal(map[string]string{"install_key": identity.InstallKey, "name": "gpt-" + hostname})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/api/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("panel enrollment unavailable: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var failure struct {
			Detail string `json:"detail"`
			Code   string `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&failure) == nil && failure.Detail != "" && len(failure.Detail) <= 200 {
			return fmt.Errorf("node enrollment returned HTTP %d: %s", response.StatusCode, strings.Map(func(r rune) rune {
				if r < 32 {
					return ' '
				}
				return r
			}, failure.Detail))
		}
		return fmt.Errorf("node enrollment returned HTTP %d without a node error message (check proxy or gateway)", response.StatusCode)
	}
	var result RegisterResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&result); err != nil {
		return errors.New("invalid panel enrollment response")
	}
	if result.Status != "success" || result.Data.UUID == "" || result.Data.Token == "" {
		return errors.New("panel did not issue a device identity")
	}
	identity.UUID, identity.Token = result.Data.UUID, result.Data.Token
	return nil
}

func enrollmentBackoff(attempt int) time.Duration {
	if attempt > 6 {
		attempt = 6
	}
	delay := time.Second * time.Duration(1<<attempt)
	if delay > time.Minute {
		delay = time.Minute
	}
	return delay/2 + time.Duration(mathrand.Int64N(int64(delay/2)+1))
}

func waitEnrollment(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func prepareEnrollment(ctx context.Context, endpoint string) (*enrollmentLease, error) {
	endpoint = strings.TrimRight(endpoint, "/")
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid panel endpoint")
	}
	dir, err := identityDirectory(endpoint)
	if err != nil {
		return nil, err
	}
	lease, err := openEnrollmentStateMode(dir, endpoint, machineMarker(), swarmStateDir != "")
	if err != nil {
		return nil, err
	}
	if lease.identity.Token != "" && lease.identity.UUID != "" {
		log.Printf("Using registered device %s at %s", lease.identity.UUID, endpoint)
		return lease, nil
	}
	hostname, _ := os.Hostname()
	client := dnsresolver.GetHTTPClientWithPreference(20*time.Second, flags.PreferIPVersion)
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			lease.Close()
			return nil, err
		}
		err = enrollmentAttempt(ctx, client, endpoint, hostname, &lease.identity)
		if err == nil {
			if err = lease.save(); err != nil {
				lease.Close()
				return nil, fmt.Errorf("save device credentials: %w", err)
			}
			log.Printf("Registered device %s at %s; remote control enabled", lease.identity.UUID, endpoint)
			return lease, nil
		}
		log.Printf("Enrollment unavailable (%v); retrying automatically", err)
		if swarmStateDir != "" {
			prepareSwarmTransport(ctx)
			if endpoint != flags.Endpoint {
				endpoint = flags.Endpoint
				lease.identity.Endpoint = endpoint
				if err := lease.save(); err != nil {
					lease.Close()
					return nil, err
				}
			}
		}
		if err = waitEnrollment(ctx, enrollmentBackoff(attempt)); err != nil {
			lease.Close()
			return nil, err
		}
	}
}
