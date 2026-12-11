package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBuiltInDefaults(t *testing.T) {
	f := RootCmd.PersistentFlags()
	endpoint, _ := f.GetString("endpoint")
	token, _ := f.GetString("token")
	updates, _ := f.GetBool("disable-auto-update")
	interval, _ := f.GetFloat64("interval")
	if endpoint != DefaultEndpoint || token != "" || f.Lookup("disable-web-ssh") != nil || !updates || interval != 15 {
		t.Fatal("zero-argument fleet defaults are incorrect")
	}
}

func TestIdentityPersistsLocksAndSeparatesMachines(t *testing.T) {
	dir := t.TempDir()
	first, err := openEnrollmentState(dir, DefaultEndpoint, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	key := first.identity.InstallKey
	if len(key) != 64 {
		t.Fatal("installation key missing")
	}
	if second, err := openEnrollmentState(dir, DefaultEndpoint, "machine-a"); err == nil {
		second.Close()
		t.Fatal("duplicate process acquired identity")
	}
	first.identity.UUID = "first-node"
	first.identity.Token = "private-test-token"
	if err := first.save(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		stat, err := os.Stat(filepath.Join(dir, "identity.json"))
		if err != nil || stat.Mode().Perm() != 0600 {
			t.Fatal("credentials must remain private")
		}
	}
	first.Close()
	second, err := openEnrollmentState(dir, DefaultEndpoint, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	if second.identity.InstallKey != key || second.identity.UUID != "first-node" || second.identity.Token != "private-test-token" {
		t.Fatal("restart lost identity")
	}
	second.Close()
	cloned, err := openEnrollmentState(dir, DefaultEndpoint, "machine-b")
	if err != nil {
		t.Fatal(err)
	}
	if cloned.identity.InstallKey == key || cloned.identity.Token != "" {
		t.Fatal("copied state reused another machine's credentials")
	}
	cloned.Close()
	separate, err := openEnrollmentState(t.TempDir(), DefaultEndpoint, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	defer separate.Close()
	if separate.identity.InstallKey == key {
		t.Fatal("fresh installation reused identity")
	}
}

func TestEnrollmentUsesStableIdentityAndCachedCredentials(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	count := 0
	var sentKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/agent/enroll" {
			t.Error("unexpected registration request")
			w.WriteHeader(400)
			return
		}
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid JSON")
		}
		if body["name"] != "gpt-"+func() string { name, _ := os.Hostname(); return name }() {
			t.Error("new GPT device did not request its gpt prefix")
		}
		count++
		sentKey = body["install_key"]
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]string{"uuid": "own-node", "token": "own-private-token"}})
	}))
	defer server.Close()
	lease, err := prepareEnrollment(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(sentKey) != 64 || sentKey != lease.identity.InstallKey || lease.identity.Token != "own-private-token" {
		t.Fatal("own credentials not issued")
	}
	lease.Close()
	again, err := prepareEnrollment(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if count != 1 || again.identity.Token != "own-private-token" {
		t.Fatal("restart registered duplicate device")
	}
}

func TestEnrollmentLostResponseKeepsInstallationKey(t *testing.T) {
	lease, err := openEnrollmentState(t.TempDir(), DefaultEndpoint, "machine")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	count := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["install_key"] != lease.identity.InstallKey {
			t.Error("retry changed installation identity")
		}
		count++
		if count == 1 {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]string{"uuid": "same-node", "token": "same-token"}})
	}))
	defer server.Close()
	if enrollmentAttempt(context.Background(), server.Client(), server.URL, "linux", &lease.identity) == nil {
		t.Fatal("unavailable response accepted")
	}
	if err := enrollmentAttempt(context.Background(), server.Client(), server.URL, "linux", &lease.identity); err != nil {
		t.Fatal(err)
	}
	if lease.identity.UUID != "same-node" {
		t.Fatal("retry failed")
	}
}

func TestUnavailableEnrollmentCancelsWithoutLeakingLock(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if lease, err := prepareEnrollment(ctx, server.URL); !errors.Is(err, context.DeadlineExceeded) {
		if lease != nil {
			lease.Close()
		}
		t.Fatalf("cancellation lost: %v", err)
	}
	dir, err := identityDirectory(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := openEnrollmentState(dir, server.URL, machineMarker())
	if err != nil {
		t.Fatal("failed enrollment retained lock", err)
	}
	lease.Close()
}

func TestInvalidEnrollmentResponseDoesNotIssueToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","data":{"uuid":"missing-token"}}`))
	}))
	defer server.Close()
	identity := deviceIdentity{InstallKey: "test-only"}
	if enrollmentAttempt(context.Background(), server.Client(), server.URL, "linux", &identity) == nil || identity.Token != "" {
		t.Fatal("incomplete credentials accepted")
	}
}

func TestEnrollmentBackoffIsBoundedAndCancelable(t *testing.T) {
	for attempt := 0; attempt < 50; attempt++ {
		delay := enrollmentBackoff(attempt)
		if delay < 500*time.Millisecond || delay > time.Minute {
			t.Fatalf("invalid fleet backoff: %s", delay)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(waitEnrollment(ctx, time.Hour), context.Canceled) {
		t.Fatal("wait ignored cancellation")
	}
}
