package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	v2 "github.com/emaniperez7/codex-tools/protocol/v2"
	"github.com/gorilla/websocket"
)

func TestBasicInfoHasNoResourceCollectors(t *testing.T) {
	info := deviceBasicInfo()
	if len(info) != 3 || info["os"] == "" || info["arch"] == "" || info["version"] == "" {
		t.Fatal("identity projection changed", info)
	}
	for _, key := range []string{"cpu", "cpu_name", "cpu_cores", "mem_total", "network", "ipv4", "ipv6", "gpu_name", "disk_total"} {
		if _, ok := info[key]; ok {
			t.Fatal("unneeded collection", key)
		}
	}
}

func TestHTTPFallbackOnlyPullsCommandsAndStopsPollingOnWebSocketRecovery(t *testing.T) {
	oldEndpoint, oldToken, oldReconnect := flags.Endpoint, flags.Token, flags.ReconnectInterval
	defer func() { flags.Endpoint, flags.Token, flags.ReconnectInterval = oldEndpoint, oldToken, oldReconnect }()
	var attempts, pulls, unexpected, activePulls atomic.Int32
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			if attempts.Add(1) <= 2 {
				http.Error(w, "temporary outage", http.StatusServiceUnavailable)
				return
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				conn.ReadMessage()
			}
			return
		}
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			compressed, err := gzip.NewReader(r.Body)
			if err != nil {
				unexpected.Add(1)
				http.Error(w, "bad compression", http.StatusBadRequest)
				return
			}
			defer compressed.Close()
			reader = compressed
		}
		var request v2.Request
		if err := json.NewDecoder(reader).Decode(&request); err != nil || request.Method != v2.MethodAgentPull {
			unexpected.Add(1)
		} else {
			pulls.Add(1)
			activePulls.Add(1)
			defer activePulls.Add(-1)
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","result":{"status":"success","events":[]}}`))
	}))
	defer server.Close()
	flags.Endpoint, flags.Token, flags.ReconnectInterval = server.URL, "fallback-fixture", 1
	conn, err := runPostFallback("ws"+server.URL[len("http"):]+"/api/clients/v2/rpc", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if pulls.Load() == 0 || unexpected.Load() != 0 {
		t.Fatalf("fallback sent pulls=%d and unwanted application requests=%d", pulls.Load(), unexpected.Load())
	}
	before := pulls.Load()
	deadline := time.Now().Add(time.Second)
	for activePulls.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if activePulls.Load() != 0 || pulls.Load() != before {
		t.Fatal("HTTP command poll remained active after WebSocket recovery")
	}
}
func TestIdleManagementSocketHasNoMetricReportsAndStillExecutesCommands(t *testing.T) {
	oldEndpoint, oldToken, oldRetries := flags.Endpoint, flags.Token, flags.MaxRetries
	defer func() { flags.Endpoint = oldEndpoint; flags.Token = oldToken; flags.MaxRetries = oldRetries }()
	marker := filepath.Join(t.TempDir(), "command-result")
	var results atomic.Int32
	failure := make(chan error, 1)
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			var value v2.Request
			var reader io.Reader = r.Body
			if r.Header.Get("Content-Encoding") == "gzip" {
				compressed, err := gzip.NewReader(r.Body)
				if err != nil {
					failure <- err
					return
				}
				defer compressed.Close()
				reader = compressed
			}
			if err := json.NewDecoder(reader).Decode(&value); err != nil {
				failure <- err
				return
			}
			if value.Method == v2.MethodAgentTaskResult {
				results.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"jsonrpc":"2.0","result":{"status":"success"}}`))
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			failure <- err
			return
		}
		defer c.Close()
		var first v2.Request
		if err = c.ReadJSON(&first); err != nil {
			failure <- err
			return
		}
		if first.Method != v2.MethodAgentBasicInfo {
			t.Errorf("first frame is %s", first.Method)
		}
		c.WriteJSON(v2.Request{JSONRPC: v2.Version, Method: v2.MethodAgentExec, Params: map[string]interface{}{"task_id": "presence-command", "command": "printf presence-ok > " + strconv.Quote(marker)}})
		c.SetReadDeadline(time.Now().Add(1400 * time.Millisecond))
		var unexpected v2.Request
		if err := c.ReadJSON(&unexpected); err == nil {
			t.Errorf("idle device sent extra application frame: %s", unexpected.Method)
		}
	}))
	defer server.Close()
	flags.Endpoint = server.URL
	flags.Token = "fixture-device"
	flags.MaxRetries = 0
	done := make(chan struct{})
	go func() { EstablishWebSocketConnection(nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("management socket did not finish")
	}
	select {
	case err := <-failure:
		t.Fatal(err)
	default:
	}
	deadline := time.Now().Add(2 * time.Second)
	for results.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "presence-ok" || results.Load() != 1 {
		t.Fatalf("command did not complete exactly once: result=%d error=%v", results.Load(), err)
	}
}
