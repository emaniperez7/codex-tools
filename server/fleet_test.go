package server

import (
	"testing"
	"time"
)

func TestFleetTimingIsJitteredAndBounded(t *testing.T) {
	old := flags.ReconnectInterval
	flags.ReconnectInterval = 5
	defer func() { flags.ReconnectInterval = old }()
	distinct := make(map[time.Duration]bool)
	for i := 0; i < 100; i++ {
		delay := fleetReconnectDelay(20)
		if delay < 30*time.Second || delay > time.Minute {
			t.Fatalf("reconnect delay out of bounds: %s", delay)
		}
		distinct[delay] = true
		report := fleetReportDelay(15 * time.Second)
		if report < 15*time.Second || report > 18*time.Second {
			t.Fatalf("report interval out of bounds: %s", report)
		}
	}
	if len(distinct) < 2 {
		t.Fatal("fleet retries synchronize")
	}
}
