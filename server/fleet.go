package server

import (
	"math"
	"math/rand/v2"
	"time"
)

// Jitter avoids synchronized reconnect/report bursts when a fleet boots or
// recovers from the same network outage. It does not delay shell commands.
func fleetReconnectDelay(attempt int) time.Duration {
	base := time.Duration(math.Max(1, float64(flags.ReconnectInterval))) * time.Second
	if attempt > 4 {
		attempt = 4
	}
	delay := base * time.Duration(1<<attempt)
	if delay > time.Minute {
		delay = time.Minute
	}
	return delay/2 + time.Duration(rand.Int64N(int64(delay/2)+1))
}

func fleetReportDelay(interval time.Duration) time.Duration {
	jitter := interval / 5
	if jitter <= 0 {
		return interval
	}
	return interval + time.Duration(rand.Int64N(int64(jitter)+1))
}
