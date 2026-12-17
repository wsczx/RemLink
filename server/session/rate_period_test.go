package session

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRatePeriodStopsImmediatelyOnClose(t *testing.T) {
	cs := &ConnSession{
		CloseChan: make(chan struct{}),
		traffic:   &TrafficLedger{},
	}
	cs.BandwidthUp.Store(100)
	cs.BandwidthDown.Store(200)
	cs.rateWg.Add(1)

	done := make(chan struct{})
	go func() {
		cs.ratePeriod()
		close(done)
	}()
	close(cs.CloseChan)

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ratePeriod 未在关闭后立即退出")
	}

	up, down := cs.traffic.Total()
	require.Equal(t, uint64(100), up)
	require.Equal(t, uint64(200), down)
}
