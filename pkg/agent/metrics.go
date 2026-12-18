package agent

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Metrics holds instance-scoped operational counters exported via /metrics.
type Metrics struct {
	ActiveSessions           atomic.Int64
	ActiveStreams            atomic.Int64
	AuthSuccessTotal         atomic.Uint64
	AuthFailureTotal         atomic.Uint64
	TotalStreamsServed       atomic.Uint64
	TxBytesTotal             atomic.Uint64
	RxBytesTotal             atomic.Uint64
	SignalingConnected       atomic.Int64
	SignalingReconnectsTotal atomic.Uint64
	ICEFailedTotal           atomic.Uint64
	UpstreamErrorsTotal      atomic.Uint64
	Version                  string
}

func escapePromLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			// strip CR
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func (m *Metrics) ExportPrometheus(globalMemUsed int64) string {
	ver := m.Version
	if ver == "" {
		ver = "dev"
	}
	var b strings.Builder
	b.WriteString("# HELP webrtc_agent_active_sessions Currently active visitor WebRTC sessions\n")
	b.WriteString("# TYPE webrtc_agent_active_sessions gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_active_sessions %d\n\n", m.ActiveSessions.Load()))

	b.WriteString("# HELP webrtc_agent_active_streams Currently active proxied streams\n")
	b.WriteString("# TYPE webrtc_agent_active_streams gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_active_streams %d\n\n", m.ActiveStreams.Load()))

	b.WriteString("# HELP webrtc_agent_auth_success_total Total successful in-DTLS authentications\n")
	b.WriteString("# TYPE webrtc_agent_auth_success_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_auth_success_total %d\n\n", m.AuthSuccessTotal.Load()))

	b.WriteString("# HELP webrtc_agent_auth_failure_total Total rejected authentications\n")
	b.WriteString("# TYPE webrtc_agent_auth_failure_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_auth_failure_total %d\n\n", m.AuthFailureTotal.Load()))

	b.WriteString("# HELP webrtc_agent_streams_served_total Total proxied HTTP/WebSocket streams served\n")
	b.WriteString("# TYPE webrtc_agent_streams_served_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_streams_served_total %d\n\n", m.TotalStreamsServed.Load()))

	b.WriteString("# HELP webrtc_agent_mux_inbound_bytes Process-global buffered inbound mux bytes\n")
	b.WriteString("# TYPE webrtc_agent_mux_inbound_bytes gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_mux_inbound_bytes %d\n\n", globalMemUsed))

	b.WriteString("# HELP webrtc_agent_tx_bytes_total Total wire bytes sent over WebRTC DataChannels\n")
	b.WriteString("# TYPE webrtc_agent_tx_bytes_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_tx_bytes_total %d\n\n", m.TxBytesTotal.Load()))

	b.WriteString("# HELP webrtc_agent_rx_bytes_total Total wire bytes received over WebRTC DataChannels\n")
	b.WriteString("# TYPE webrtc_agent_rx_bytes_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_rx_bytes_total %d\n\n", m.RxBytesTotal.Load()))

	b.WriteString("# HELP webrtc_agent_signaling_connected Whether the agent is currently registered with signaling (0 or 1)\n")
	b.WriteString("# TYPE webrtc_agent_signaling_connected gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_signaling_connected %d\n\n", m.SignalingConnected.Load()))

	b.WriteString("# HELP webrtc_agent_signaling_reconnects_total Total signaling reconnection attempts\n")
	b.WriteString("# TYPE webrtc_agent_signaling_reconnects_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_signaling_reconnects_total %d\n\n", m.SignalingReconnectsTotal.Load()))

	b.WriteString("# HELP webrtc_agent_ice_failed_total Total WebRTC PeerConnections that transitioned to ICE failed\n")
	b.WriteString("# TYPE webrtc_agent_ice_failed_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_ice_failed_total %d\n\n", m.ICEFailedTotal.Load()))

	b.WriteString("# HELP webrtc_agent_upstream_errors_total Total upstream HTTP/WebSocket transport or 502 errors\n")
	b.WriteString("# TYPE webrtc_agent_upstream_errors_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_upstream_errors_total %d\n\n", m.UpstreamErrorsTotal.Load()))

	b.WriteString("# HELP webrtc_agent_build_info Agent build metadata\n")
	b.WriteString("# TYPE webrtc_agent_build_info gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_agent_build_info{version=\"%s\"} 1\n\n", escapePromLabelValue(ver)))
	return b.String()
}
