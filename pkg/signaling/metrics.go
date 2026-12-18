package signaling

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// agentRejectionCounters tracks bounded-cardinality agent registration rejections by fixed enum code.
// Never accept arbitrary untrusted strings as Prometheus label values.
type agentRejectionCounters struct {
	authFailed    atomic.Uint64 // code="auth_failed"
	keyMismatch   atomic.Uint64 // code="key_mismatch"
	rateLimited   atomic.Uint64 // code="rate_limited"
	invalidNode   atomic.Uint64 // code="invalid_node"
	capacity      atomic.Uint64 // code="capacity"
	protocolError atomic.Uint64 // code="protocol_error"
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

// ExportServerMetrics renders instance-scoped Prometheus text metrics (zero package globals).
func (s *SignalServer) ExportMetrics() string {
	ver := s.opts.Version
	if ver == "" {
		ver = "dev"
	}
	var b strings.Builder
	b.WriteString("# HELP webrtc_gateway_registered_nodes Number of currently registered agent nodes\n")
	b.WriteString("# TYPE webrtc_gateway_registered_nodes gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_registered_nodes %d\n\n", s.Broker.AgentCount()))

	b.WriteString("# HELP webrtc_gateway_active_clients Number of currently connected visitor clients\n")
	b.WriteString("# TYPE webrtc_gateway_active_clients gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_active_clients %d\n\n", s.Broker.ClientCount()))

	b.WriteString("# HELP webrtc_gateway_signaling_messages_total Total accepted signaling messages\n")
	b.WriteString("# TYPE webrtc_gateway_signaling_messages_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_signaling_messages_total %d\n\n", s.messagesTotal.Load()))

	b.WriteString("# HELP webrtc_gateway_ratelimit_rejected_total Total requests rejected by rate limiting\n")
	b.WriteString("# TYPE webrtc_gateway_ratelimit_rejected_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_ratelimit_rejected_total %d\n\n", s.Limiter.Rejections()))

	b.WriteString("# HELP webrtc_gateway_agent_rejections_total Total rejected agent registrations by fixed reason code\n")
	b.WriteString("# TYPE webrtc_gateway_agent_rejections_total counter\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"auth_failed\"} %d\n", s.agentRejections.authFailed.Load()))
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"key_mismatch\"} %d\n", s.agentRejections.keyMismatch.Load()))
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"rate_limited\"} %d\n", s.agentRejections.rateLimited.Load()))
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"invalid_node\"} %d\n", s.agentRejections.invalidNode.Load()))
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"capacity\"} %d\n", s.agentRejections.capacity.Load()))
	b.WriteString(fmt.Sprintf("webrtc_gateway_agent_rejections_total{code=\"protocol_error\"} %d\n\n", s.agentRejections.protocolError.Load()))

	b.WriteString("# HELP webrtc_gateway_build_info Signaling server build metadata\n")
	b.WriteString("# TYPE webrtc_gateway_build_info gauge\n")
	b.WriteString(fmt.Sprintf("webrtc_gateway_build_info{version=\"%s\"} 1\n\n", escapePromLabelValue(ver)))
	return b.String()
}
