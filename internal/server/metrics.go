package server

import (
	"fmt"
	"net/http"
)

// MetricsHandler exposes Prometheus-compatible text metrics. It carries only
// counters and gauges: never device identifiers, tokens or payload data.
func (s *Server) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st := s.Stats()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		write := func(name, typ, help string, v any) {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, typ, name, v)
		}
		write("stellavc_connections_total", "counter", "Accepted QUIC connections", st.Connections)
		write("stellavc_sessions_active", "gauge", "Live authenticated sessions", st.ActiveSessions)
		write("stellavc_handshakes_hybrid_total", "counter", "Handshakes using a hybrid PQ group", st.HybridHandshakes)
		write("stellavc_handshakes_classical_total", "counter", "Handshakes using a classical group", st.ClassicHandshakes)
		write("stellavc_downgrades_total", "counter", "Observed or refused hybrid downgrades", st.Downgrades)
		write("stellavc_auth_failures_total", "counter", "Rejected device authentications", st.AuthFailures)
		write("stellavc_streams_open", "gauge", "Currently open proxied streams", st.StreamsOpen)
		write("stellavc_streams_total", "counter", "Proxied streams since start", st.StreamsTotal)
		write("stellavc_bytes_in_total", "counter", "Payload bytes from clients to targets", st.BytesIn)
		write("stellavc_bytes_out_total", "counter", "Payload bytes from targets to clients", st.BytesOut)
		write("stellavc_udp_datagrams_total", "counter", "Proxied UDP datagrams", st.UDPDatagrams)
		policy := 0
		switch s.policyString() {
		case "hybrid-required":
			policy = 2
		case "hybrid-preferred":
			policy = 1
		}
		write("stellavc_policy", "gauge", "0=classical-only 1=hybrid-preferred 2=hybrid-required", policy)
	})
}
