package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
)

func TestAgent_EnforcesPerSessionMaxWSConns(t *testing.T) {
	// Real upstream WebSocket server that keeps connections open until closed by peer.
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for {
			mt, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), mt, data); err != nil {
				return
			}
		}
	}))
	defer upSrv.Close()

	pol, err := proxy.NewDestinationPolicy(upSrv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	httpProxy, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	wsProxy, err := proxy.NewWSProxy(proxy.WSProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		NodeID:      "ws-cap-test",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   httpProxy,
		WSProxy:     wsProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	clientMux := mux.New(mux.Config{PoolSize: 2})
	serverMux := mux.New(mux.Config{PoolSize: 2, GlobalBudget: ag.globalMem, GlobalActiveStreams: &ag.activeStreams})
	defer clientMux.Close()
	defer serverMux.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lastResetCode atomic.Uint32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		lane := i
		c2s := make(chan []byte, 512)
		s2c := make(chan []byte, 512)
		clientMux.AttachLaneDC(lane, &chanDC{ch: c2s})
		serverMux.AttachLaneDC(lane, &chanDC{ch: s2c})
		wg.Add(2)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case b := <-c2s:
					serverMux.HandleLaneMessage(lane, b)
				}
			}
		}()
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case b := <-s2c:
					if f, decErr := protocol.Decode(b); decErr == nil && f.Type == protocol.TypeReset {
						if rc, rcErr := protocol.DecodeResetPayload(f.Payload); rcErr == nil {
							lastResetCode.Store(uint32(rc))
						}
					}
					clientMux.HandleLaneMessage(lane, b)
				}
			}
		}()
	}

	sess := &VisitorSession{
		signalSessionID: "sess-ws-limit",
		clientIP:        "127.0.0.1",
		state:           StateAuthenticated,
		role:            "public",
		cookieJar:       proxy.NewProxyCookieJar(),
	}
	sess.authDone.Store(true)

	go ag.serveMuxStreams(sess, serverMux)

	openWS := func(path string) (*mux.Stream, uint16, error) {
		hdrRaw, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindWS,
			Method:   "GET",
			Target:   path,
			FetchCtx: protocol.FetchCtxSameOriginClient,
		})
		if err != nil {
			return nil, 0, err
		}
		st, err := clientMux.OpenStream(hdrRaw, true)
		if err != nil {
			return nil, 0, err
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rcancel()
		respRaw, err := st.ReadResponseHeaders(rctx)
		if err != nil {
			return st, 0, err
		}
		rh, err := protocol.DecodeResponseHeaders(respRaw)
		if err != nil {
			return st, 0, err
		}
		return st, rh.Status, nil
	}

	// Open exactly DefaultMaxWSConns (64) concurrent WS streams — all must succeed with 101.
	opened := make([]*mux.Stream, 0, protocol.DefaultMaxWSConns)
	for i := 0; i < protocol.DefaultMaxWSConns; i++ {
		st, status, err := openWS("/ws")
		if err != nil {
			t.Fatalf("WS stream #%d failed unexpectedly: %v", i+1, err)
		}
		if status != http.StatusSwitchingProtocols {
			t.Fatalf("WS stream #%d got status %d, want 101", i+1, status)
		}
		opened = append(opened, st)
	}
	if got := sess.activeWS.Load(); got != protocol.DefaultMaxWSConns {
		t.Fatalf("activeWS=%d want %d", got, protocol.DefaultMaxWSConns)
	}

	// 65th WS stream MUST be rejected server-side with Reset(ErrCodeRefusedStream).
	_, status, err := openWS("/ws-overflow")
	if err == nil {
		t.Fatalf("65th WS stream succeeded with status %d; expected ErrCodeRefusedStream reset", status)
	}
	if !errors.Is(err, mux.ErrStreamReset) {
		t.Fatalf("65th WS stream error = %v, want mux.ErrStreamReset", err)
	}
	if got := protocol.ErrorCode(lastResetCode.Load()); got != protocol.ErrCodeRefusedStream {
		t.Fatalf("65th WS stream wire reset code = %v, want %v", got, protocol.ErrCodeRefusedStream)
	}

	// Closing one active WS stream must free a slot so the next WS stream succeeds cleanly.
	opened[0].Reset(protocol.ErrCodeCancel)
	deadline := time.Now().Add(3 * time.Second)
	for sess.activeWS.Load() >= protocol.DefaultMaxWSConns && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sess.activeWS.Load() >= protocol.DefaultMaxWSConns {
		t.Fatalf("activeWS did not decrement after closing stream: %d", sess.activeWS.Load())
	}

	reused, status, err := openWS("/ws-after-release")
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("WS stream after slot release failed: status=%d err=%v", status, err)
	}
	reused.Reset(protocol.ErrCodeCancel)
	for _, st := range opened[1:] {
		st.Reset(protocol.ErrCodeCancel)
	}

	cancel()
	wg.Wait()
}
