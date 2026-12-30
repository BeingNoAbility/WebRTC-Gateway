package mux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"webrtc-gateway/pkg/protocol"
)

// Regression test for NS-06: passing nil context to exported Stream/Mux methods
// (WriteWSChunk, ReadWSChunk, ReadResponseHeaders, AcceptStream) MUST NOT panic
// even when blocking in waitSCTPBackpressure, acquireSendWindow, or select loops.
func TestNS06_NilContextNeverPanics(t *testing.T) {
	cli, srv, cLanes, _ := newPair(t, 1, Config{}, Config{SCTPWriteTimeout: 100 * time.Millisecond})
	var nilCtx context.Context

	wsReq, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/ws",
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := cli.OpenStream(wsReq, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// AcceptStream(nil) succeeds without panicking.
	ss, err := srv.AcceptStream(nilCtx)
	if err != nil {
		t.Fatalf("AcceptStream(nil) failed: %v", err)
	}
	defer ss.Close()

	// WriteWSChunk(nil, ...) both non-empty and 0-byte fin + ReadWSChunk(nil).
	if err := cs.WriteWSChunk(nilCtx, protocol.TypeWSText, true, []byte("hello-nil-ctx")); err != nil {
		t.Fatalf("WriteWSChunk(nil) text failed: %v", err)
	}
	if err := cs.WriteWSChunk(nilCtx, protocol.TypeWSText, true, nil); err != nil {
		t.Fatalf("WriteWSChunk(nil) empty fin failed: %v", err)
	}

	ch1, err := ss.ReadWSChunk(nilCtx)
	if err != nil || ch1.Op != protocol.TypeWSText || !ch1.Fin || string(ch1.Payload) != "hello-nil-ctx" {
		t.Fatalf("ReadWSChunk(nil) #1 = %+v, %v", ch1, err)
	}
	ch2, err := ss.ReadWSChunk(nilCtx)
	if err != nil || ch2.Op != protocol.TypeWSText || !ch2.Fin || len(ch2.Payload) != 0 {
		t.Fatalf("ReadWSChunk(nil) #2 = %+v, %v", ch2, err)
	}

	// Force waitSCTPBackpressure(nil) into its select loop and verify timeout without panic.
	cLanes[0].setBuffered(SCTPBackpressureHighWater + 1024)
	if err := cs.WriteWSChunk(nilCtx, protocol.TypeWSBinary, true, []byte("bp")); !errors.Is(err, ErrSCTPWriteTimeout) {
		t.Fatalf("expected ErrSCTPWriteTimeout under backpressure with nil ctx, got %v", err)
	}
	cLanes[0].setBuffered(0)

	// Force acquireSendWindow(nil) into its select loop by exhausting sendWindow, then verify timeout without panic.
	cs.winMu.Lock()
	cs.sendWindow = 0
	cs.winMu.Unlock()
	if err := cs.WriteWSChunk(nilCtx, protocol.TypeWSBinary, true, []byte("win")); !errors.Is(err, ErrSCTPWriteTimeout) {
		t.Fatalf("expected ErrSCTPWriteTimeout with 0 sendWindow and nil ctx, got %v", err)
	}

	// ReadWSChunk(nil) blocking until peer Reset returns ErrStreamReset cleanly without panic.
	readErrCh := make(chan error, 1)
	go func() {
		_, rerr := ss.ReadWSChunk(nilCtx)
		readErrCh <- rerr
	}()
	cs.Reset(protocol.ErrCodeCancel)
	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, ErrStreamReset) {
			t.Fatalf("expected ErrStreamReset on ReadWSChunk(nil), got %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadWSChunk(nil) did not wake after Reset")
	}

	// ReadResponseHeaders(nil) on HTTP stream succeeds AND wakes on Reset without panic.
	httpReq, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, Method: "GET", Target: "/nil-hdr",
	})
	hcs, err := cli.OpenStream(httpReq, false)
	if err != nil {
		t.Fatal(err)
	}
	defer hcs.Close()
	hss, err := srv.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer hss.Close()
	respRaw, _ := protocol.EncodeResponseHeaders(&protocol.ResponseHeaders{Status: 200})
	if err := hss.WriteHeaders(respRaw, true); err != nil {
		t.Fatal(err)
	}
	gotResp, err := hcs.ReadResponseHeaders(nilCtx)
	if err != nil || !bytes.Equal(gotResp, respRaw) {
		t.Fatalf("ReadResponseHeaders(nil) failed: err=%v", err)
	}
}

func TestMuxControlPingGoAwayAndErrorPaths(t *testing.T) {
	goAwayCh := make(chan protocol.ErrorCode, 2)
	protoErrCh := make(chan error, 8)
	var txBytes atomic.Uint64

	cli, srv, _, _ := newPair(t, 2, Config{
		RequireAuth:     true,
		TxBytes:         &txBytes,
		OnGoAway:        func(code protocol.ErrorCode) { goAwayCh <- code },
		OnProtocolError: func(err error) { protoErrCh <- err },
	}, Config{
		TxBytes: &txBytes,
	})

	// Pre-auth PING is ignored, post-auth PING triggers PONG, and GoAway triggers OnGoAway.
	srv.SetAuthenticated(false)
	if err := cli.SendPing(42); err != nil {
		t.Fatalf("SendPing failed: %v", err)
	}
	srv.SetAuthenticated(true)
	if err := cli.SendPing(43); err != nil {
		t.Fatalf("authenticated SendPing failed: %v", err)
	}
	if err := cli.SendGoAway(protocol.ErrCodeGoingAway); err != nil {
		t.Fatalf("SendGoAway failed: %v", err)
	}
	select {
	case code := <-goAwayCh:
		if code != protocol.ErrCodeGoingAway {
			t.Fatalf("OnGoAway code = %v, want GOING_AWAY", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnGoAway")
	}

	// SendControlFrame validation errors.
	if err := cli.SendControlFrame(protocol.TypeData, []byte("x")); !errors.Is(err, protocol.ErrInvalidFrameType) {
		t.Fatalf("expected ErrInvalidFrameType for data frame on ctrl, got %v", err)
	}
	if err := cli.SendControlFrame(protocol.TypeSettings, make([]byte, protocol.MaxControlJSONSize+1)); !errors.Is(err, protocol.ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for >128KiB control JSON, got %v", err)
	}

	// HandleControlMessage error branches: invalid wire bytes, stream frame on p2pctrl, mismatched chunk types, oversized chunked JSON.
	srv.HandleControlMessage([]byte{0x01})
	badStreamOnCtrl, _ := (&protocol.Frame{StreamID: 1, Type: protocol.TypeData, Payload: []byte("x")}).Encode()
	srv.HandleControlMessage(badStreamOnCtrl)

	part1, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypeSettings, Flags: protocol.FlagMore, Payload: []byte("{")}).Encode()
	partMismatch, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypeAuthResult, Flags: protocol.FlagNone, Payload: []byte("}")}).Encode()
	srv.HandleControlMessage(part1)
	srv.HandleControlMessage(partMismatch)

	// Overflow MaxControlJSONSize across chunks.
	bigChunk := bytes.Repeat([]byte("a"), 50000)
	c1, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypeCapResp, Flags: protocol.FlagMore, Payload: bigChunk}).Encode()
	c2, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypeCapResp, Flags: protocol.FlagMore, Payload: bigChunk}).Encode()
	c3, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypeCapResp, Flags: protocol.FlagNone, Payload: bigChunk}).Encode()
	srv.HandleControlMessage(c1)
	srv.HandleControlMessage(c2)
	srv.HandleControlMessage(c3)

	if len(protoErrCh) < 4 {
		t.Fatalf("expected at least 4 protocol error notifications, got %d", len(protoErrCh))
	}

	// SetMaxMessageSize monotonically narrows and clamps below floor.
	cli.SetMaxMessageSize(100)
	if cli.ChunkSize() != protocol.MinChunkSize {
		t.Fatalf("ChunkSize = %d, want %d", cli.ChunkSize(), protocol.MinChunkSize)
	}
	cli.SetMaxMessageSize(65536)
	if cli.ChunkSize() != protocol.MinChunkSize {
		t.Fatalf("SetMaxMessageSize must not widen narrowed chunkSize: got %d", cli.ChunkSize())
	}

	// Done(), ActiveStreamCount(), and post-Close attachment cleanup.
	if cli.ActiveStreamCount() != 0 {
		t.Fatalf("expected 0 active streams, got %d", cli.ActiveStreamCount())
	}
	cli.Close()
	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("Done() channel not closed after Close()")
	}
	if err := cli.SendControlFrame(protocol.TypePing, protocol.EncodePingPayload(1)); !errors.Is(err, ErrMuxClosed) {
		t.Fatalf("expected ErrMuxClosed on closed mux, got %v", err)
	}
	extraCtrl, _ := newMockDCPair()
	extraLane, _ := newMockDCPair()
	cli.AttachControlDC(extraCtrl)
	cli.AttachLaneDC(0, extraLane)
	cli.AttachLaneDC(-1, extraLane)
	if !extraCtrl.closed.Load() || !extraLane.closed.Load() {
		t.Fatal("attaching DCs to closed Mux must close them immediately")
	}
	var nilCtx context.Context
	if _, err := cli.AcceptStream(nilCtx); !errors.Is(err, ErrMuxClosed) {
		t.Fatalf("expected ErrMuxClosed from AcceptStream(nil) on closed mux, got %v", err)
	}
}

func TestStreamProtocolErrorsLifecycleAndBudget(t *testing.T) {
	// MemoryBudget edge cases: nil receiver, <=0 default limit, underflow clamping.
	var nilBudget *MemoryBudget
	if !nilBudget.TryReserve(100) || nilBudget.Used() != 0 {
		t.Fatal("nil MemoryBudget must allow reserve and report 0 used")
	}
	nilBudget.Release(100)
	defBudget := NewMemoryBudget(0)
	if defBudget.limit != DefaultGlobalMemoryBudget {
		t.Fatalf("expected default global budget, got %d", defBudget.limit)
	}
	if !defBudget.TryReserve(64) || defBudget.Used() != 64 {
		t.Fatalf("unexpected reserve state: used=%d", defBudget.Used())
	}
	defBudget.Release(128) // underflow clamps to 0
	if defBudget.Used() != 0 {
		t.Fatalf("underflow must clamp Used() to 0, got %d", defBudget.Used())
	}

	// OpenStream validation errors (no lanes, invalid headers, global stream limit).
	emptyMux := New(Config{PoolSize: 99}) // clamps to MaxPoolSize
	defer emptyMux.Close()
	if _, err := emptyMux.OpenStream(nil, false); !errors.Is(err, protocol.ErrInvalidPayloadSize) {
		t.Fatalf("empty headers: got %v", err)
	}
	if _, err := emptyMux.OpenStream([]byte{0x99}, false); !errors.Is(err, protocol.ErrInvalidPayloadSize) {
		t.Fatalf("invalid stream kind: got %v", err)
	}
	validHTTPReq, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, Method: "POST", Target: "/body",
	})
	if _, err := emptyMux.OpenStream(validHTTPReq, true); !errors.Is(err, ErrMuxClosed) {
		t.Fatalf("no lanes attached: got %v", err)
	}

	var globalActive atomic.Int64
	globalActive.Store(1)
	cli, srv, _, _ := newPair(t, 2, Config{
		RequireAuth:           true,
		HeaderAssemblyTimeout: 60 * time.Millisecond,
		StreamIdleTimeout:     80 * time.Millisecond,
	}, Config{
		MaxGlobalStreams:    1,
		GlobalActiveStreams: &globalActive,
	})
	srv.SetAuthenticated(true)

	// Global limit reached blocks OpenStream.
	if _, err := cli.OpenStream(validHTTPReq, true); !errors.Is(err, ErrStreamLimitReached) {
		t.Fatalf("expected ErrStreamLimitReached, got %v", err)
	}
	globalActive.Store(0)

	// Open HTTP stream with body -> verify HasRequestBody(), ActiveStreamCount(), SetLongLived(), isStale().
	cs, err := cli.OpenStream(validHTTPReq, true)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := srv.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ss.HasRequestBody() {
		t.Fatal("expected HasRequestBody() == true for hasBody=true")
	}
	if cli.ActiveStreamCount() != 1 || srv.ActiveStreamCount() != 1 {
		t.Fatalf("unexpected active counts: cli=%d srv=%d", cli.ActiveStreamCount(), srv.ActiveStreamCount())
	}

	// SetLongLived prevents isStale even far in the future.
	ss.SetLongLived(true)
	if ss.isStale(time.Now().Add(time.Hour), time.Second, time.Second) {
		t.Fatal("long-lived stream must not be reported stale")
	}
	ss.SetLongLived(false)
	if !ss.isStale(time.Now().Add(time.Hour), time.Second, time.Second) {
		t.Fatal("idle non-long-lived stream should be reported stale")
	}

	// HTTP stream rejects WS operations; Write(nil) returns (0, nil); CloseWrite is idempotent.
	if err := cs.WriteWSChunk(context.Background(), protocol.TypeWSText, true, []byte("no")); !errors.Is(err, protocol.ErrInvalidFrameType) {
		t.Fatalf("WriteWSChunk on HTTP stream: got %v", err)
	}
	if err := cs.WriteWSClose(1000, "no"); !errors.Is(err, protocol.ErrInvalidFrameType) {
		t.Fatalf("WriteWSClose on HTTP stream: got %v", err)
	}
	if n, err := cs.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v)", n, err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite #1: %v", err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite #2 should be idempotent: %v", err)
	}

	// ReadResponseHeaders canceled ctx returns context.Canceled.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := cs.ReadResponseHeaders(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	_ = cs.Close()
	_ = ss.Close()

	// WS stream: CloseWrite rejected; invalid 0B non-fin rejected; valid WSClose delivers TypeWSClose chunk and then io.EOF.
	wsReq, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/chat",
	})
	wcs, err := cli.OpenStream(wsReq, true)
	if err != nil {
		t.Fatal(err)
	}
	defer wcs.Close()
	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 2*time.Second)
	wss, err := srv.AcceptStream(acceptCtx)
	acceptCancel()
	if err != nil {
		t.Fatal(err)
	}
	defer wss.Close()
	if err := wcs.CloseWrite(); !errors.Is(err, protocol.ErrInvalidFrameType) {
		t.Fatalf("CloseWrite on WS stream: got %v", err)
	}
	if err := wcs.WriteWSChunk(context.Background(), protocol.TypeWSText, false, nil); !errors.Is(err, protocol.ErrInvalidPayloadSize) {
		t.Fatalf("0B non-fin WS chunk: got %v", err)
	}
	if err := wcs.WriteWSClose(1000, "done"); err != nil {
		t.Fatalf("WriteWSClose: %v", err)
	}
	closeCh, err := wss.ReadWSChunk(context.Background())
	if err != nil || closeCh.Op != protocol.TypeWSClose {
		t.Fatalf("expected TypeWSClose chunk, got %+v err=%v", closeCh, err)
	}
	if _, err := wss.ReadWSChunk(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after WSClose, got %v", err)
	}

	// Credit window overflow (>0x7FFFFFFF) resets stream.
	wcs.onInboundCredit(0x7FFFFFFF)
	select {
	case <-wcs.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("expected credit window overflow to reset stream")
	}

	// Unknown future stream frames (DATA / WS / WSClose) trigger RESET without panicking.
	dataUnknown, _ := (&protocol.Frame{StreamID: 999, Type: protocol.TypeData, Payload: []byte("x")}).Encode()
	wsUnknown, _ := (&protocol.Frame{StreamID: 1000, Type: protocol.TypeWSText, Flags: protocol.FlagMsgFin, Payload: []byte("x")}).Encode()
	wsCloseUnknown, _ := (&protocol.Frame{StreamID: 1001, Type: protocol.TypeWSClose, Payload: protocol.EncodeWSClosePayload(1000, "bye")}).Encode()
	srv.HandleLaneMessage(0, dataUnknown)
	srv.HandleLaneMessage(0, wsUnknown)
	srv.HandleLaneMessage(0, wsCloseUnknown)

	// Server stream receiving CREDIT before HEADERS finish -> Reset(PROTOCOL_ERROR).
	partialHdr, _ := (&protocol.Frame{StreamID: 2000, Type: protocol.TypeHeaders, Flags: protocol.FlagMore, Payload: []byte{protocol.StreamKindHTTP}}).Encode()
	creditPayload, _ := protocol.EncodeCreditPayload(1024)
	earlyCredit, _ := (&protocol.Frame{StreamID: 2000, Type: protocol.TypeCredit, Payload: creditPayload}).Encode()
	srv.HandleLaneMessage(0, partialHdr)
	srv.HandleLaneMessage(0, earlyCredit)
}
