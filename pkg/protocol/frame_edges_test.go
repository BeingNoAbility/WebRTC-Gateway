package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestErrorCodeStringAndPredicates(t *testing.T) {
	wantNames := map[ErrorCode]string{
		ErrCodeNoError:          "NO_ERROR",
		ErrCodeProtocolError:    "PROTOCOL_ERROR",
		ErrCodeInternalError:    "INTERNAL_ERROR",
		ErrCodeFlowControlError: "FLOW_CONTROL_ERROR",
		ErrCodeRefusedStream:    "REFUSED_STREAM",
		ErrCodeCancel:           "CANCEL",
		ErrCodeFrameSizeError:   "FRAME_SIZE_ERROR",
		ErrCodeAuthRequired:     "AUTH_REQUIRED",
		ErrCodeForbidden:        "FORBIDDEN",
		ErrCodeGoingAway:        "GOING_AWAY",
		ErrorCode(99):           "UNKNOWN_ERROR(99)",
	}
	for code, want := range wantNames {
		if got := code.String(); got != want {
			t.Fatalf("ErrorCode(%d).String() = %q, want %q", code, got, want)
		}
	}

	if PoolChannelID(-1) != 0 || PoolChannelID(0xFFFF) != 0 {
		t.Fatalf("out-of-range PoolChannelID should return 0: neg=%d max=%d", PoolChannelID(-1), PoolChannelID(0xFFFF))
	}

	ctrlJSON := []uint8{TypeSettings, TypeAuthChallenge, TypeAuthResponse, TypeAuthResult, TypeCapReq, TypeCapResp}
	ctrlFixed := []uint8{TypePing, TypePong, TypeGoAway}
	streamTypes := []uint8{TypeHeaders, TypeData, TypeCredit, TypeReset, TypeWSText, TypeWSBinary, TypeWSClose}

	for _, ft := range ctrlJSON {
		if !IsControlFrameType(ft) || !IsControlJSONFrameType(ft) || IsStreamFrameType(ft) {
			t.Fatalf("unexpected predicate classification for control JSON type 0x%02x", ft)
		}
	}
	for _, ft := range ctrlFixed {
		if !IsControlFrameType(ft) || IsControlJSONFrameType(ft) || IsStreamFrameType(ft) {
			t.Fatalf("unexpected predicate classification for control fixed type 0x%02x", ft)
		}
	}
	for _, ft := range streamTypes {
		if IsControlFrameType(ft) || IsControlJSONFrameType(ft) || !IsStreamFrameType(ft) {
			t.Fatalf("unexpected predicate classification for stream type 0x%02x", ft)
		}
	}
	if IsControlFrameType(0xFF) || IsControlJSONFrameType(0xFF) || IsStreamFrameType(0xFF) {
		t.Fatal("unknown frame type 0xFF must return false for all predicates")
	}
}

func TestValidateFrameMetaBranches(t *testing.T) {
	tests := []struct {
		name       string
		streamID   uint32
		frameType  uint8
		flags      uint8
		payloadLen int
		wantErr    error
	}{
		{"negative_payload", 1, TypeData, FlagNone, -1, ErrPayloadTooLarge},
		{"oversize_payload", 1, TypeData, FlagNone, MaxPayloadSize + 1, ErrPayloadTooLarge},

		{"ctrl_json_nonzero_sid", 1, TypeSettings, FlagNone, 2, ErrInvalidStreamID},
		{"ctrl_json_bad_flags", 0, TypeAuthChallenge, FlagFin, 2, ErrInvalidFlags},
		{"ctrl_json_zero_with_more", 0, TypeCapResp, FlagMore, 0, ErrInvalidPayloadSize},
		{"ctrl_json_zero_final_ok", 0, TypeSettings, FlagNone, 0, nil},
		{"ctrl_json_more_ok", 0, TypeAuthResult, FlagMore, 4, nil},

		{"ping_nonzero_sid", 1, TypePing, FlagNone, 8, ErrInvalidStreamID},
		{"ping_bad_flags", 0, TypePing, FlagFin, 8, ErrInvalidFlags},
		{"ping_bad_len", 0, TypePong, FlagNone, 7, ErrInvalidPayloadSize},
		{"ping_ok", 0, TypePing, FlagNone, 8, nil},

		{"goaway_nonzero_sid", 1, TypeGoAway, FlagNone, 4, ErrInvalidStreamID},
		{"goaway_bad_flags", 0, TypeGoAway, FlagMore, 4, ErrInvalidFlags},
		{"goaway_bad_len", 0, TypeGoAway, FlagNone, 5, ErrInvalidPayloadSize},
		{"goaway_ok", 0, TypeGoAway, FlagNone, 4, nil},

		{"credit_zero_sid", 0, TypeCredit, FlagNone, 4, ErrInvalidStreamID},
		{"credit_bad_flags", 1, TypeCredit, FlagFin, 4, ErrInvalidFlags},
		{"reset_bad_len", 1, TypeReset, FlagNone, 3, ErrInvalidPayloadSize},
		{"reset_ok", 1, TypeReset, FlagNone, 4, nil},

		{"headers_zero_sid", 0, TypeHeaders, FlagNone, 4, ErrInvalidStreamID},
		{"headers_bad_flag_msgfin", 1, TypeHeaders, FlagMsgFin, 4, ErrInvalidFlags},
		{"headers_fin_and_more", 1, TypeHeaders, FlagFin | FlagMore, 4, ErrInvalidFlags},
		{"headers_zero_with_more", 1, TypeHeaders, FlagMore, 0, ErrInvalidPayloadSize},
		{"headers_fin_ok", 1, TypeHeaders, FlagFin, 4, nil},

		{"data_zero_sid", 0, TypeData, FlagNone, 4, ErrInvalidStreamID},
		{"data_bad_flags", 1, TypeData, FlagMore, 4, ErrInvalidFlags},
		{"data_zero_no_fin", 1, TypeData, FlagNone, 0, ErrInvalidPayloadSize},
		{"data_zero_fin_ok", 1, TypeData, FlagFin, 0, nil},

		{"ws_text_zero_sid", 0, TypeWSText, FlagMsgFin, 4, ErrInvalidStreamID},
		{"ws_bin_bad_flags", 1, TypeWSBinary, FlagFin, 4, ErrInvalidFlags},
		{"ws_text_zero_no_fin", 1, TypeWSText, FlagNone, 0, ErrInvalidPayloadSize},
		{"ws_bin_zero_fin_ok", 1, TypeWSBinary, FlagMsgFin, 0, nil},

		{"ws_close_zero_sid", 0, TypeWSClose, FlagNone, 2, ErrInvalidStreamID},
		{"ws_close_bad_flags", 1, TypeWSClose, FlagMsgFin, 2, ErrInvalidFlags},
		{"ws_close_too_short", 1, TypeWSClose, FlagNone, 1, ErrInvalidPayloadSize},
		{"ws_close_too_long", 1, TypeWSClose, FlagNone, MaxWSClosePayloadBytes + 1, ErrInvalidPayloadSize},
		{"ws_close_ok", 1, TypeWSClose, FlagNone, 2, nil},

		{"unknown_type", 1, 0xFE, FlagNone, 1, ErrInvalidFrameType},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFrameMeta(tc.streamID, tc.frameType, tc.flags, tc.payloadLen)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateFrameMeta = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestEncodeIntoAndPayloadHelpers(t *testing.T) {
	// EncodeHeader buffer too short.
	if err := EncodeHeader(make([]byte, HeaderSize-1), 1, TypeData, FlagNone, 1); !errors.Is(err, ErrFrameTooShort) {
		t.Fatalf("expected ErrFrameTooShort, got %v", err)
	}

	// EncodeInto buffer too short, invalid frame type, invalid credit delta, and valid round-trip.
	if _, err := EncodeInto(make([]byte, HeaderSize+2), 1, TypeData, FlagNone, []byte("abc")); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge for short dst, got %v", err)
	}
	if _, err := EncodeInto(make([]byte, 32), 1, 0xFE, FlagNone, []byte("a")); !errors.Is(err, ErrInvalidFrameType) {
		t.Fatalf("expected ErrInvalidFrameType, got %v", err)
	}
	zeroCredit := make([]byte, 4)
	if _, err := EncodeInto(make([]byte, 32), 1, TypeCredit, FlagNone, zeroCredit); !errors.Is(err, ErrInvalidCreditDelta) {
		t.Fatalf("expected ErrInvalidCreditDelta for 0 credit in EncodeInto, got %v", err)
	}
	if _, err := (&Frame{StreamID: 1, Type: TypeCredit, Payload: zeroCredit}).Encode(); !errors.Is(err, ErrInvalidCreditDelta) {
		t.Fatalf("expected ErrInvalidCreditDelta for 0 credit in Frame.Encode, got %v", err)
	}

	creditPayload, err := EncodeCreditPayload(4096)
	if err != nil {
		t.Fatalf("EncodeCreditPayload failed: %v", err)
	}
	pkt, err := EncodeInto(make([]byte, 32), 7, TypeCredit, FlagNone, creditPayload)
	if err != nil {
		t.Fatalf("EncodeInto valid credit failed: %v", err)
	}
	dec, err := Decode(pkt)
	if err != nil || dec.StreamID != 7 || dec.Type != TypeCredit {
		t.Fatalf("Decode credit failed: %+v err=%v", dec, err)
	}
	gotDelta, err := DecodeCreditPayload(dec.Payload)
	if err != nil || gotDelta != 4096 {
		t.Fatalf("DecodeCreditPayload = %d, %v", gotDelta, err)
	}

	// Credit boundary errors.
	if _, err := EncodeCreditPayload(0); !errors.Is(err, ErrInvalidCreditDelta) {
		t.Fatalf("expected ErrInvalidCreditDelta for 0, got %v", err)
	}
	if _, err := EncodeCreditPayload(0x80000000); !errors.Is(err, ErrInvalidCreditDelta) {
		t.Fatalf("expected ErrInvalidCreditDelta for >0x7fffffff, got %v", err)
	}
	if _, err := DecodeCreditPayload([]byte{1, 2, 3}); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for 3B credit, got %v", err)
	}

	// Reset, GoAway, Ping helpers.
	resetRaw := EncodeResetPayload(ErrCodeRefusedStream)
	if code, err := DecodeResetPayload(resetRaw); err != nil || code != ErrCodeRefusedStream {
		t.Fatalf("DecodeResetPayload = %v, %v", code, err)
	}
	if _, err := DecodeResetPayload([]byte{1, 2}); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for short reset, got %v", err)
	}

	goAwayRaw := EncodeGoAwayPayload(ErrCodeGoingAway)
	if code, err := DecodeGoAwayPayload(goAwayRaw); err != nil || code != ErrCodeGoingAway {
		t.Fatalf("DecodeGoAwayPayload = %v, %v", code, err)
	}
	if _, err := DecodeGoAwayPayload([]byte{1, 2, 3, 4, 5}); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for 5B goaway, got %v", err)
	}

	pingRaw := EncodePingPayload(0x0102030405060708)
	if len(pingRaw) != 8 || binary.BigEndian.Uint64(pingRaw) != 0x0102030405060708 {
		t.Fatalf("unexpected EncodePingPayload: %x", pingRaw)
	}

	// DecodeWSClosePayload error branches & truncateUTF8 edge cases.
	if _, _, err := DecodeWSClosePayload([]byte{0x03}); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for 1B close, got %v", err)
	}
	if _, _, err := DecodeWSClosePayload(make([]byte, MaxWSClosePayloadBytes+1)); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for >125B close, got %v", err)
	}
	if _, _, err := DecodeWSClosePayload([]byte{0x03, 0xE8, 0xFF, 0xFE}); !errors.Is(err, ErrInvalidPayloadSize) {
		t.Fatalf("expected ErrInvalidPayloadSize for invalid UTF-8 close reason, got %v", err)
	}
	if got := truncateUTF8([]byte("abc"), 5); string(got) != "abc" {
		t.Fatalf("truncateUTF8 short input = %q", got)
	}
	// 3-byte UTF-8 rune truncated mid-sequence must drop partial continuation bytes.
	if got := truncateUTF8([]byte("a测b"), 3); string(got) != "a" {
		t.Fatalf("truncateUTF8 mid-rune = %q, want %q", got, "a")
	}
}

func TestTLVSanitizeAndEdgeErrors(t *testing.T) {
	// SanitizeHeaderValue preserves HTAB, printable ASCII, valid UTF-8, and Latin-1 bytes while stripping CTLs.
	raw := "ok\t中文\x00\x0b\x7f" + string([]byte{0xE9})
	got := SanitizeHeaderValue(raw)
	if got != "ok\t中文é" {
		t.Fatalf("SanitizeHeaderValue(%q) = %q, want %q", raw, got, "ok\t中文é")
	}

	// boundedUint8 / boundedUint16 clamping.
	if boundedUint8(-1) != 0 || boundedUint8(300) != 255 {
		t.Fatalf("unexpected boundedUint8 bounds")
	}
	if boundedUint16(-1) != 0 || boundedUint16(70000) != 65535 {
		t.Fatalf("unexpected boundedUint16 bounds")
	}

	// Request/Response encode boundary rejections.
	if _, err := EncodeRequestHeaders(nil); !errors.Is(err, ErrTLVInvalidKind) {
		t.Fatalf("nil req: got %v", err)
	}
	if _, err := EncodeResponseHeaders(nil); !errors.Is(err, ErrTLVInvalidStatus) {
		t.Fatalf("nil resp: got %v", err)
	}
	if _, err := EncodeResponseHeaders(&ResponseHeaders{Status: 99}); !errors.Is(err, ErrTLVInvalidStatus) {
		t.Fatalf("status 99: got %v", err)
	}
	if _, err := EncodeResponseHeaders(&ResponseHeaders{Status: 600}); !errors.Is(err, ErrTLVInvalidStatus) {
		t.Fatalf("status 600: got %v", err)
	}
	tooManyReqHdrs := make([]HeaderField, MaxHeaderCount+1)
	for i := range tooManyReqHdrs {
		tooManyReqHdrs[i] = HeaderField{Name: "x-a", Value: "1"}
	}
	if _, err := EncodeRequestHeaders(&RequestHeaders{Kind: StreamKindHTTP, Method: "GET", Target: "/", Headers: tooManyReqHdrs}); !errors.Is(err, ErrTLVTooManyHeaders) {
		t.Fatalf("too many req headers: got %v", err)
	}
	tooManyReqCookies := make([]CookieEntry, MaxRequestCookieMutations+1)
	for i := range tooManyReqCookies {
		tooManyReqCookies[i] = CookieEntry{Op: CookieOpSet, Name: "c", Value: "v", Path: "/"}
	}
	if _, err := EncodeRequestHeaders(&RequestHeaders{Kind: StreamKindHTTP, Method: "GET", Target: "/", CookieMutations: tooManyReqCookies}); !errors.Is(err, ErrTLVTooManyCookies) {
		t.Fatalf("too many req cookies: got %v", err)
	}
	// Invalid cookie fields on encode: bad op, empty name, invalid UTF-8 value, bad path.
	badCookies := []CookieEntry{
		{Op: 0, Name: "a", Value: "1", Path: "/"},
		{Op: CookieOpSet, Name: "", Value: "1", Path: "/"},
		{Op: CookieOpSet, Name: "a", Value: "\xff", Path: "/"},
		{Op: CookieOpSet, Name: "a", Value: "1", Path: "/\x00"},
	}
	for _, bc := range badCookies {
		if _, err := EncodeRequestHeaders(&RequestHeaders{Kind: StreamKindHTTP, Method: "GET", Target: "/", CookieMutations: []CookieEntry{bc}}); !errors.Is(err, ErrTLVInvalidCookie) {
			t.Fatalf("bad cookie %+v: got %v", bc, err)
		}
	}

	// DecodeRequestHeaders / DecodeResponseHeaders size, truncation, and trailing-byte rejections.
	if _, err := DecodeRequestHeaders(make([]byte, MaxTotalHeadersSize+1)); !errors.Is(err, ErrTLVTooLarge) {
		t.Fatalf("oversize req decode: got %v", err)
	}
	if _, err := DecodeResponseHeaders(make([]byte, MaxTotalHeadersSize+1)); !errors.Is(err, ErrTLVTooLarge) {
		t.Fatalf("oversize resp decode: got %v", err)
	}

	validReq, err := EncodeRequestHeaders(&RequestHeaders{
		Kind:            StreamKindHTTP,
		Method:          "post",
		Target:          "/submit",
		Headers:         []HeaderField{{Name: "X-Custom", Value: "ok"}},
		CookieMutations: []CookieEntry{{Op: CookieOpSet, Secure: true, Name: "s", Value: "v", Path: "/", ExpiresMs: 1000}},
	})
	if err != nil {
		t.Fatalf("encode validReq: %v", err)
	}
	if _, err := DecodeRequestHeaders(validReq[:2]); !errors.Is(err, ErrTLVTruncated) {
		t.Fatalf("short req decode: got %v", err)
	}
	// Trailing byte rejected.
	if _, err := DecodeRequestHeaders(append(bytes.Clone(validReq), 0x00)); !errors.Is(err, ErrTLVTrailingBytes) {
		t.Fatalf("req trailing byte: got %v", err)
	}
	// Every truncated prefix must fail cleanly without panic.
	for cut := 0; cut < len(validReq); cut++ {
		if _, err := DecodeRequestHeaders(validReq[:cut]); err == nil {
			t.Fatalf("expected truncated req len=%d to fail", cut)
		}
	}

	validResp, err := EncodeResponseHeaders(&ResponseHeaders{
		Status:       200,
		RespFlags:    RespFlagDecompressGzip,
		Headers:      []HeaderField{{Name: "Content-Type", Value: "text/plain"}},
		CookieDeltas: []CookieEntry{{Op: CookieOpSet, Secure: true, Name: "c", Value: "1", Path: "/", ExpiresMs: 5000}},
	})
	if err != nil {
		t.Fatalf("encode validResp: %v", err)
	}
	if _, err := DecodeResponseHeaders(append(bytes.Clone(validResp), 0x00)); !errors.Is(err, ErrTLVTrailingBytes) {
		t.Fatalf("resp trailing byte: got %v", err)
	}
	for cut := 0; cut < len(validResp); cut++ {
		if _, err := DecodeResponseHeaders(validResp[:cut]); err == nil {
			t.Fatalf("expected truncated resp len=%d to fail", cut)
		}
	}

	// Oversized response cookies crossing 64 KiB boundary during encode.
	bigCookieResp := &ResponseHeaders{
		Status: 200,
		CookieDeltas: []CookieEntry{
			{Op: CookieOpSet, Name: "c1", Value: strings.Repeat("v", 33000), Path: "/"},
			{Op: CookieOpSet, Name: "c2", Value: strings.Repeat("v", 33000), Path: "/"},
		},
	}
	if _, err := EncodeResponseHeaders(bigCookieResp); !errors.Is(err, ErrTLVTooLarge) {
		t.Fatalf("oversize resp cookies: got %v", err)
	}
}
