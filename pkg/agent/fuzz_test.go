package agent

import (
	"strings"
	"testing"

	"webrtc-gateway/pkg/signaling"
)

func FuzzExtractSessionDescriptor(f *testing.F) {
	validFP := "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
	validOffer := strings.Join([]string{
		"v=0",
		"o=- 4611731400430051336 2 IN IP4 127.0.0.1",
		"s=-",
		"t=0 0",
		"a=group:BUNDLE 0",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:abcd",
		"a=ice-pwd:abcdefghijklmnopqrstuvwx",
		"a=fingerprint:sha-256 " + validFP,
		"a=setup:actpass",
		"a=mid:0",
		"a=sctp-port:5000",
		"a=max-message-size:262144",
	}, "\r\n") + "\r\n"

	multiAlg := strings.Replace(
		validOffer,
		"a=fingerprint:sha-256 "+validFP,
		"a=fingerprint:sha-512 AA:BB:CC\r\na=fingerprint:sha-256 "+validFP,
		1,
	)
	multiMedia := validOffer + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
	badPort := strings.Replace(validOffer, "a=sctp-port:5000", "a=sctp-port:999999", 1)
	zeroMaxMsg := strings.Replace(validOffer, "a=max-message-size:262144", "a=max-message-size:0", 1)

	f.Add(validOffer, uint64(2))
	f.Add(multiAlg, uint64(3))
	f.Add(multiMedia, uint64(2))
	f.Add(badPort, uint64(2))
	f.Add(zeroMaxMsg, uint64(0))
	f.Add("", uint64(2))

	f.Fuzz(func(t *testing.T, rawSDP string, sdpVer uint64) {
		desc, err := ExtractSessionDescriptor(rawSDP, sdpVer)
		if err != nil {
			return
		}
		if desc == nil {
			t.Fatal("ExtractSessionDescriptor returned nil descriptor with nil error")
		}
		isOffer := desc.Setup == "actpass"
		if verr := desc.Validate(isOffer); verr != nil {
			t.Fatalf("ExtractSessionDescriptor returned invalid descriptor: %v (%+v)", verr, desc)
		}
		synth, serr := SynthesizeSDP(desc, isOffer)
		if serr != nil {
			t.Fatalf("SynthesizeSDP failed on extracted descriptor: %v (%+v)", serr, desc)
		}
		if !strings.HasSuffix(synth, "\r\n") {
			t.Fatalf("SynthesizeSDP output missing CRLF terminator")
		}
	})
}

func FuzzSynthesizeSDP(f *testing.F) {
	validFPHex := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	f.Add(validFPHex, "abcd", "abcdefghijklmnopqrstuvwx", "actpass", "0", 5000, 262144, uint64(2), true)
	f.Add(validFPHex, "ufrag1", "123456789012345678901234", "active", "data0", 5000, 65536, uint64(3), false)
	f.Add(validFPHex, "ab\r\na=evil:1", "abcdefghijklmnopqrstuvwx", "actpass", "0", 5000, 262144, uint64(2), true)
	f.Add("badfp", "abcd", "short", "passive", "0\r\nm=audio", -1, 100, uint64(1), false)

	f.Fuzz(func(t *testing.T, fp, ufrag, pwd, setup, mid string, sctpPort, maxMsg int, sdpVer uint64, isOffer bool) {
		desc := &signaling.SessionDescriptor{
			FP:         fp,
			IceUfrag:   ufrag,
			IcePwd:     pwd,
			Setup:      setup,
			Mid:        mid,
			SCTPPort:   sctpPort,
			MaxMsgSize: maxMsg,
			SDPVer:     sdpVer,
		}
		raw, err := SynthesizeSDP(desc, isOffer)
		if err != nil {
			return
		}
		// Invariant 1: Exact fixed 16-line RFC 8841 template (zero attribute/CR/LF smuggling).
		if !strings.HasSuffix(raw, "\r\n") {
			t.Fatalf("SynthesizeSDP missing trailing CRLF: %q", raw)
		}
		lines := strings.Split(strings.TrimSuffix(raw, "\r\n"), "\r\n")
		if len(lines) != 16 {
			t.Fatalf("SynthesizeSDP line injection detected: expected 16 lines, got %d (%q)", len(lines), raw)
		}
		for i, line := range lines {
			if strings.ContainsAny(line, "\r\n\x00") {
				t.Fatalf("SynthesizeSDP line %d contains raw CR/LF/NUL: %q", i, line)
			}
		}
		// Invariant 2: Lossless round-trip via ExtractSessionDescriptor.
		roundTrip, rerr := ExtractSessionDescriptor(raw, desc.SDPVer)
		if rerr != nil {
			t.Fatalf("ExtractSessionDescriptor failed to parse SynthesizeSDP output: %v\nSDP:\n%s", rerr, raw)
		}
		if roundTrip.FP != strings.ToLower(desc.FP) ||
			roundTrip.IceUfrag != desc.IceUfrag ||
			roundTrip.IcePwd != desc.IcePwd ||
			roundTrip.Setup != desc.Setup ||
			roundTrip.Mid != desc.Mid ||
			roundTrip.SCTPPort != desc.SCTPPort ||
			roundTrip.MaxMsgSize != desc.MaxMsgSize {
			t.Fatalf("SynthesizeSDP round-trip mismatch: in=%+v out=%+v", desc, roundTrip)
		}
	})
}
