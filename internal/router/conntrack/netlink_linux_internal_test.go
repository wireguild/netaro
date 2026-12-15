//go:build linux

package conntrack

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRunEmptyChangeDoesNotRequireNetlink(t *testing.T) {
	var output bytes.Buffer
	if err := Run(strings.NewReader(`{"clients":{},"quic":[]}`), &output); err != nil {
		t.Fatalf("empty change returned error: %v", err)
	}
	var got map[string]int
	if err := json.Unmarshal(output.Bytes(), &got); err != nil || len(got) != 2 || got["seen"] != 0 || got["deleted"] != 0 {
		t.Errorf("empty change output=%s, decode error=%v, want two zero counters", output.String(), err)
	}
	if _, ok := got["seen"]; !ok {
		t.Error("empty change output missing seen counter")
	}
	if _, ok := got["deleted"]; !ok {
		t.Error("empty change output missing deleted counter")
	}
}

func TestReadFlowDecodesLinuxConntrackAttributes(t *testing.T) {
	ip := append(testAttribute(attrIPv4Source, []byte{10, 8, 1, 2}),
		testAttribute(attrIPv4Dest, []byte{192, 0, 2, 1})...)
	proto := append(testAttribute(attrProtocolNumber, []byte{unix.IPPROTO_UDP}),
		testAttribute(attrDestPort|unix.NLA_F_NET_BYTEORDER, binary.BigEndian.AppendUint16(nil, QUICPort))...)
	tuple := append(testAttribute(attrTupleIP|unix.NLA_F_NESTED, ip), testAttribute(attrTupleProtocol|unix.NLA_F_NESTED, proto)...)
	attrs := append(testAttribute(attrOriginalTuple|unix.NLA_F_NESTED, tuple),
		testAttribute(attrMark, binary.BigEndian.AppendUint32(nil, QUICClassifiedMark))...)
	got, ok := readFlow(attrs)
	want := flow{source: 0x0a080102, destination: 0xc0000201, protocol: unix.IPPROTO_UDP, port: QUICPort, mark: QUICClassifiedMark}
	if !ok || got != want {
		t.Errorf("decoded flow = %+v, %t; want %+v", got, ok, want)
	}
	if _, ok := readFlow(attrs[:len(tuple)]); ok {
		t.Error("decoded a flow from a truncated original tuple attribute")
	}
}

func TestRenewalUsesTheKernelTCPState(t *testing.T) {
	for _, test := range []struct {
		state byte
		renew bool
	}{
		{tcpEstablished, true},
		{tcpFinWait, true},
		{tcpCloseWait, true},
		{tcpTimeWait, false},
		{tcpClose, false},
		{0, false},
	} {
		state := testAttribute(attrTCPState, []byte{test.state})
		info := testAttribute(attrTCPInfo|unix.NLA_F_NESTED, state)
		attrs := testAttribute(attrProtoInfo|unix.NLA_F_NESTED, info)
		seconds := attribute(timeoutAttribute(30), attrTimeout)
		if got := tcpNeedsRenewal(tcpState(attrs), seconds); got != test.renew {
			t.Errorf("state %d with 30 seconds remaining: renewal = %t", test.state, got)
		}
		if tcpNeedsRenewal(tcpState(attrs), attribute(timeoutAttribute(PinnedTCPTimeout), attrTimeout)) {
			t.Errorf("state %d was renewed before the threshold", test.state)
		}
	}
}

func TestRunRejectsTrailingChangeBeforeWritingResult(t *testing.T) {
	var output bytes.Buffer
	err := Run(strings.NewReader(`{"clients":{}} {}`), &output)
	if err == nil || !strings.Contains(err.Error(), "unexpected data after connection changes") || output.Len() != 0 {
		t.Errorf("trailing change: err=%v, output=%q, want an error and no result", err, output.String())
	}
}

func testAttribute(kind uint16, value []byte) []byte {
	const header = 4
	length := header + len(value)
	attr := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(attr, uint16(length))
	binary.NativeEndian.PutUint16(attr[2:], kind)
	copy(attr[header:], value)
	return attr
}
