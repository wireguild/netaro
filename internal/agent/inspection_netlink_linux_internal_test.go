//go:build linux

package agent

import (
	"bytes"
	"encoding/binary"
	"slices"
	"syscall"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func inspectionFrame(t *testing.T, id uint32, payload []byte, extra ...netlink.Attribute) []byte {
	t.Helper()
	hdr := binary.BigEndian.AppendUint32(nil, id)
	attrs := []netlink.Attribute{{Type: 1, Data: append(hdr, 8, 0, 1)}, {Type: 3, Data: []byte{0, 0, 0, 1}}}
	if payload != nil {
		attrs = append(attrs, netlink.Attribute{Type: 10, Data: payload})
	}
	data, err := netlink.MarshalAttributes(append(attrs, extra...))
	check(t, err)
	b := make([]byte, 20, 20+len(data))
	binary.NativeEndian.PutUint16(b[4:], unix.NFNL_SUBSYS_QUEUE<<8)
	b[16] = unix.AF_INET
	binary.BigEndian.PutUint16(b[18:], inspectionQueue)
	b = append(b, data...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

func TestInspectionNetlinkDeferred(t *testing.T) {
	first := inspectionFrame(t, 0, []byte{1, 2, 3, 4})
	second := inspectionFrame(t, 4294967295, []byte{5})
	// Linux may omit all three trailing alignment bytes.
	second = second[:len(second)-3]
	binary.NativeEndian.PutUint32(second, uint32(len(second)))
	data := slices.Concat(first, second)
	var held verdict
	var ids []uint32
	packet := func(b []byte, answer verdict) {
		if bytes.Equal(b, []byte{1, 2, 3, 4}) {
			held = answer
			return
		}
		answer(bytes.Equal(b, []byte{5}))
	}
	send := func(id uint32, allow bool) {
		if !allow {
			t.Fatal("unexpected rejection")
		}
		ids = append(ids, id)
	}
	if !inspectDatagram(data, inspectionQueue, packet, send) || held == nil {
		t.Fatal("failed to decode frames")
	}
	clear(data)
	held(true)
	if !slices.Equal(ids, []uint32{4294967295, 0}) {
		t.Fatal(ids)
	}
}

func TestInspectionNetlinkReject(t *testing.T) {
	valid := inspectionFrame(t, 17, []byte{1, 2, 3, 4})
	packet := func([]byte, verdict) { t.Fatal("malformed frame entered inspection") }
	var drops int
	send := func(id uint32, allow bool) {
		if id != 17 || allow {
			t.Fatal(id, allow)
		}
		drops++
	}
	for n := 0; n < len(valid); n++ {
		if inspectDatagram(valid[:n], inspectionQueue, packet, send) {
			t.Fatalf("truncation at %d", n)
		}
	}
	for _, b := range [][]byte{
		inspectionFrame(t, 17, nil),
		inspectionFrame(t, 17, []byte{1}, netlink.Attribute{Type: 13, Data: []byte{0, 0, 0, 2}}),
	} {
		if !inspectDatagram(b, inspectionQueue, packet, send) {
			t.Fatal("expected explicit drop")
		}
	}
	if drops != 2 {
		t.Fatal(drops)
	}

	for _, attr := range []netlink.Attribute{{Type: 1, Data: make([]byte, 7)}, {Type: 10, Data: []byte{1}}, {Type: 13, Data: []byte{1}}} {
		if inspectDatagram(inspectionFrame(t, 17, []byte{1}, attr), inspectionQueue, packet, send) {
			t.Fatal("accepted ambiguous attribute", attr)
		}
	}
	if inspectDatagram(valid, inspectionQueue+1, packet, send) {
		t.Fatal("wrong queue")
	}
	for _, size := range []uint16{0, 3, 6, 65535} {
		binary.NativeEndian.PutUint16(valid[20:], size)
		if inspectDatagram(valid, inspectionQueue, packet, send) {
			t.Fatal("invalid attribute size", size)
		}
	}
}

func TestInspectionNetlinkErrors(t *testing.T) {
	b := make([]byte, 20)
	binary.NativeEndian.PutUint32(b, 20)
	binary.NativeEndian.PutUint16(b[4:], unix.NLMSG_ERROR)
	for _, errno := range []syscall.Errno{0, syscall.ENOENT, syscall.ENOBUFS, syscall.EPERM} {
		binary.NativeEndian.PutUint32(b[16:], -uint32(errno))
		if inspectDatagram(b, inspectionQueue, nil, nil) != (errno != syscall.EPERM) {
			t.Fatal(errno)
		}
	}
}

func TestInspectionIndividualVerdict(t *testing.T) {
	const queue = 0x789a
	const id = 0x81abcdef
	for _, allow := range []bool{false, true} {
		wire := inspectionVerdict(queue, id, allow)
		messages, err := syscall.ParseNetlinkMessage(wire[:])
		check(t, err)
		if len(messages) != 1 || messages[0].Header.Type != (unix.NFNL_SUBSYS_QUEUE<<8|1) || messages[0].Header.Flags != unix.NLM_F_REQUEST {
			t.Fatalf("expected one non-batch verdict, got %+v", messages)
		}

		data := messages[0].Data
		if len(data) < 4 || !bytes.Equal(data[:4], []byte{0, 0, 0x78, 0x9a}) {
			t.Fatal("wrong nfgenmsg", data)
		}

		attrs, err := netlink.UnmarshalAttributes(data[4:])
		check(t, err)
		want := []byte{0, 0, 0, 0, 0x81, 0xab, 0xcd, 0xef}
		if allow {
			want[3] = 1
		}

		if len(attrs) != 1 || attrs[0].Type != 2 || !bytes.Equal(attrs[0].Data, want) {
			t.Fatal("wrong packet or verdict", attrs)
		}
	}
}
