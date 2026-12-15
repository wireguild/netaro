package warp

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestWarpRelay(t *testing.T) { checkWarpRelay(t, 0) }

func TestWarpRelaySoak(t *testing.T) {
	if os.Getenv("NETARO_TEST_SOAK") != "1" {
		t.Skip("set NETARO_TEST_SOAK=1 for a 130s loopback run")
	}
	checkWarpRelay(t, 130*time.Second)
}

func warpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	if err := socket.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return socket
}

// A newly bound loopback pair may lose packets even without a relay.
// Verify both directions before starting forwardWarp. Never retry a relay packet.
func readyWarpPair(peer *net.UDPConn, connected net.Conn) error {
	deadline := time.Now().Add(250 * time.Millisecond)
	if err := connected.SetDeadline(deadline); err != nil {
		return err
	}
	if err := peer.SetDeadline(deadline); err != nil {
		return err
	}
	var buf [8]byte
	probe := []byte{1}
	if _, err := peer.WriteTo(probe, connected.LocalAddr()); err != nil {
		return err
	}
	if n, err := connected.Read(buf[:]); err != nil {
		return err
	} else if !bytes.Equal(buf[:n], probe) {
		return errors.New("unexpected UDP probe")
	}
	if _, err := connected.Write(probe); err != nil {
		return err
	}
	if n, _, err := peer.ReadFrom(buf[:]); err != nil {
		return err
	} else if !bytes.Equal(buf[:n], probe) {
		return errors.New("unexpected UDP response")
	}
	return connected.SetDeadline(time.Time{})
}

func setupWarpRelay(t *testing.T) (*net.UDPConn, *net.UDPConn, *Relay) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		wg, cloud := warpSocket(t), warpSocket(t)
		r, err := dialWarpRelay(t.Context(), wg.LocalAddr().String(), cloud.LocalAddr().String(), new(net.Dialer))
		if err != nil {
			t.Fatal(err)
		}
		err = readyWarpPair(wg, r.local)
		if err == nil {
			err = readyWarpPair(cloud, r.remote)
		}
		if err == nil {
			return wg, cloud, r
		}
		r.Close()
		if attempt == 5 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("UDP loopback setup attempt %d: %v", attempt, err)
		}
		t.Logf("UDP loopback setup attempt %d: %v", attempt, err)
	}
}

func checkWarpRelay(t *testing.T, duration time.Duration) {
	t.Helper()
	wg, cloud, r := setupWarpRelay(t)
	defer r.Close()
	r.Start([3]byte{0, 255, 3})
	original := []byte{4, 0, 0, 0, 5, 6, 7, 8}
	marked := []byte{4, 0, 255, 3, 5, 6, 7, 8}
	var packet [64]byte
	start := time.Now()
	for round := 1; ; round++ {
		original[7], marked[7] = byte(round), byte(round)
		for _, tc := range []struct {
			from, to   *net.UDPConn
			via        net.Conn
			send, want []byte
		}{
			{wg, cloud, r.local, original, marked}, {cloud, wg, r.remote, marked, original},
		} {
			// Bound each exchange independently of setup and previous packets.
			deadline := time.Now().Add(5 * time.Second)
			if err := tc.from.SetWriteDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := tc.to.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := tc.from.WriteTo(tc.send, tc.via.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, _, err := tc.to.ReadFrom(packet[:])
			if err != nil || !bytes.Equal(packet[:n], tc.want) {
				t.Fatalf("round %d %v -> %v: got %x, %v", round, tc.from.LocalAddr(), tc.to.LocalAddr(), packet[:n], err)
			}
		}
		if time.Since(start) >= duration {
			if duration > 0 {
				t.Logf("verified %d datagrams in %s", 2*round, time.Since(start))
			}
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}
