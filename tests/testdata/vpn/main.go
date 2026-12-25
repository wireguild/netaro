// Isolated WireGuard fixture. Refuse to serve traffic from outside this lab.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	gatewayIP = "198.18.5.2"
	serverIP  = "198.18.5.4"
	echoPort  = ":8080"
	endpoint  = serverIP + echoPort
	probe     = "198.18.5.5" + echoPort
	dns       = serverIP + ":53"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func serve() {
	l, err := net.Listen("tcp4", echoPort)
	must(err)
	go func() {
		for {
			c, e := l.Accept()
			must(e)
			if c.RemoteAddr().(*net.TCPAddr).IP.String() != gatewayIP {
				c.Close()
				continue
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	u, err := net.ListenPacket("udp4", dns)
	must(err)
	buf := make([]byte, 1500)
	for {
		n, peer, e := u.ReadFrom(buf)
		must(e)
		if peer.(*net.UDPAddr).IP.String() != gatewayIP {
			continue
		}
		var msg dnsmessage.Message
		if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
			continue
		}
		q := msg.Questions[0]
		msg.Response = true
		ip := [4]byte{198, 19, 1, byte(msg.ID%200 + 1)}
		if q.Name.String() == "probe.ru." {
			ip = [4]byte{198, 18, 5, 5}
		}
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 10}, Body: &dnsmessage.AResource{A: ip}}}
		raw, e := msg.Pack()
		must(e)
		_, e = u.WriteTo(raw, peer)
		must(e)
	}
}
func query(c net.Conn, name string, id uint16) bool {
	msg := dnsmessage.Message{ID: id, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	packet, err := msg.Pack()
	must(err)
	must(c.SetDeadline(time.Now().Add(time.Second)))
	_, err = c.Write(packet)
	must(err)
	var buf [1024]byte
	n, err := c.Read(buf[:])
	if err != nil {
		fmt.Println(err)
	}
	if err != nil || msg.Unpack(buf[:n]) != nil || msg.ID != id || !msg.Response || len(msg.Answers) != 1 {
		return false
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	expected := [4]byte{198, 19, 1, byte(id%200 + 1)}
	if name == "probe.ru." {
		expected = [4]byte{198, 18, 5, 5}
	}
	return ok && a.A == expected
}
func exchange(c net.Conn, send, read []byte) {
	must(c.SetDeadline(time.Now().Add(3 * time.Second)))
	_, err := c.Write(send)
	must(err)
	_, err = io.ReadFull(c, read)
	must(err)
	if !bytes.Equal(send, read) {
		panic("echo mismatch")
	}
}
func checkProbe(allowed bool) {
	c, err := net.DialTimeout("tcp4", probe, 800*time.Millisecond)
	if !allowed {
		if err == nil {
			c.Close()
			panic("denied address reachable")
		}
		if e, ok := err.(net.Error); !ok || !e.Timeout() {
			panic(err)
		}
		return
	}
	must(err)
	defer c.Close()
	exchange(c, []byte("test"), make([]byte, 4))
}
func main() {
	if os.Args[1] == "serve" {
		serve()
		return
	}
	u, e := net.DialTimeout("udp4", dns, time.Second)
	must(e)
	defer u.Close()
	if os.Args[1] == "check" {
		checkProbe(true)
		if !query(u, "probe.ru.", 1) {
			panic("DNS probe failed")
		}
		checkProbe(false)
		fmt.Println("probe: allowed before DNS, blocked after DNS")
		return
	}
	c, e := net.DialTimeout("tcp4", endpoint, 3*time.Second)
	must(e)
	defer c.Close()
	duration, e := time.ParseDuration(os.Args[1])
	must(e)
	start := time.Now()
	stop := start.Add(duration)
	done := make(chan bool)
	go func() {
		var d []time.Duration
		lost := 0
		for i := 0; time.Now().Before(stop); i++ {
			now := time.Now()
			if query(u, fmt.Sprintf("load%d.ru.", i%128), uint16(i+2)) {
				d = append(d, time.Since(now))
			} else {
				lost++
			}
			time.Sleep(50*time.Millisecond - time.Since(now))
		}
		slices.Sort(d)
		if len(d) > 0 {
			fmt.Printf("dns_success=%d lost=%d p50=%s p95=%s p99=%s max=%s\n", len(d), lost, d[len(d)/2], d[len(d)*95/100], d[len(d)*99/100], d[len(d)-1])
		}
		done <- lost == 0 && len(d) > 0
	}()
	send := make([]byte, 64<<10)
	read := make([]byte, len(send))
	var total int64
	for time.Now().Before(stop) {
		now := time.Now()
		for range 10 {
			send[0]++
			exchange(c, send, read)
			total += int64(len(send))
		}
		time.Sleep(100*time.Millisecond - time.Since(now))
	}
	fmt.Printf("verified_bytes_each_direction=%d aggregate_mbps=%.2f\n", total, float64(total)*16/1e6/time.Since(start).Seconds())
	if !<-done {
		os.Exit(1)
	}
}
