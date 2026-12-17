// Package proxyproto wraps listeners for trusted PROXY v2 peers.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type proxyListener struct {
	net.Listener
	trusted []netip.Prefix
}

type proxyConn struct {
	net.Conn
	once sync.Once
	src  net.Addr
	err  error
}

// Wrap returns a listener that reads PROXY v2 headers from the trusted peers. With no
// trusted peers, it returns l unchanged.
func Wrap(l net.Listener, trusted []netip.Prefix) net.Listener {
	if len(trusted) == 0 {
		return l
	}

	return proxyListener{Listener: l, trusted: trusted}
}

// Parse reads trusted proxy addresses and network prefixes separated by commas, spaces, or
// tabs.
func Parse(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix

	for _, option := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if addr, err := netip.ParseAddr(option); err == nil {
			addr = addr.Unmap().WithZone("")
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))

			continue
		}

		prefix, err := netip.ParsePrefix(option)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid trusted proxy address or network %q", option)
		}

		prefixes = append(prefixes, prefix.Masked())
	}

	return prefixes, nil
}

// Accept accepts a connection through the proxy listener.
func (l proxyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if ok {
		for _, prefix := range l.trusted {
			if prefix.Contains(peer.AddrPort().Addr().Unmap().WithZone("")) {
				return &proxyConn{Conn: conn}, nil
			}
		}
	}

	return conn, nil
}

// RemoteAddr returns the client address associated with the connection.
func (c *proxyConn) RemoteAddr() net.Addr {
	c.once.Do(c.readHeader)

	if c.src == nil {
		return c.Conn.RemoteAddr()
	}

	return c.src
}

// Read returns the buffered client data after processing the proxy header.
func (c *proxyConn) Read(p []byte) (int, error) {
	c.once.Do(c.readHeader)

	if c.err != nil {
		return 0, c.err
	}

	return c.Conn.Read(p)
}

func (c *proxyConn) readHeader() {
	if c.err = c.SetReadDeadline(time.Now().Add(5 * time.Second)); c.err == nil {
		c.src, c.err = proxySource(c.Conn)
	}

	if c.err == nil {
		c.err = c.SetReadDeadline(time.Time{})
	}

	if c.err != nil {
		_ = c.Close()
	}
}

func proxySource(r io.Reader) (net.Addr, error) {
	const (
		signature      = "\r\n\r\n\x00\r\nQUIT\n"
		proxyV2Local   = 0x20
		proxyV2Command = 0x21
		tcpOverIPv4    = 0x11
		tcpOverIPv6    = 0x21
	)

	invalid := errors.New("invalid PROXY v2 TCP header")

	var header [16]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	if string(header[:len(signature)]) != signature {
		return nil, invalid
	}

	length := int(binary.BigEndian.Uint16(header[14:]))
	switch header[len(signature)] {
	case proxyV2Local:
		// LOCAL keeps the socket endpoints and ignores the entire address block.
		_, err := io.CopyN(io.Discard, r, int64(length))
		return nil, err
	case proxyV2Command:
		// Decode the forwarded TCP endpoints below.
	default:
		return nil, invalid
	}

	addressSize := 0

	switch header[13] {
	case tcpOverIPv4:
		addressSize = net.IPv4len
	case tcpOverIPv6:
		addressSize = net.IPv6len
	default:
		return nil, invalid
	}

	minimum := 2*addressSize + 4

	const maxProxyPayloadBytes = 4 << 10
	if length < minimum || length > maxProxyPayloadBytes {
		return nil, invalid
	}

	var addresses [2*net.IPv6len + 4]byte
	if _, err := io.ReadFull(r, addresses[:minimum]); err != nil {
		return nil, err
	}

	if _, err := io.CopyN(io.Discard, r, int64(length-minimum)); err != nil {
		return nil, err
	}

	ip, ok := netip.AddrFromSlice(addresses[:addressSize])
	if !ok || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, invalid
	}

	port := binary.BigEndian.Uint16(addresses[2*addressSize:])

	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port)), nil
}
