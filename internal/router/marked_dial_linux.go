//go:build linux

package router

import (
	"errors"
	"net"

	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

// MarkedDialer opens sockets and resolves names through the selected route.
func MarkedDialer(mark int, ipv6 bool) (*net.Dialer, error) {
	if !availableRouteMark(mark) {
		return nil, errors.New("route is unavailable")
	}

	return proxyworker.DialerWithResolver(mark, ipv6), nil
}

func availableRouteMark(mark int) bool {
	return mark != blockMark && (mark == directMark || mark >= firstExitMark && mark <= markBase+maxExitSlots ||
		routemark.IsSource(mark))
}

func listDialer(mark int) (*net.Dialer, error) {
	if mark < firstExitMark || mark > markBase+maxExitSlots || mark == blockMark {
		return nil, errors.New("list exit is unavailable")
	}

	return markedWithResolver(mark), nil
}

func markedWithResolver(mark int) *net.Dialer {
	return proxyworker.DialerWithResolver(mark, false)
}
