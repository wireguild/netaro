// Manual browser benchmark. Only public embedded assets are served.
// The login HTML also boots the workspace when opened at / with fixture data.
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/master"
)

func main() {
	const loginPath = "/login"

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println("http://" + l.Addr().String())
	go func() {
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		_ = l.Close()
	}()
	m := new(master.Master)
	s := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			r.URL.Path = loginPath
		}
		if r.Method != http.MethodGet || !(r.URL.Path == loginPath || strings.HasPrefix(r.URL.Path, "/console/assets/") || r.URL.Path == "/console/netaro.png") {
			http.NotFound(w, r)
			return
		}
		m.ServeAdmin(w, r)
	})}
	_ = s.Serve(l)
}
