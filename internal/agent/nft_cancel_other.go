//go:build !linux

package agent

import "os"

func cancelNFT(p *os.Process) error {
	return p.Kill()
}
