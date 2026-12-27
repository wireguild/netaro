package agent

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestCancelEngineChecks(t *testing.T) {
	for _, tool := range []string{"wg", "docker"} {
		t.Run(tool, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			if tool == "docker" {
				id := domain.ReleaseImages[runtime.GOARCH][domain.AwgImage].Config
				if id == "" {
					t.Skip("no packaged image for this architecture")
				}
				t.Setenv(domain.AwgImage, id)
			}
			check(t, os.WriteFile(dir+"/"+tool, []byte("#!/bin/sh\n: > \"$PATH/started\"\nexec /bin/sleep 3\n"), 0700))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- CheckEngines(ctx, nil) }()
			deadline := time.After(3 * time.Second)
			for {
				if _, err := os.Stat(dir + "/started"); err == nil {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("check returned before probing %s: %v", tool, err)
				case <-deadline:
					t.Fatalf("%s probe never started", tool)
				case <-time.After(time.Millisecond):
				}
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Errorf("%s probe ignored cancellation", tool)
				<-done
			}
		})
	}
}

func TestUpdateEngineChecks(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	t.Setenv(domain.AwgImage, id)
	keys := []string{domain.AwgImage}

	caps := make([]syncwire.Capability, 0, len(domain.Protocols))

	for name, protocol := range domain.Protocols {
		c := syncwire.Capability{Engine: name, Build: id}
		if protocol.ImageVar != "" && protocol.ImageVar != domain.AwgImage {
			c.Unavailable = "not installed"
		}

		caps = append(caps, c)
	}

	if err := checkEngines(caps, keys); err != nil {
		t.Fatal(err)
	}

	if checkEngines(caps, []string{domain.PkiImage}) == nil {
		t.Fatal("accepted unavailable PKI engine")
	}

	for i := range caps {
		if caps[i].Engine == domain.KindAWG20 {
			caps[i].Build = "kernel"
		}
	}

	if checkEngines(caps, keys) == nil {
		t.Fatal("kernel fallback hid a missing userspace image")
	}
}

func TestEngineChangeAndRollback(t *testing.T) {
	old := "sha256:" + strings.Repeat("a", 64)
	next := "sha256:" + strings.Repeat("b", 64)
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-c0f0ad2c21d3"), Kind: domain.KindVLESS}
	l := lifecycle{Good: v, Image: old, Locked: true}
	if !l.selectImage(next) || l.Locked || !l.replaceImage(v, next) {
		t.Fatal("did not schedule container replacement")
	}
	l.Locked = true
	if l.selectImage(next) || !l.Locked {
		t.Fatal("lost retry lock")
	}
	if !l.selectImage(old) || l.Locked || !l.replaceImage(v, old) {
		t.Fatal("failed to restore old image")
	}
	if l.replaceImage(v, "") {
		t.Fatal("missing image must not remove a working container")
	}
}

func TestEngineJobInput(t *testing.T) {
	for _, bad := range []string{"update:../../etc", "update:other", "rollback:xray:all", "install:all", "check:--help"} {
		if _, _, ok := syncwire.EngineCommand(bad); ok {
			t.Fatal(bad)
		}
	}
	if op, group, ok := syncwire.EngineCommand("update:pki"); !ok || op != "update" || group != "pki" {
		t.Fatal("missing PKI action")
	}
}
