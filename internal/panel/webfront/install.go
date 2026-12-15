package webfront

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
)

const webRollbackTimeout = 10 * time.Second

// Change configures or removes external ACME support. It attempts to restore web server
// files if the change fails.
func (p Manager) Change(ctx context.Context, action, host string, previous data.Object, save func(data.Object) error) (err error) {
	w := p.webFront(ctx)
	if action == "remove" {
		return p.removeWebSetup(ctx, w, previous, save)
	}

	if action != actionAdd && action != actionManual {
		return errors.New("invalid web server action")
	}

	if action == actionAdd && !w.auto {
		return errors.New("web server requires manual ACME configuration")
	}

	if action == actionManual && !w.auto {
		w.webroot = HostWebroot
	}

	root, err := p.HostPath(w.webroot)
	if err != nil {
		return err
	}

	if !p.Demo {
		if action == actionAdd {
			file, old, e := p.writeWebSnippet(w, host)
			if e != nil {
				return e
			}

			createdLink := ""

			defer func() {
				if err != nil {
					err = p.rollbackWebInstall(ctx, w, file, old, createdLink, err)
				}
			}()

			if w.link != "" {
				createdLink, e = p.installWebLink(w)
				if e != nil {
					return e
				}
			}

			if _, e = p.webCommand(ctx, w, w.test...); e != nil {
				return e
			}

			if _, e = p.webCommand(ctx, w, w.reload...); e != nil {
				return e
			}
		}

		if e := p.checkChallenge(ctx, root, host); e != nil {
			return e
		}
	}

	kind := w.kind
	if action == actionManual {
		kind = actionManual
	}

	web := data.Object{
		"kind": kind, keyHost: host, "webroot": w.webroot, "file": w.file, "process": w.process,
		"container": w.container,
	}

	return save(web)
}

func (p Manager) rollbackWebRemoval(ctx context.Context, w webFront, file string, raw []byte, link, linkTarget string, err error) error {
	if len(raw) > 0 {
		err = errors.Join(err, atomicfile.Write(file, raw, 0o644))
	}

	if linkTarget != "" {
		if _, statErr := os.Lstat(link); os.IsNotExist(statErr) {
			err = errors.Join(err, os.Symlink(linkTarget, link))
		}
	}

	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), webRollbackTimeout)
	_, reloadErr := p.webCommand(restore, w, w.reload...)

	cancel()

	err = errors.Join(err, reloadErr)

	return err
}

func (p Manager) removeWebSetup(ctx context.Context, w webFront, previous data.Object, save func(data.Object) error) (err error) {
	if previous["kind"] != actionManual && previous != nil && !p.Demo {
		if !w.auto || previous["file"] != w.file {
			return errors.New("active web server setup changed")
		}

		file, e := p.HostPath(w.file)
		if e != nil {
			return e
		}

		raw, e := os.ReadFile(file)
		if e != nil && !os.IsNotExist(e) {
			return e
		}

		if e == nil && !strings.HasPrefix(string(raw), snippetHeader) {
			return errors.New("web server file is managed externally")
		}

		link := ""
		if w.link != "" {
			link, e = p.HostPath(filepath.Dir(w.link))
			if e != nil {
				return e
			}

			link = filepath.Join(link, filepath.Base(w.link))
		}

		var linkTarget string
		if link != "" {
			linkTarget, e = w.readWebLink(link)
			if e != nil && !os.IsNotExist(e) {
				return e
			}
		}

		defer func() {
			if err == nil {
				return
			}

			err = p.rollbackWebRemoval(ctx, w, file, raw, link, linkTarget, err)
		}()

		if linkTarget != "" {
			if e = os.Remove(link); e != nil && !os.IsNotExist(e) {
				return e
			}
		}

		if e = os.Remove(file); e != nil && !os.IsNotExist(e) {
			return e
		}

		if _, e = p.webCommand(ctx, w, w.reload...); e != nil {
			return e
		}
	}

	return save(nil)
}

func (p Manager) rollbackWebInstall(ctx context.Context, w webFront, file string, old []byte, createdLink string, err error) error {
	if len(old) > 0 {
		err = errors.Join(err, atomicfile.Write(file, old, 0o644))
	} else if removeErr := os.Remove(file); removeErr != nil && !os.IsNotExist(removeErr) { // #nosec G703 -- Roll back only the snippet just written by writeWebSnippet.
		err = errors.Join(err, removeErr)
	}

	if createdLink != "" {
		if removeErr := os.Remove(createdLink); removeErr != nil && !os.IsNotExist(removeErr) {
			err = errors.Join(err, removeErr)
		}
	}

	rec, cancel := context.WithTimeout(context.WithoutCancel(ctx), webRollbackTimeout)
	_, reloadErr := p.webCommand(rec, w, w.reload...)

	cancel()

	err = errors.Join(err, reloadErr)

	return err
}

func (p Manager) installWebLink(w webFront) (string, error) {
	dir, e := p.HostPath(filepath.Dir(w.link))
	if e != nil {
		return "", e
	}

	link := filepath.Join(dir, filepath.Base(w.link))
	if _, e = w.readWebLink(link); os.IsNotExist(e) {
		if e = os.Symlink(w.file, link); e != nil {
			return "", e
		}

		return link, nil
	}

	return "", e
}

func (p Manager) writeWebSnippet(w webFront, host string) (string, []byte, error) {
	file, e := p.HostPath(w.file)
	if e != nil {
		return "", nil, e
	}

	old, e := os.ReadFile(file)
	if e == nil && !strings.HasPrefix(string(old), snippetHeader) {
		return "", nil, errors.New("web server file is managed externally")
	}

	if e != nil && !os.IsNotExist(e) {
		return "", nil, e
	}

	if e = atomicfile.Write(file, []byte(p.webSnippet(w, host)), 0o644); e != nil {
		return "", nil, e
	}

	return file, old, nil
}

// Compare in the web server's filesystem, before mapping host paths.
func (w webFront) readWebLink(link string) (string, error) {
	target, err := os.Readlink(link)
	if err != nil {
		return "", err
	}

	path := target
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(w.link), path)
	}

	if filepath.Clean(path) != w.file {
		return "", errors.New("web server link is managed externally")
	}

	return target, nil
}
