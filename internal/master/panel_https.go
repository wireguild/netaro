package master

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/webcert"
)

func validPanelDomain(host string) bool {
	suffix := host[strings.LastIndexByte(host, '.')+1:]
	return validHost(host) && strings.ContainsAny(suffix, "abcdefghijklmnopqrstuvwxyz")
}

// PanelHTTPS reads the installer's selection or queues a change for the next
// master start. Leave certificates managed by other ACME methods alone.
func (n *Master) PanelHTTPS(ctx context.Context, choice string) (string, string, error) {
	return n.configurePanelHTTPS(ctx, choice, nil, false)
}

// PanelHTTPSWithoutDNSOnce skips only the local preflight of a new order.
func (n *Master) PanelHTTPSWithoutDNSOnce(ctx context.Context, host string) (string, string, error) {
	if !validPanelDomain(host) {
		return "", "", errors.New("expected a panel domain")
	}

	return n.configurePanelHTTPS(ctx, host, nil, true)
}

// ImportPanelHTTPS copies a trusted local certificate and schedules renewal in one transaction.
func (n *Master) ImportPanelHTTPS(ctx context.Context, host string, bundle io.Reader) (string, string, error) {
	if !validPanelDomain(host) {
		return "", "", errors.New("expected a panel domain")
	}

	cert, err := readPanelCertificate(host, bundle, nil)
	if err != nil {
		return "", "", err
	}
	defer clear(cert.key)

	return n.configurePanelHTTPS(ctx, host, cert, false)
}

func (n *Master) configurePanelHTTPS(ctx context.Context, choice string, cert *panelCertificate, skipDNS bool) (string, string, error) {
	current, err := n.Renewal(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	if choice == "" {
		if current.Method == webcert.ALPN {
			return current.Host, publicRenewalStatus(current.Status), nil
		}

		return "ip", "auto", nil
	}

	if current.Method != "" && current.Method != webcert.ALPN {
		return "", "", errors.New("another ACME method is configured in the panel")
	}

	if err := n.checkPanelAddress(ctx, choice); err != nil {
		return "", "", err
	}

	var (
		encrypted []byte
		expires   time.Time
	)
	if cert != nil {
		expires = cert.expires

		encrypted, err = n.sealWebKey(choice, cert.key)
		if err != nil {
			return "", "", err
		}
	} else if choice != "ip" && n.loadWebIdentity() == nil {
		if cached := n.web.identity.Load(); cached != nil && cached.host == choice {
			expires = cached.cert.Leaf.NotAfter
		}
	}

	if cert == nil && choice == current.Host && (current.Status == nodestore.RenewalRunning || current.Status == nodestore.RenewalValid && !expires.IsZero()) {
		return current.Host, publicRenewalStatus(current.Status), nil
	}

	err = n.withTx(ctx, func(tx *sql.Tx) error {
		if choice == "ip" {
			if _, err := nodestore.DisableRenewal(ctx, tx); err != nil {
				return err
			}
		} else if !expires.IsZero() {
			if cert != nil {
				if _, err := nodestore.WriteWebIdentity(ctx, tx, choice, cert.chain, encrypted); err != nil {
					return err
				}
			}

			if err := nodestore.SchedulePanelRenewal(ctx, tx, choice, webcert.ALPN, renewalTime(expires)); err != nil {
				return err
			}
		} else if _, err := nodestore.ConfigureRenewal(ctx, tx, choice, webcert.ALPN, skipDNS); err != nil {
			return err
		}

		return logChanges(tx, uuid.Nil(), []Change{{Action: automaticHTTPSAction}})
	})
	if err != nil {
		return "", "", err
	}

	if choice == "ip" {
		return choice, "auto", nil
	}

	if !expires.IsZero() {
		return choice, nodestore.RenewalValid, nil
	}

	return choice, nodestore.RenewalPending, nil
}

func (n *Master) checkPanelAddress(ctx context.Context, choice string) error {
	var next *webIdentity

	if choice != "ip" {
		if !validPanelDomain(choice) {
			return errors.New("expected a DNS name without scheme, path or port")
		}

		next = &webIdentity{host: choice}
	}

	if err := n.checkKeyDomain((&http.Request{}).WithContext(ctx), next); err != nil {
		return errors.New("check required passkeys before changing the panel address")
	}

	return nil
}
