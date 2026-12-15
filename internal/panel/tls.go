package panel

import (
	"context"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webfront"
	"github.com/wireguild/netaro/internal/router"
)

func (cfg Config) certificateConfig() certificates.Config {
	return certificates.Config{
		Mode: cfg.TLSMode, Domain: cfg.TLSDomain, PublicHost: cfg.PublicHost,
		Email: cfg.Email, ACMEPort: cfg.ACMEPort, ACMEURL: cfg.ACMEURL, ACMEProfile: cfg.ACMEProfile,
		ACMEChallenge:  cfg.ACMEChallenge,
		ACMEProfileSet: cfg.ACMEProfileSet, ACMEFallbackSelfSigned: cfg.ACMEFallbackSelfSigned,
		Demo: cfg.Discovery.Demo,
	}
}

func certificateHosts(snapshot data.Object) certificates.Hosts {
	settings := data.Map(snapshot[keySettings])
	return certificates.Hosts{Public: data.String(settings[keyPublicHost]), Client: data.String(settings[keyClientHost])}
}

func (p *Panel) openCertificates() *certificates.Manager {
	return certificates.New(certificates.Options{
		DataDir: p.cfg.DataDir, Job: &p.tlsJob, Storage: p.runtimeStorage(),
		Hosts: func() certificates.Hosts {
			revision := p.store.Revision()

			return certificates.Hosts{
				Public: data.String(revision.Field(keySettings, keyPublicHost)),
				Client: data.String(revision.Field(keySettings, keyClientHost)),
			}
		},
		Config:   func() certificates.Config { return p.config().certificateConfig() },
		HostPath: p.hostPath, ValidHost: validHost, ValidWebPath: webfront.ValidWebPath,
		WebInfo: p.webInfo, OwnSource: p.ownSource, PublishStatus: p.publishStatus,
		ACMEDialContext: func(source string) func(context.Context, string, string) (net.Conn, error) {
			if transport := router.OutboundHTTPTransport(source); transport != nil {
				return transport.DialContext
			}

			return nil
		},
		WarnExpiry: func(expires time.Time) {
			p.addEvent(keyServer, keyWarn, "The panel TLS certificate expires "+expires.UTC().Format(time.RFC3339)+".")
		},
		RequestRenewal: p.wakeRenewal,
	})
}

func (p *Panel) wakeRenewal() {
	select {
	case p.renew <- struct{}{}:
	default:
	}
}

func (p *Panel) renewBackground(ctx context.Context) {
	if p.cfg.TLSMode != certificates.LetsEncrypt || p.cfg.Discovery.Demo {
		return
	}

	startPanelTask(ctx, func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()

		_ = p.tls.Renew(ctx)
		p.wakeRenewal()
	})
}
