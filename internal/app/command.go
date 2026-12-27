// Package app dispatches CLI commands to the master, agent and recovery services.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	recipes "github.com/wireguild/netaro/build"
	"github.com/wireguild/netaro/internal/agent"
	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/upstream"
)

const (
	cmdPanelAccess = "restore-panel-access"
	cmdSettleTotal = "settle-total"
	cmdWarpKey     = "warp-key"
	cmdInviteLocal = "invite-local"
)

const cliUsage = `usage: netaro COMMAND [arguments]
  update [stable|unstable [BRANCH]|ARCHIVE]  Update this host
  update channel [stable|unstable [BRANCH]]  Show or save the source
  engines list|check|update|rollback [all|awg|xray|pki|egress]
  uninstall [--yes]                Delete the local systemd installation and all data
  demo PORT                        Start an isolated loopback demo
  init DIR                         Create a master and print its initial password once
  master DIR LISTEN                Serve the panel and gateway API over HTTPS
  check-panel-dns LISTEN DOMAIN [--report]  Check A and AAAA against local public addresses
  check-panel-cert DOMAIN          Validate the PEM chain and key on stdin
  panel-https DIR [ip|DOMAIN [--import|--skip-dns-once]]  Read or select automatic panel HTTPS
  restore-panel-access DIR         Allow a user to reach the panel over local VPN
  reset-admin-password DIR --offline  Rotate the password with the master stopped
  public-ip LISTEN                 Print the public IP selected for automatic HTTPS
  invite DIR                       Write a single-use invitation to stdout
  invite-local DIR                 Invite a gateway running on the master host
  join DIR HOST:PORT               Enrol a gateway using an invitation on stdin
  agent DIR HOST:PORT              Start a gateway
  warp-key DIR ID                  Read a WARP key from stdin
  backup-key KEY
  backup master|agent DIR KEY FILE
  recover NEW_DIR KEY MASTER [AGENT...]
  confirm DIR ID/REVISION
  settle DIR SOURCE RX TX
  settle-total DIR OWNER GATEWAY MONTH SEQ BYTES
  version`

func offlineGateway(s *nodestore.Store) recovery.Gateway { return &agent.Agent{Store: s} }

// Run executes one Netaro command.
func Run(ctx context.Context, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if len(args) > 0 {
		switch args[0] {
		case "engines":
			return runMaintenance(ctx, maintenanceDir+"/engines.sh", args[1:], true)
		case "uninstall":
			return runMaintenance(ctx, maintenanceDir+"/uninstall.sh", args[1:], false)
		case "update":
			return runMaintenance(ctx, maintenanceDir+"/update.sh", args[1:], true)
		case "update-release":
			return printUpdateRelease(ctx, args[1:])
		case "panel-update-source", "check-engines", "engine-source":
			return updateCheck(ctx, args)
		}
	}

	if len(args) == 1 {
		return printInfo(args[0])
	}

	if len(args) < 2 {
		return errors.New(cliUsage)
	}

	return runCommand(ctx, args)
}

// runCommand handles commands with at least one argument.
func runCommand(ctx context.Context, args []string) error {
	usage := errors.New(cliUsage)

	cmd, dir := args[0], args[1]
	switch cmd {
	case "check-panel-cert":
		if len(args) != 2 {
			return usage
		}

		return master.CheckPanelCertificate(dir, stdin(ctx))
	case "panel-https":
		if !validPanelHTTPSArgs(args) {
			return usage
		}
	case "reset-admin-password":
		if len(args) != 3 || args[2] != "--offline" {
			return usage
		}
	case "cleanup-agent":
		return cleanupAgent(ctx, args)
	case "check-panel-dns":
		return checkPanelDNSCommand(ctx, args)
	case "public-ip":
		if len(args) != 2 {
			return usage
		}

		if ip := master.PublicListenIP(dir); ip.IsValid() {
			_, err := fmt.Fprintln(os.Stdout, ip)
			return err
		}

		return nil
	case "demo":
		port, e := strconv.ParseUint(dir, 10, 16)
		if len(args) != 2 || e != nil || port < 1024 {
			return usage
		}

		return master.Demo(ctx, strconv.FormatUint(port, 10))
	case "backup-key", syncwire.ActionBackup, "recover", "confirm":
		return recoveryCommand(ctx, args)
	case "init", syncwire.CommandInvite, cmdInviteLocal, cmdPanelAccess:
		if len(args) != 2 {
			return usage
		}

		if cmd == "init" {
			password, err := nodestore.InitMaster(dir)
			if err != nil {
				return err
			}

			_, err = fmt.Fprintln(os.Stdout, password)

			return err
		}
	case "settle", cmdSettleTotal:
		if cmd == "settle" && len(args) == 5 || cmd == cmdSettleTotal && len(args) == 7 {
			return settleCommand(ctx, args)
		}

		return usage
	case nodestore.RoleAgent, nodestore.RoleMaster, syncwire.CommandJoin, cmdWarpKey:
		if len(args) != 3 {
			return usage
		}
	default:
		return usage
	}

	return runRole(ctx, args)
}

func validPanelHTTPSArgs(args []string) bool {
	switch len(args) {
	case 2:
		return true
	case 3:
		return args[2] != ""
	case 4:
		return args[2] != "" && (args[3] == "--import" || args[3] == "--skip-dns-once")
	default:
		return false
	}
}

func checkPanelDNSCommand(ctx context.Context, args []string) error {
	if len(args) == 4 && args[3] == "--report" {
		report := master.PanelDNSReport(master.CheckPanelDNS(ctx, args[1], args[2]))
		_, err := fmt.Println(report)

		return err
	}

	if len(args) != 3 {
		return errors.New(cliUsage)
	}

	return master.CheckPanelDNS(ctx, args[1], args[2])
}

// Invitations contain a single node certificate and a short enrollment token.
const maxInvitationBytes = 64 << 10

func readInvitation(ctx context.Context, r io.Reader) (nodestore.Invitation, error) {
	input := &io.LimitedReader{R: r, N: maxInvitationBytes + 1}

	var link *nodestore.Invitation

	err := domain.DecodeMessage(input, &link)

	if ctx.Err() != nil {
		return nodestore.Invitation{}, ctx.Err()
	}

	if err != nil || input.N == 0 || link == nil {
		return nodestore.Invitation{}, errors.New("invalid or oversized invitation")
	}

	return *link, nil
}

func runRole(ctx context.Context, args []string) error {
	cmd, dir := args[0], args[1]
	switch cmd {
	case nodestore.RoleAgent:
		return agent.Serve(ctx, dir, args[2])
	case syncwire.CommandJoin:
		i, err := readInvitation(ctx, stdin(ctx))
		if err != nil {
			return err
		}

		return agent.Join(ctx, dir, args[2], i)
	case cmdWarpKey:
		db, err := nodestore.Open(dir, nodestore.RoleAgent)
		if err != nil {
			return err
		}
		defer db.Close()

		return (&agent.Agent{Store: db}).ImportWarpContext(ctx, domain.LookupID(args[2]), stdin(ctx))
	}

	store, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		return err
	}
	defer store.Close()

	m := &master.Master{Store: store, Recover: recovery.Attach(offlineGateway).Recover}

	switch cmd {
	case "panel-https":
		var host, status string

		switch len(args) {
		case 2:
			host, status, err = m.PanelHTTPS(ctx, "")
		case 3:
			host, status, err = m.PanelHTTPS(ctx, args[2])
		case 4:
			if args[3] == "--skip-dns-once" {
				host, status, err = m.PanelHTTPSWithoutDNSOnce(ctx, args[2])
			} else {
				host, status, err = m.ImportPanelHTTPS(ctx, args[2], stdin(ctx))
			}
		}

		if err != nil {
			return err
		}

		_, err = fmt.Fprintln(os.Stdout, host, status)

		return err
	case cmdPanelAccess:
		return m.RestorePanelAccess(ctx, stdin(ctx), os.Stderr)
	case "reset-admin-password":
		password, err := m.ResetAdminPassword(ctx)
		if err != nil {
			return err
		}

		_, err = fmt.Fprintln(os.Stdout, password)

		return err
	case syncwire.CommandInvite:
		return writeInvitation(m.InviteContext(ctx, false))
	case cmdInviteLocal:
		return writeInvitation(m.InviteContext(ctx, true))
	default:
		return m.Serve(ctx, args[2])
	}
}

func writeInvitation(i nodestore.Invitation, err error) error {
	if err != nil {
		return err
	}

	return json.NewEncoder(os.Stdout).Encode(i)
}

func settleCommand(ctx context.Context, args []string) error {
	first, err := strconv.ParseInt(args[len(args)-2], 10, 64)
	if err != nil {
		return domain.ErrInvalid
	}

	second, err := strconv.ParseInt(args[len(args)-1], 10, 64)
	if err != nil {
		return domain.ErrInvalid
	}

	role := nodestore.RoleAgent
	if args[0] == cmdSettleTotal {
		role = nodestore.RoleMaster
	}

	store, err := nodestore.Open(args[1], role)
	if err != nil {
		return err
	}
	defer store.Close()

	if role == nodestore.RoleMaster {
		return (&master.Master{Store: store}).SettleTotalContext(ctx, domain.LookupID(args[2]), domain.LookupID(args[3]), args[4], first, second)
	}

	return (&agent.Agent{Store: store}).SettleContext(ctx, args[2], first, second)
}

func updateCheck(ctx context.Context, args []string) error {
	if args[0] == "engine-source" {
		if len(args) != 3 {
			return errors.New(cliUsage)
		}

		if args[1] == "recipe" {
			_, err := fmt.Print(recipes.AWG)
			return err
		}

		value, err := upstream.Resolve(ctx, args[1], args[2])
		if err != nil {
			return err
		}

		_, err = fmt.Println(value)

		return err
	}

	if args[0] == "check-engines" {
		return agent.CheckEngines(ctx, args[1:])
	}

	source, err := panelUpdateSource(ctx, args[1:])
	if err == nil {
		_, err = fmt.Println(source)
	}

	return err
}

func printInfo(command string) error {
	switch command {
	case "agent-schema":
		version, err := nodestore.AgentSchema()
		if err != nil {
			return err
		}

		_, err = fmt.Println(version)

		return err
	case "version", "--version":
		_, err := fmt.Println(buildinfo.Version)
		return err
	case "help", "--help", "-h":
		_, err := fmt.Println(cliUsage)
		return err
	}

	return errors.New(cliUsage)
}
