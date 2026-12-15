package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/panel"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/store"
)

const publicURLEnv = "NETARO_PUBLIC_URL"

const (
	cmdResetPasskeys   = "reset-passkeys"
	cmdInitPanel       = "init-panel"
	cmdInitRouter      = "init-router"
	cmdInitMaster      = "init-master"
	cmdMaster          = "master"
	cmdDemote          = "demote"
	cmdEnroll          = "enroll"
	cmdSetMaster       = "set-master"
	cmdInvite          = "invite"
	cmdFence           = "fence"
	cmdPromote         = "promote"
	cmdInitVPN         = "init-vpn"
	cmdPrepareVPN      = "prepare-vpn"
	cmdVPNPort         = "vpn-port"
	cmdResetProtection = "reset-protection"
	cmdBootGuard       = "boot-guard"
	cmdCleanupNode     = "cleanup-node"
	cmdVPN             = "vpn"
	cmdStatus          = "status"
	cmdMasterStatus    = "master-status"
	cmdPanelPath       = "panel-path"
	cmdRecoveryKey     = "recovery-key"
	cmdRole            = "role"
	cmdCheckPromotion  = "check-promotion"
)

type clusterOptions struct {
	command string
	dir     *string

	passwordFile, recoveryKey, address, cert, tlsKey, master, ca, tokenFile, name, replicaFile *string
	domain, acmeEmail, acmePort, acmeToken, acmeWebroot, acmeServer                            *string
	acmeChallenge                                                                              *string
	isolated, requireManaged, resumeKey, checkTLS, checkPublic                                 *bool
	vpnDB, importFile                                                                          *string
	vpnPort                                                                                    *int
	installationDir                                                                            string
}

func clusterCommand(ctx context.Context, configPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: netaro cluster <init-panel|init-master|master|master-status|panel-path|reset-passkeys|enroll|set-master|vpn|demote|role|status|cleanup-node|invite|recovery-key|fence|check-promotion|promote|init-vpn|prepare-vpn|vpn-port|boot-guard|reset-protection>")
	}

	opts := clusterOptions{command: args[0]}
	f := flag.NewFlagSet(opts.command, flag.ContinueOnError)

	if err := opts.registerFlags(f); err != nil {
		return err
	}

	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}

		return err
	}

	if f.NArg() != 0 {
		return errors.New("cluster commands accept flags only")
	}

	if opts.command == cmdMaster && *opts.checkTLS {
		if err := cluster.CheckMasterCertificate(*opts.cert, *opts.tlsKey); err != nil || !*opts.checkPublic {
			return err
		}
	}

	if opts.command == cmdMaster && *opts.checkPublic {
		if _, err := cluster.ParsePublicURL(os.Getenv(publicURLEnv)); err != nil {
			return err
		}

		if *opts.domain != "" {
			_, err := cluster.CheckACMEChallenge(*opts.domain, *opts.acmeChallenge, *opts.acmeToken != "")
			return err
		}

		return nil
	}

	return opts.run(ctx, configPath)
}

func (opts *clusterOptions) registerFlags(f *flag.FlagSet) error {
	const (
		defaultNodeDB         = "/data/node.sqlite"
		nodeDBFlag            = "node-db"
		recoveryKeyFlag       = "recovery-key"
		oldMasterIsolatedFlag = "old-master-isolated"
	)

	opts.dir = f.String("data", "/var/lib/netaro", "cluster state directory")

	switch opts.command {
	case cmdResetPasskeys:
		opts.passwordFile = f.String(passwordFileFlag, "", "read new admin password from this file, or - for stdin")
	case cmdInitPanel:
		opts.vpnDB = f.String("upgrade-router", "", "existing router database")
		fallthrough
	case cmdInitMaster:
		opts.passwordFile = f.String(passwordFileFlag, "", "read initial password from this file, or - for stdin")
		opts.recoveryKey = f.String(recoveryKeyFlag, "", "destination for a new recovery key")
		opts.resumeKey = f.Bool("resume-key", false, "finish an interrupted recovery key export")
	case cmdMaster:
		opts.address = f.String("listen", ":8443", "HTTPS listen address")
		opts.cert = f.String("tls-cert", "", "HTTPS certificate chain")
		opts.tlsKey = f.String("tls-key", "", "HTTPS private key")
		opts.checkPublic = f.Bool("check-public-url", false, "validate public URL and ACME identifier, then exit")
		opts.checkTLS = f.Bool("check-tls", false, "validate the supplied certificate and private key, then exit")
		opts.domain = f.String("acme-domain", os.Getenv("NETARO_ACME_DOMAIN"), "obtain an HTTPS certificate for this domain or public IP")
		opts.acmeEmail = f.String("acme-email", os.Getenv("NETARO_ACME_EMAIL"), "ACME account email")
		opts.acmePort = f.String("acme-port", "80", "local HTTP challenge port")
		opts.acmeChallenge = f.String("acme-challenge", os.Getenv("NETARO_ACME_CHALLENGE"), "ACME challenge for a public IP: http or tls-alpn-01")
		opts.acmeServer = f.String("acme-server", os.Getenv("NETARO_ACME_SERVER"), "ACME directory URL (defaults to Let's Encrypt)")
		opts.acmeWebroot = f.String("acme-webroot", os.Getenv("NETARO_ACME_WEBROOT"), "shared ACME challenge directory")
		opts.acmeToken = f.String("acme-dns-token-file", os.Getenv("NETARO_ACME_DNS_TOKEN_FILE"), "Cloudflare DNS-01 API token file")
	case cmdDemote:
		opts.isolated = f.Bool(oldMasterIsolatedFlag, false, "fence this master locally before joining its successor")
		fallthrough
	case cmdEnroll:
		opts.master = f.String("master", "", "stable HTTPS origin of the master")
		opts.ca = f.String("ca", "", "optional private certificate authority PEM")
		opts.tokenFile = f.String("invite-file", "-", "read invitation from this file, or - for stdin")
	case cmdSetMaster:
		opts.master = f.String("master", "", "new HTTPS origin for the enrolled gateway")
		opts.ca = f.String("ca", "", "replacement CA bundle in PEM format (default: keep existing trust)")
	case cmdInvite:
		opts.name = f.String("name", "", "display name of the node")
	case cmdFence:
		opts.replicaFile = f.String("out", "", "save the final encrypted replica")
	case cmdPromote:
		opts.replicaFile = f.String("replica", "", "encrypted replica; default uses the newest copy on this node")
		opts.recoveryKey = f.String(recoveryKeyFlag, "", "recovery key file")
		opts.passwordFile = f.String(passwordFileFlag, "", "new admin password file for emergency promotion")
		opts.isolated = f.Bool(oldMasterIsolatedFlag, false, "confirm the previous master is stopped or isolated")
	case cmdInitRouter:
		opts.vpnDB = f.String(nodeDBFlag, defaultNodeDB, "router database")
		opts.passwordFile = f.String(passwordFileFlag, "-", "initial local panel password")
	case cmdInitVPN:
		opts.vpnPort = f.Int("port", awg.DefaultPort, "initial AmneziaWG port")
		opts.importFile = f.String("import", "", "initial AmneziaWG configuration file, or - for stdin")

		fallthrough
	case cmdPrepareVPN, cmdVPNPort, cmdBootGuard, cmdResetProtection:
		opts.vpnDB = f.String(nodeDBFlag, defaultNodeDB, "node SQLite database")
	case cmdCleanupNode:
		opts.requireManaged = f.Bool("require-managed", false, "require the saved managed VPN state before cleanup")
		fallthrough
	case cmdVPN:
		opts.vpnDB = f.String(nodeDBFlag, "", "node SQLite database (defaults to DATA_DIR/node.sqlite)")
	case cmdStatus, cmdMasterStatus, cmdPanelPath, cmdRecoveryKey, cmdRole, cmdCheckPromotion:
	default:
		return fmt.Errorf("unknown cluster command %q", opts.command)
	}

	if opts.command == cmdDemote || opts.command == cmdVPN {
		f.StringVar(&opts.installationDir, "installation-dir", "", "additional installation directory accessible to the VPN node")
	}

	return nil
}

func (opts clusterOptions) run(ctx context.Context, configPath string) error {
	db, err := cluster.Open(*opts.dir)
	if err != nil {
		return err
	}
	defer cleanup.Close(db)

	switch opts.command {
	case cmdVPN, cmdCleanupNode:
		owned, err := cluster.ReserveVPNManager(ctx, *opts.dir)
		if err != nil {
			return err
		}
		defer cleanup.Close(owned)
	case cmdPromote:
		if !*opts.isolated {
			return errors.New("confirm isolation of the old master with --old-master-isolated")
		}

		release, err := cluster.ReservePromotion(ctx, db, *opts.dir)
		if err != nil {
			return err
		}
		defer release()
	case cmdInitPanel, cmdInitRouter, cmdInitMaster, cmdMaster, cmdEnroll, cmdDemote, cmdResetPasskeys:
		lock, err := cluster.ReserveRole(ctx, *opts.dir)
		if err != nil {
			return err
		}
		defer cleanup.Close(lock)
	}

	switch opts.command {
	case cmdInitRouter:
		return opts.initRouter(ctx, db)
	case cmdInitPanel, cmdInitMaster:
		return opts.initMaster(ctx, db)
	case cmdResetPasskeys:
		return opts.resetPasskeys(ctx, db)
	case cmdMaster, cmdInvite, cmdFence:
		return opts.masterCommand(ctx, db)
	case cmdEnroll, cmdDemote:
		return opts.enrollNode(ctx, db)
	case cmdSetMaster:
		return cluster.SetMasterAddress(ctx, db, *opts.dir, *opts.master, *opts.ca)
	case cmdInitVPN, cmdPrepareVPN, cmdVPNPort, cmdBootGuard, cmdResetProtection:
		return opts.configureVPN(ctx, db)
	case cmdVPN, cmdCleanupNode:
		return opts.runVPN(ctx, db, configPath)
	case cmdPanelPath:
		return printPanelPath(ctx, db, configPath)
	case cmdRole:
		return printRole(ctx, db)
	case cmdStatus:
		value, err := cluster.NodeStatus(ctx, db)
		if err != nil {
			return err
		}

		return json.NewEncoder(os.Stdout).Encode(value)
	case cmdMasterStatus:
		value, err := cluster.MasterStatus(ctx, db)
		if err != nil {
			return err
		}

		return json.NewEncoder(os.Stdout).Encode(value)
	case cmdRecoveryKey:
		key, err := cluster.KeyForRecovery(ctx, db)
		if err == nil {
			_, err = fmt.Println(base64.RawURLEncoding.EncodeToString(key))
		}

		return err
	case cmdCheckPromotion:
		return cluster.CheckMasterOffline(ctx, db)
	case cmdPromote:
		return opts.promote(ctx, db)
	}

	return nil
}

func printPanelPath(ctx context.Context, db *sql.DB, configPath string) error {
	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	if role != cluster.RoleMaster {
		return errors.New("this installation does not host a panel")
	}

	combined, err := cluster.HasLocalGateway(ctx, db)
	if err != nil {
		return err
	}

	configured := ""

	if combined {
		cfg, err := panel.LoadRouterConfig(configPath)
		if err != nil {
			return err
		}

		configured = cfg.Base
	}

	base, err := cluster.PanelPath(ctx, db, configured)
	if err != nil {
		return err
	}

	_, err = fmt.Println(base + "/")

	return err
}

func printRole(ctx context.Context, db *sql.DB) error {
	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	// Old images ignore this installer hint. Both controller layouts
	// report "master" to callers inspecting the actual role.
	if role == cluster.RoleMaster && os.Getenv("NETARO_INSTALLER_SERVICES") == "1" {
		combined, err := cluster.HasLocalGateway(ctx, db)
		if err != nil {
			return err
		}

		if combined {
			role = "panel"
		}
	}

	_, err = fmt.Println(role)

	return err
}

func (opts clusterOptions) initRouter(ctx context.Context, db *sql.DB) error {
	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	if role != "" {
		return errors.New("router already initialized")
	}

	password, err := readClusterSecret(*opts.passwordFile)
	if err != nil {
		return err
	}

	node, err := store.Open(*opts.vpnDB)
	if err != nil {
		return err
	}
	defer cleanup.Close(node)

	if _, err = auth.OpenSQLite(ctx, node, password); err != nil {
		return err
	}

	return cluster.InitRouter(ctx, db)
}

func (opts clusterOptions) initMaster(ctx context.Context, db *sql.DB) error {
	if *opts.recoveryKey == "" {
		return errors.New("supply --recovery-key")
	}

	if opts.command == cmdInitPanel && *opts.vpnDB != "" {
		if _, err := os.Lstat(*opts.recoveryKey); !errors.Is(err, os.ErrNotExist) {
			return errors.New("recovery key destination must not already exist")
		}

		owned, err := cluster.ReserveVPNManager(ctx, *opts.dir)
		if err != nil {
			return err
		}
		defer cleanup.Close(owned)

		prior, err := store.Open(*opts.vpnDB)
		if err != nil {
			return err
		}
		defer cleanup.Close(prior)

		return cluster.UpgradePanel(ctx, db, prior, func(key []byte) error { return writeInitialRecoveryKey(*opts.recoveryKey, key) })
	}

	var password func() (string, error)

	if !*opts.resumeKey {
		password = func() (string, error) {
			if _, err := os.Lstat(*opts.recoveryKey); !errors.Is(err, os.ErrNotExist) {
				return "", errors.New("recovery key destination must not already exist")
			}

			return readClusterSecret(*opts.passwordFile)
		}
	}

	export := cluster.ExportInitialRecoveryKey
	if opts.command == cmdInitPanel {
		export = cluster.InitPanel
	}

	return export(ctx, db, password, func(key []byte) error {
		return writeInitialRecoveryKey(*opts.recoveryKey, key)
	})
}

func (opts clusterOptions) resetPasskeys(ctx context.Context, db *sql.DB) error {
	password, err := readClusterSecret(*opts.passwordFile)
	if err != nil {
		return err
	}

	service, err := cluster.OpenMaster(ctx, db)
	if err != nil {
		return err
	}

	return service.ResetPasskeys(ctx, password)
}

func (opts clusterOptions) masterCommand(ctx context.Context, db *sql.DB) error {
	service, err := cluster.OpenMaster(ctx, db)
	if err != nil {
		return err
	}

	switch opts.command {
	case cmdMaster:
		if err := service.UsePanelPath(ctx, ""); err != nil {
			return err
		}

		if err := service.SetPublicURL(os.Getenv(publicURLEnv)); err != nil {
			return err
		}

		if err := service.SetTrustedProxies(os.Getenv("NETARO_TRUSTED_PROXIES")); err != nil {
			return err
		}

		if *opts.domain != "" {
			var token string
			if *opts.acmeToken != "" {
				token, err = readClusterSecret(*opts.acmeToken)
				if err != nil {
					return err
				}
			}

			return service.RunACME(ctx, *opts.address, *opts.dir, *opts.domain, *opts.acmeEmail, *opts.acmePort, token, *opts.acmeWebroot, *opts.acmeServer, *opts.acmeChallenge)
		}

		return service.Run(ctx, *opts.address, *opts.dir, *opts.cert, *opts.tlsKey, *opts.acmePort, *opts.acmeServer)
	case cmdInvite:
		code, err := service.Invite(ctx, *opts.name)
		if err == nil {
			_, err = fmt.Println(code)
		}

		return err
	case cmdFence:
		if *opts.replicaFile == "" {
			return errors.New("supply --out")
		}

		replica, err := service.Fence(ctx)
		if err != nil {
			return err
		}

		raw, err := json.Marshal(replica)
		if err != nil {
			return err
		}

		return atomicfile.Write(*opts.replicaFile, raw, 0o600)
	}

	return nil
}

func (opts clusterOptions) enrollNode(ctx context.Context, db *sql.DB) error {
	if opts.command == cmdDemote {
		if err := cluster.CheckRecoveryKeyExports(ctx, db, *opts.dir, opts.installationDir); err != nil {
			return err
		}
	}

	var (
		code string
		err  error
	)
	if opts.command == cmdEnroll || *opts.tokenFile != "" {
		code, err = readClusterSecret(*opts.tokenFile)
		if err != nil {
			return err
		}
	}

	if opts.command == cmdDemote {
		return cluster.Demote(ctx, db, *opts.master, *opts.ca, code, *opts.isolated)
	}

	return cluster.SetupNode(ctx, db, *opts.master, *opts.ca, code)
}

func (opts clusterOptions) configureVPN(ctx context.Context, db *sql.DB) error {
	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	local, err := cluster.HasLocalGateway(ctx, db)
	if err != nil {
		return err
	}

	if role != cluster.RoleRouter && role != cluster.RoleSlave && (role != cluster.RoleMaster || opts.command == cmdInitVPN && !local) {
		return errors.New("this command requires an installed VPN role")
	}

	return clusterVPN(ctx, opts.command, *opts.vpnDB, opts.vpnPort, opts.importFile)
}

func (opts clusterOptions) runVPN(ctx context.Context, db *sql.DB, configPath string) error {
	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	if role != cluster.RoleRouter && role != cluster.RoleSlave && role != cluster.RoleMaster {
		return errors.New("this command requires an installed VPN role")
	}

	cfg, err := panel.LoadRouterConfig(configPath)
	if err != nil {
		return err
	}

	local, err := cluster.LocalPanel(ctx, db, role)
	if err != nil {
		return err
	}

	if !local {
		cfg.TLSMode, cfg.Host, cfg.Base = webruntime.TLSOff, "127.0.0.1", ""
	}

	nodePath := *opts.vpnDB
	if nodePath == "" {
		nodePath = filepath.Join(cfg.DataDir, "node.sqlite")
	} else if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create VPN runtime directory: %w", err)
	}

	nodeDB, err := store.Open(nodePath)
	if err != nil {
		return err
	}
	defer cleanup.Close(nodeDB)

	_, err = awg.ManagedVPNPort(ctx, nodeDB)
	switch {
	case err == nil:
		cfg.Discovery.ConfigureManagedVPN()
	case !errors.Is(err, sql.ErrNoRows):
		return err
	case opts.command == cmdCleanupNode:
		savedIngress, err := (awg.Discovery{DataDir: cfg.DataDir, Database: nodeDB}).HasSavedIngress()
		if err != nil {
			return fmt.Errorf("check saved VPN ingress: %w", err)
		}

		if *opts.requireManaged || savedIngress {
			return fmt.Errorf("managed VPN state is missing from %s; restore the node database before retrying cleanup", nodePath)
		}

		if !cfg.Discovery.Demo {
			return nil
		}
	case !cfg.Discovery.Demo:
		return errors.New("VPN configuration is missing from node.sqlite; run cluster init-vpn first")
	}

	p, err := panel.OpenCluster(ctx, cfg, nodeDB)
	if err != nil {
		return err
	}

	if opts.command == cmdCleanupNode {
		return p.Uninstall(ctx)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	reload, stop := reloadRequests(ctx)
	defer stop()

	go forwardReloads(ctx, reload, p)

	if local {
		combined, err := cluster.HasLocalGateway(ctx, db)
		if err != nil {
			return err
		}

		if combined {
			lock, err := cluster.ReserveRole(ctx, *opts.dir)
			if err != nil {
				return err
			}
			defer cleanup.Close(lock)

			master, err := cluster.OpenMaster(ctx, db)
			if err != nil {
				return err
			}

			if err := master.SetPublicURL(os.Getenv(publicURLEnv)); err != nil {
				return err
			}

			if err := master.UsePanelPath(ctx, cfg.Base); err != nil {
				return err
			}

			return p.RunMaster(ctx, master)
		}

		return p.Run(ctx)
	}

	return p.RunVPN(ctx, func(ctx context.Context) error {
		return cluster.WatchVPNRole(ctx, db, *opts.dir, opts.installationDir, p.RunAgent, p.LocalProfileRevoker(db))
	})
}

func (opts clusterOptions) promote(ctx context.Context, db *sql.DB) error {
	secret, err := readClusterSecret(*opts.recoveryKey)
	if err != nil {
		return err
	}

	key, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil {
		return errors.New("invalid recovery key")
	}

	var replica cluster.Replica
	if *opts.replicaFile == "" {
		replica, err = cluster.LatestReplica(ctx, db)
	} else {
		raw, readErr := os.Open(*opts.replicaFile)
		if readErr != nil {
			return readErr
		}
		defer cleanup.Close(raw)

		decoder := json.NewDecoder(raw)

		var supplied *cluster.Replica
		if readErr := decoder.Decode(&supplied); readErr != nil {
			return readErr
		}

		if supplied == nil {
			return errors.New("expected a non-null recovery copy")
		}

		if _, tail := decoder.Token(); tail != io.EOF {
			if tail != nil {
				return fmt.Errorf("read after recovery copy: %w", tail)
			}

			return errors.New("unexpected data after recovery copy")
		}

		replica = *supplied
	}

	if err != nil {
		return err
	}

	var password string

	if *opts.passwordFile != "" {
		if *opts.passwordFile == "-" && *opts.recoveryKey == "-" {
			return errors.New("read the password and recovery key from separate inputs")
		}

		password, err = readClusterSecret(*opts.passwordFile)
		if err != nil {
			return err
		}
	}

	return cluster.Promote(ctx, db, replica, key, password)
}

func clusterVPN(ctx context.Context, command, path string, port *int, imported *string) error {
	if command != cmdInitVPN {
		if _, err := os.Stat(path); err != nil {
			return err
		}
	}

	db, err := store.Open(path)
	if err != nil {
		return err
	}
	defer cleanup.Close(db)

	switch command {
	case cmdInitVPN:
		var raw string

		if *imported != "" {
			var reader io.Reader = os.Stdin

			if *imported != "-" {
				file, err := os.Open(*imported)
				if err != nil {
					return err
				}
				defer cleanup.Close(file)

				reader = file
			}

			const limit = 16 << 20

			value, err := io.ReadAll(io.LimitReader(reader, limit+1))
			if err != nil {
				return err
			}

			if len(value) == 0 || len(value) > limit {
				return errors.New("invalid size for imported AmneziaWG configuration")
			}

			raw = string(value)
		}

		return awg.InitManagedVPN(ctx, db, *port, raw, router.InitialVPNRules(awg.DefaultInterface))
	case cmdPrepareVPN:
		if err := awg.PrepareManagedVPN(ctx, db); err != nil {
			failure := fmt.Errorf("prepare managed VPN: %w", err)
			if _, exited := errors.AsType[*exec.ExitError](err); exited {
				// main propagates the subprocess status without logging it.
				slog.ErrorContext(ctx, "netaro", slog.Any("error", failure))
			}

			return failure
		}

		return nil
	case cmdVPNPort:
		port, err := awg.ManagedVPNPort(ctx, db)
		if err == nil {
			_, err = fmt.Println(port)
		}

		return err
	case cmdResetProtection:
		return panel.ResetProtection(ctx, db)
	case cmdBootGuard:
		if err := awg.GuardManagedVPN(ctx, db); err != nil {
			return fmt.Errorf("prepare host VPN ingress: %w", err)
		}

		return panel.BootProtection(ctx, db)
	}

	return errors.New("unknown VPN command")
}

func writeInitialRecoveryKey(path string, key []byte) error {
	content := base64.RawURLEncoding.EncodeToString(key) + "\n"

	err := atomicfile.Create(path, []byte(content), 0o600)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	// A crash can leave the key file published before SQLite clears the
	// pending export. Never replace a different file on retry.
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}

	if info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() == int64(len(content)) {
		saved, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		if string(saved) == content {
			return atomicfile.SyncParent(path)
		}
	}

	return errors.New("recovery key destination already contains a different file")
}

func readClusterSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("supply a secret file, or - to read stdin")
	}

	var reader io.Reader = os.Stdin

	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer cleanup.Close(file)

		reader = file
	}

	const maxSecretBytes = 4 << 10

	value, err := io.ReadAll(io.LimitReader(reader, maxSecretBytes+1))
	if err != nil {
		return "", err
	}

	if len(value) > maxSecretBytes {
		return "", errors.New("secret is too long")
	}

	return strings.TrimRight(string(value), "\r\n"), nil
}
