package awg

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg/config"
)

// Server defaults and client metadata filename.
const (
	DefaultPort         = 51820
	DefaultSubnet       = "10.8.1.0/24"
	ClientsTableFile    = "clientsTable"
	ServerPublicKeyFile = "wireguard_server_public_key.key"
	PresharedKeyFile    = "wireguard_psk.key"
	configExtension     = ".conf"
)

// Init initializes an AmneziaWG server configuration.
func Init(dir, iface string, port int, subnet string, container bool, engine string) error {
	if !config.ValidInterface(iface) {
		return errors.New("invalid interface or listen port")
	}

	if engine != "" && engine != EngineGo {
		return errors.New("invalid initial AmneziaWG engine")
	}

	network, err := initialNetwork(port, subnet)
	if err != nil {
		return err
	}

	path := filepath.Join(dir, iface+configExtension)
	if info, err := os.Stat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("AWG configuration path is not a regular file")
		}

		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	c, pub := generateConfig(port, network, container)

	files := map[string]string{
		"wireguard_server_private_key.key": c.Get(config.FieldPrivateKey) + "\n", ServerPublicKeyFile: pub + "\n",
		PresharedKeyFile: config.PSK() + "\n", ClientsTableFile: "[]\n",
	}
	if engine == EngineGo {
		files[iface+engineMarkerSuffix] = EngineGo + "\n"
	}

	for name, content := range files {
		if err := atomicfile.Write(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}

	return atomicfile.Write(path, []byte(c.Render(false)), 0o600)
}

func initialNetwork(port int, subnet string) (netip.Prefix, error) {
	if !config.ValidPort(port) {
		return netip.Prefix{}, errors.New("invalid AWG listen port")
	}

	p, err := netip.ParsePrefix(subnet)
	if err != nil || !config.ValidServerSubnet(p) {
		return netip.Prefix{}, errors.New("srv.bad_subnet")
	}

	return p, nil
}

func generateConfig(port int, p netip.Prefix, container bool) (*config.Config, string) {
	priv, pub := config.Keys()

	ip := p.Masked().Addr().Next()
	if container {
		ip = p.Masked().Addr()
	}

	c := config.Parse("[Interface]\n")
	c.Set(config.FieldPrivateKey, priv)
	c.Set(config.FieldAddress, netip.PrefixFrom(ip, p.Bits()).String())
	c.Set(config.FieldListenPort, strconv.Itoa(port))

	parameters := config.GenerateParams()
	for _, key := range config.Parameters() {
		c.Set(key, parameters[key])
	}

	return c, pub
}
