package webruntime

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

// TLSOff selects a listener without TLS.
const TLSOff = "off"

const configName = "listener.json"

// Config holds the web process settings.
type Config struct {
	Host, Port, Base, TLSMode string
}

// PublishConfig exposes only the HTTP listener settings to the web process.
func PublishConfig(dir string, cfg Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}

	return atomicfile.Write(filepath.Join(dir, configName), raw, 0o640)
}

// ReadConfig loads the published web settings from dir.
func ReadConfig(dir string) (Config, error) {
	file, err := os.Open(filepath.Join(dir, configName)) //nolint:gosec // The filename is constant and the directory comes from local startup configuration.
	if err != nil {
		return Config{}, err
	}
	defer cleanup.Close(file)

	return data.DecodeBounded[Config](file, 16<<10)
}
