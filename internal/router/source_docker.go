package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
)

const sourceDockerNetworkPrefix = "zz-awgr-out-"

const (
	sourceDockerLabel = "netaro.source.container"
	sourceDockerIP    = "com.docker.network.host_ipv4"
)

type dockerSourceSetup struct {
	t          *awg.Target
	configured map[string]bool
	stage      bool
	get        func() map[string]any
	api        func(string, string, any, any) error
	drop       func(string)
	attached   map[string]any
	result     map[string]SourceRoute
}

func (e *Engine) dockerSources(ctx context.Context, t *awg.Target, slots map[string]int, configured map[string]bool, wanted map[string]SourceRoute, stage bool) map[string]SourceRoute {
	result := map[string]SourceRoute{}

	var info data.Object

	ctPath := "/containers/" + url.PathEscape(t.Name) + "/json"
	get := func() map[string]any {
		if dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, ctPath, nil, &info) != nil {
			return nil
		}

		return data.Map(data.Map(info["NetworkSettings"])["Networks"])
	}

	attached := get()
	if attached == nil {
		return result
	}

	if data.Map(info["HostConfig"])["NetworkMode"] == "host" {
		for ip, n := range slots {
			if s := wanted[ip]; configured[ip] && s.Interface != "" {
				s.Number = n
				s.prepared = prepareSource(ctx, t, s, s.gateway, stage) == nil
				result[ip] = s
			}
		}

		return result
	}

	api := func(method, path string, in, out any) error {
		return dockerapi.Do(ctx, t.DockerSocket, method, path, in, out)
	}
	drop := func(name string) {
		path := "/networks/" + url.PathEscape(name)
		if attached[name] != nil {
			_ = api(http.MethodPost, path+"/disconnect", data.Object{fieldContainer: t.Name, "Force": true}, nil)

			delete(attached, name)
		}

		_ = api(http.MethodDelete, path, nil, nil)
	}

	network := dockerSourceSetup{t: t, configured: configured, stage: stage, get: get, api: api, drop: drop, attached: attached, result: result}
	for ip, n := range slots {
		if !network.attach(ctx, ip, n) {
			return result
		}
	}

	return result
}

func tidySourceNetworks(ctx context.Context, t *awg.Target, slots map[string]int) error {
	want := map[string]bool{}
	for _, i := range slots {
		want[sourceDockName(t.Name, i)] = true
	}

	filter := fmt.Sprintf("{\"label\":[%q]}", sourceDockerLabel+"="+t.Name)

	var nets []data.Object
	if err := dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, "/networks?filters="+url.QueryEscape(filter), nil, &nets); err != nil {
		return err
	}

	var problems []error

	for _, row := range nets {
		name := data.String(row["Name"])
		if name == "" || want[name] || !strings.HasPrefix(name, sourceDockerNetworkPrefix) ||
			data.Map(row["Labels"])[sourceDockerLabel] != t.Name {
			continue
		}

		path := "/networks/" + url.PathEscape(name)

		_ = dockerapi.Do(ctx, t.DockerSocket, http.MethodPost, path+"/disconnect", data.Object{fieldContainer: t.Name, "Force": true}, nil)
		if err := dockerapi.Do(ctx, t.DockerSocket, http.MethodDelete, path, nil, nil); err != nil {
			var status *dockerapi.StatusError
			if !errors.As(err, &status) || status.StatusCode != http.StatusNotFound {
				problems = append(problems, err)
			}
		}
	}

	return errors.Join(problems...)
}

func netRows(ctx context.Context, t *awg.Target, args ...string) []data.Object {
	return netRowsFor(ctx, t, "-4", args...)
}

func netRowsFor(ctx context.Context, t *awg.Target, family string, args ...string) []data.Object {
	rows, _ := readNetRowsFor(ctx, t, family, args...)
	return rows
}

func readNetRowsFor(ctx context.Context, t *awg.Target, family string, args ...string) ([]data.Object, error) {
	raw, err := t.Net(ctx, "", append([]string{"ip", "-j", family}, args...)...)
	if err != nil {
		return nil, err
	}

	doc, err := data.Decode(bytes.NewBufferString("{\"rows\":" + raw + "}"))
	if err != nil {
		return nil, err
	}

	if _, ok := doc["rows"].([]any); !ok {
		return nil, errors.New("invalid iproute2 response: expected an array")
	}

	return data.Rows(doc["rows"]), nil
}

func defaultIPv4Route(ctx context.Context, t *awg.Target) data.Object {
	return defaultRouteFor(ctx, t, "-4", "")
}

func defaultRouteFor(ctx context.Context, t *awg.Target, family, device string) data.Object {
	args := []string{tokenRoute, tokenShow}
	if device != "" {
		// iproute2 can omit dev from JSON when filtering by interface.
		args = append(args, "default")
	}

	for _, route := range netRowsFor(ctx, t, family, args...) {
		dev := data.String(route["dev"])
		if route["dst"] == "default" && config.ValidInterface(dev) && (device == "" || dev == device) {
			return route
		}
	}

	return nil
}

func sourceDockName(container string, n int) string {
	sum := sha256.Sum256([]byte(container))
	return fmt.Sprintf("%s%x-%d", sourceDockerNetworkPrefix, sum[:4], n)
}

func (d *dockerSourceSetup) attach(ctx context.Context, ip string, n int) bool {
	family := sourceFamily(ip)
	wan := defaultRouteFor(ctx, d.t, family, "")
	dev, gateway := data.String(wan["dev"]), data.String(wan["gateway"])

	option, ipField, gatewayField := sourceDockerIP, "IPAddress", "Gateway"
	if family == "-6" {
		option, ipField, gatewayField = "com.docker.network.host_ipv6", "GlobalIPv6Address", "IPv6Gateway"
	}

	independentDefault := dev != ""

	if family == "-6" && gateway != "" {
		for name, raw := range d.attached {
			if strings.HasPrefix(name, sourceDockerNetworkPrefix) && data.Map(raw)[gatewayField] == gateway {
				independentDefault = false
				break
			}
		}
	}

	name := sourceDockName(d.t.Name, n)
	path := "/networks/" + url.PathEscape(name)

	if !d.ensureNetwork(ip, name, path, option, family, dev) {
		return true
	}

	if d.attached[name] == nil {
		if d.stage || family == "-4" && dev == "" {
			return true
		}

		var previous4 data.Object
		if family == "-6" {
			previous4 = defaultIPv4Route(ctx, d.t)
		}

		body := data.Object{fieldContainer: d.t.Name, "EndpointConfig": data.Object{"GwPriority": -1000}}
		if d.api(http.MethodPost, path+"/connect", body, nil) != nil {
			return true
		}

		after := defaultRouteFor(ctx, d.t, family, "")
		changedDefault := independentDefault && (after["dev"] != dev || data.String(after["gateway"]) != gateway)

		if family == "-6" {
			next4 := defaultIPv4Route(ctx, d.t)
			changedDefault = changedDefault || next4["dev"] != previous4["dev"] || next4["gateway"] != previous4["gateway"]
		}

		if changedDefault {
			d.attached[name] = data.Object{}
			d.drop(name)

			return true
		}

		updated := d.get()
		if updated == nil {
			return false
		}

		clear(d.attached)
		maps.Copy(d.attached, updated)
	}

	d.prepare(ctx, ip, n, name, ipField, gatewayField, family, dev, gateway, independentDefault)

	return true
}

func (d *dockerSourceSetup) ensureNetwork(ip, name, path, option, family, dev string) bool {
	var known data.Object

	err := d.api(http.MethodGet, path, nil, &known)
	if err == nil {
		owner := data.Map(known["Labels"])[sourceDockerLabel]
		if owner != d.t.Name {
			return false
		}

		if data.Map(known["Options"])[option] != ip || !d.configured[ip] {
			if d.stage {
				return false
			}

			d.drop(name)

			known = nil
		}
	}

	if !d.configured[ip] {
		return false
	}

	if known == nil {
		if d.stage || family == "-4" && dev == "" {
			return false
		}

		body := data.Object{
			"Name": name, "Driver": "bridge", "Options": data.Object{option: ip},
			"Labels": data.Object{sourceDockerLabel: d.t.Name, "netaro.source.addr": ip},
		}
		if family == "-6" {
			body["EnableIPv6"], body["EnableIPv4"] = true, false
		}

		if d.api(http.MethodPost, "/networks/create", body, nil) != nil {
			return false
		}
	}

	return true
}

func (d *dockerSourceSetup) prepare(ctx context.Context, ip string, n int, name, ipField, gatewayField, family, dev, gateway string, independentDefault bool) {
	ep := data.Map(d.attached[name])
	ipIn, gw := data.String(ep[ipField]), data.String(ep[gatewayField])

	var (
		iface string
		index int
	)

	for _, row := range netRowsFor(ctx, d.t, family, "addr", tokenShow) {
		for _, address := range data.Rows(row["addr_info"]) {
			if address["local"] == ipIn {
				iface = data.String(row["ifname"])
				index = int(data.Number(row["ifindex"]))

				break
			}
		}
	}

	if independentDefault && (iface == dev || gw != "" && gw == gateway) {
		if d.stage {
			return
		}

		d.drop(name)

		return
	}

	if ipIn != "" && gw != "" && config.ValidInterface(iface) {
		s := SourceRoute{IP: ip, LocalIP: ipIn, Interface: iface, Number: n, gateway: gw, ifIndex: index}
		s.prepared = prepareSource(ctx, d.t, s, gw, d.stage) == nil
		d.result[ip] = s
	}
}
