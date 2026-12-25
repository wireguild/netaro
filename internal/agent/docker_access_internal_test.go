package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestDockerAccess(t *testing.T) {
	index := example().ByID()
	client := index[fixtureClientID]
	client.Address6 = "fd00::2"
	index[fixtureClientID] = client
	id := strings.Repeat("a", 64)
	inspect := fmt.Sprintf(`{"Networks":{"demo":{"NetworkID":"%s","IPAddress":"172.18.0.2","GlobalIPv6Address":"fd01::2"}},"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"127.0.0.1","HostPort":"8081"}],"53/udp":[{"HostIp":"192.0.2.1","HostPort":"5353"},{"HostIp":"::","HostPort":"5354"}],"22/tcp":null,"443/tcp":[{"HostIp":"::1","HostPort":"8443"},{"HostIp":"::","HostPort":""}]}}`, id)
	w := router{hostRuntime: &hostRuntime{execute: func(_ string, tool string, args ...string) (string, error) {
		switch tool + " " + args[0] {
		case "docker network":
			return "aaaaaaaaaaaa demo\nbbbbbbbbbbbb bridge", nil
		case "docker ps":
			return id, nil
		case "docker container":
			if inspect == "" {
				return "", errors.New("container removed")
			}
			return inspect, nil
		case "ip -j":
			return `[{"addr_info":[{"local":"127.0.0.1"},{"local":"::1"},{"local":"192.0.2.1"},{"local":"192.0.2.2"},{"local":"2001:db8::1"}]}]`, nil
		}
		t.Fatalf("unexpected %s %v", tool, args)
		return "", nil
	}}}
	render := func() string {
		var chains strings.Builder
		access := w.dockerAccess(&chains, index, nil)
		return chains.String() + "chain transit { type filter hook forward priority -5;\n" + access + "}\n"
	}
	rules := render()
	for _, want := range []string{
		`oifname "br-aaaaaaaaaaaa" ip daddr 172.18.0.2 tcp dport 80 ct status dnat ct original ip daddr 192.0.2.1 ct original proto-dst 8080 accept`,
		"ct original ip daddr 192.0.2.2 ct original proto-dst 8080 accept",
		"udp dport 53 ct status dnat ct original ip daddr 192.0.2.1 ct original proto-dst 5353 accept",
		"ip6 daddr fd01::2 udp dport 53 ct status dnat ct original ip6 daddr 2001:db8::1 ct original proto-dst 5354 accept",
		"ip saddr 10.77.0.2 meta mark 0 iifname . ip saddr @direct jump docker_ports",
		"@direct6 jump docker_ports", "counter drop", `iifname @gateways oifname { "br-aaaaaaaaaaaa", "docker0" } jump docker_clients`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in %s", want, rules)
		}
	}
	if strings.Count(rules, " accept") != 4 || strings.Contains(rules, "@direct accept") {
		t.Fatal(rules)
	}
	if os.Getenv("NETARO_ISOLATED") == "yes" {
		_, err := runTool("table inet docker_access_test {\nset gateways { type ifname; }\nset direct { type ifname . ipv4_addr; }\nset direct6 { type ifname . ipv6_addr; }\n"+rules+"}\n", "nft", "-c", "-f", "-")
		check(t, err)
	}
	inspect = ""
	if rules = render(); strings.Contains(rules, "accept") || !strings.Contains(rules, "drop") {
		t.Fatal(rules)
	}
	policy := index[fixtureAllowID]
	policy.DockerClients = true
	index[fixtureAllowID] = policy
	if rules = render(); !strings.Contains(rules, "@direct accept") || !strings.Contains(rules, "@direct6 accept") {
		t.Fatal(rules)
	}
	policy.RequireDomain = true
	index[fixtureAllowID] = policy
	if rules = render(); strings.Contains(rules, "accept") {
		t.Fatal(rules)
	}
}
