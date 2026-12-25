package agent

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestImportedObfuscation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-319ea077fe98"), Epoch: 1})
	secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	raw := "[Interface]\nPrivateKey=" + secret + "\nAddress=10.4.0.2/32\nHeaderProtectionKey=" + secret + "\nS1=12\nS2=12\nS3=12\nS4=12\nI1=<r 8>\nJc=3\n[Peer]\nPublicKey=" + pub + "\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0"
	p, err := domain.ParseExitProfile(domain.ExitAWG, raw)
	check(t, err)
	v := p.Exit
	v.ID, v.Generation, v.Port = uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), 1, 10000
	check(t, a.importProfile(v, []byte(raw)))
	w := newGateway(hostRuntime{n: a})
	v.Disabled = true
	st, err := a.applyResource(w, v, nil, map[uuid.UUID]bool{}, 1)
	check(t, err)
	if !st.ProtectedHeader || strings.Contains(st.AWGProfile, secret) || !strings.Contains(st.AWGProfile, `"Jc":"3"`) {
		t.Fatal("incorrect public options")
	}
	old := v
	form := url.Values{"jc": {"5"}, "s1": {"12"}, "s2": {"12"}, "s3": {"12"}, "s4": {"12"}, "i5": {"<b 0xaaff><r 2>"}, "rekeytimeout": {"4-6"}}
	check(t, v.EditObfuscation(form.Get))
	v.Generation++
	if sameListener(v, old) || v.ProfileVersion() != old.ProfileVersion() {
		t.Fatal("incorrect listener or profile revision")
	}
	params, err := w.wg.params(v.Link())
	check(t, err)
	for _, line := range []string{"HeaderProtectionKey = " + secret, "Jc = 5", "I5 = <b 0xaaff><r 2>", "RekeyTimeout = 4-6"} {
		if !strings.Contains(params, line) {
			t.Fatal("option missing")
		}
	}
	if strings.Contains(params, "I1 =") || strings.Contains(v.AWGOptions, secret) {
		t.Fatal("old signature or secret in public options")
	}
}

func TestServerObfuscation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-319ea077fe98"), Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-c0f0ad2c21d3"), Kind: domain.KindAWG31, Disabled: true}
	before, err := w.wg.params(v.Link())
	check(t, err)
	form := url.Values{"jc": {"6"}, "jmin": {"8"}, "jmax": {"52"}, "i2": {"<t>"}, "randomtrailers": {"off"}, "rotateheader": {"on"}}
	check(t, v.EditObfuscation(form.Get))
	after, err := w.wg.params(v.Link())
	check(t, err)
	_, aKey := awgFields(before)
	fields, bKey := awgFields(after)
	if aKey == bKey || bKey == "" || fields["Jc"] != "6" || fields["RandomTrailers"] != "off" || fields["I2"] != "<t>" || fields["RekeyTimeout"] != "3-7" {
		t.Fatal("server parameters not applied")
	}
	again, err := w.wg.params(v.Link())
	check(t, err)
	if again != after {
		t.Fatal("unexpected key rotation")
	}
}

func TestAWGClientProfileSettings(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-319ea077fe98"), Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	server := domain.Resource{Kind: domain.KindAWG31, ID: uuid.MustParse("018f0000-0000-7000-8000-c0f0ad2c21d3"), Endpoint: "192.0.2.1", Port: 51820, ClientMTU: 1376, ClientKeepalive: 25, ClientKeepaliveMax: 35, AWGOptions: `{"I1":"<r 4>","RandomTrailers":"off"}`}
	client := domain.Resource{Kind: domain.KindProfile, ID: uuid.MustParse("018f0000-0000-7000-8000-0426edc5034c"), KeyGeneration: 1, Address: "10.4.0.2"}
	for _, id := range []storageKey{entityKey(server.ID), entityKey(client.ID)} {
		_, err := w.key(id, 1, true)
		check(t, err)
	}
	render := func() string {
		return a.renderProfile(&syncwire.Ticket{}, client, server, domain.PolicyConfig{}, &syncwire.Transfer{}).File
	}
	file := render()
	for _, line := range []string{"MTU = 1376", "PersistentKeepalive = 25-35", "I1 = <r 4>", "RandomTrailers = off"} {
		if !strings.Contains(file, "\n"+line+"\n") {
			t.Fatal("missing", line)
		}
	}
	server.ClientKeepaliveMax = 0
	if !strings.Contains(render(), "PersistentKeepalive = 25\n") {
		t.Fatal("single interval lost")
	}
	server.ClientKeepalive = 0
	if strings.Contains(render(), "PersistentKeepalive") {
		t.Fatal("keepalive should be omitted")
	}
}
