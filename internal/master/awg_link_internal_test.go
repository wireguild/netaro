package master

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestAWGLinkImportAndReplacement(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	client := "[Interface]\nAddress=10.4.0.2/32\nPrivateKey=" + key + "\nHeaderProtectionKey=" + key + "\nRekeyAfterTime=100-120\n[Peer]\nPublicKey=" + key + "\nPresharedKey=" + key + "\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=25-35"
	last, e := json.Marshal(map[string]string{"config": client, "mtu": "1376"})
	if e != nil {
		t.Fatal(e)
	}
	data, e := json.Marshal(map[string]any{"defaultContainer": "amnezia-awg2", "containers": []any{map[string]any{"container": "amnezia-awg2", "awg": map[string]string{"last_config": string(last), "protocol_version": "3.1"}}}, "description": "not for the agent"})
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	writer := zlib.NewWriter(&buf)
	if _, e = writer.Write(data); e != nil {
		t.Fatal(e)
	}
	if e = writer.Close(); e != nil {
		t.Fatal(e)
	}
	packed := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	for _, bad := range [][]byte{
		append(binary.BigEndian.AppendUint32(nil, domain.MaxExitProfile+1), buf.Bytes()...),
		append(binary.BigEndian.AppendUint32(nil, 1), buf.Bytes()...),
		append(packed, buf.Bytes()[:buf.Len()-1]...),
		append(append(packed, buf.Bytes()...), 0),
	} {
		if _, _, err := domain.ParseExitImport(domain.ExitAWG, "vpn://"+base64.RawURLEncoding.EncodeToString(bad)); err == nil {
			t.Fatal("invalid compressed export accepted")
		}
	}
	raw := "vpn://" + base64.RawURLEncoding.EncodeToString(append(packed, buf.Bytes()...))
	p, config, e := domain.ParseExitImport(domain.ExitAWG, raw)
	if e != nil || p.Keepalive != "25-35" || p.MTU != 1376 || !strings.Contains(p.Parameters, "headerprotectionkey") || p.PSK == "" {
		t.Fatal("decode", e)
	}
	n := testPanel(t)
	if _, e = n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); e != nil {
		t.Fatal(e)
	}
	modernGateways(t, n)
	var id string
	for i, action := range []string{"import-awg", "replace-exit-profile"} {
		form := url.Values{"action": {action}, "kind": {domain.ExitAWG}, "name": {"test"}, "gateway": {fixtureGwID.String()}, "revision": {strconv.Itoa(i)}, "id": {id}, "config": {raw}}
		send := func() *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			testsession.Authenticate(t, n.ServeAdmin, n.Admin, req)
			resp := httptest.NewRecorder()
			n.ServeAdmin(resp, req)
			return resp
		}
		if i == 1 {
			form.Set("requireipv6", "1")
			if resp := send(); resp.Code != 400 || resp.Header().Get("X-Missing-Ipv6") != "1" {
				t.Fatal("IPv4-only replacement accepted", resp.Code)
			}
			config = strings.Replace(config, "10.4.0.2/32", "10.4.0.2/32,fd77::2/128", 1)
			form.Set("config", config)
		}
		resp := send()
		if resp.Code != 204 {
			t.Fatal(action, resp.Code)
		}
		tx, e := n.DB.BeginTx(t.Context(), nil)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback() }()
		s, e := nodestore.ReadResources(tx, fixtureGwID)
		if e != nil || len(s.Items) != 1 || s.Validate() != nil {
			t.Fatal("snapshot")
		}
		v := s.Items[0]
		if v.Endpoint != p.Exit.Endpoint || !v.ImportedAWG || v.Generation != i+1 || i == 1 && (v.ID.String() != id || v.PreviousExit == nil) {
			t.Fatal("wrong settings")
		}
		if i == 1 {
			policy := domain.PolicyConfig{Rules: []domain.Rule{{Destination: domain.DefaultIPv6, Exit: domain.Route(id)}}}
			if got := policy.Trace(netip.MustParseAddr("2a00:1450:4017:823::200e"), uuid.Nil(), map[uuid.UUID]domain.Resource{domain.LookupID(id): v}, nil); got.Exit != domain.Route(id) {
				t.Fatal("IPv6 still blocked after profile replacement", got)
			}
		}
		id = v.ID.String()
		jobs, e := operations(tx, fixtureGwID, true)
		if e != nil || len(jobs) != 1 {
			t.Fatal(fixtureJobID)
		}
		j := jobs[0]
		n.attachInput(fixtureGwID, &j)
		if string(j.Input) != config || strings.Contains(config, "not for the agent") || strings.Contains(config, "vpn://") {
			t.Fatal("delivery")
		}
		if _, err := domain.ParseExitProfile(v.Kind, string(j.Input)); err != nil {
			t.Fatal(err)
		}
		j.Input = nil
		j.Result = syncwire.JobDone
		if _, e = acceptReceipt(tx, fixtureGwID, &j); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
		t.Log(action, "OK")
	}
}
