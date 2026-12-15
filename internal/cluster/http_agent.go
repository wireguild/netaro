package cluster

import (
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

func nodeIdentity(r *http.Request) string {
	if r.TLS == nil || !hybridClusterCurve(r.TLS.CurveID) || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}

	cert := r.TLS.PeerCertificates[0]
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return ""
	}

	return nodeKeyID(cert.PublicKey)
}

func (m *Master) enrollmentHTTP(w http.ResponseWriter, r *http.Request) {
	id := nodeIdentity(r)
	if id == "" {
		http.Error(w, "node certificate and hybrid TLS key exchange required", http.StatusForbidden)
		return
	}

	const maxEnrollmentBytes = 4 << 10

	body, err := data.DecodeBounded[struct {
		Code string `json:"code"`
	}](r.Body, maxEnrollmentBytes)
	if err != nil {
		http.Error(w, "invalid enrollment request", http.StatusBadRequest)
		return
	}

	reply, err := m.enroll(r.Context(), id, body.Code)
	if err != nil {
		clusterError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, reply)
}

func (m *Master) syncHTTP(w http.ResponseWriter, r *http.Request) {
	id := nodeIdentity(r)
	if id == "" {
		http.Error(w, "node certificate and hybrid TLS key exchange required", http.StatusForbidden)
		return
	}

	if err := m.checkNodeAccess(r.Context(), id); err != nil {
		clusterError(w, err)
		return
	}

	release, admitted := m.admitSyncBody(id)
	if !admitted {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "node sync is busy", http.StatusServiceUnavailable)

		return
	}

	report, err := data.DecodeBounded[Report](r.Body, maxPayload*2)
	if err != nil {
		release()
		http.Error(w, "invalid node report", http.StatusBadRequest)

		return
	}

	reply, err := m.sync(r.Context(), id, report, release)
	if err != nil {
		clusterError(w, err)
		return
	}

	if err := m.checkNodeAccess(r.Context(), id); err != nil {
		clusterError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, reply)
}
