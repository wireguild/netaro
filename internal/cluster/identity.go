package cluster

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"slices"
)

func clusterKeyExchanges() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
}

func masterKeyExchanges() []tls.CurveID {
	// The HTTPS listener also serves browsers, which can use classical groups.
	return append(clusterKeyExchanges(), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)
}

func nodeSigner(raw []byte) (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
}

func nodeKeyID(public crypto.PublicKey) string {
	if key, ok := public.(*mldsa.PublicKey); ok && key.Parameters() == mldsa.MLDSA65() {
		return tokenDigest("ml-dsa-65:" + string(key.Bytes()))
	}

	return ""
}

func hybridClusterCurve(curve tls.CurveID) bool {
	return slices.Contains(clusterKeyExchanges(), curve)
}
