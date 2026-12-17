package proxy

import (
	"encoding/binary"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/router/dnshistory"
)

func (d *dnsResolver) recordQuery(started time.Time, client string, q dnsmessage.Question, tcp, cached, blocked bool, answer []byte) {
	elapsed := time.Since(started)

	transport := "UDP"
	if tcp {
		transport = "TCP"
	}

	kind, known := strings.CutPrefix(q.Type.String(), "Type")
	if !known {
		kind = "TYPE" + strconv.Itoa(int(q.Type))
	}

	d.history.Add(dnshistory.Entry{
		AtMS: started.UnixMilli(), Client: client, Domain: strings.ToLower(q.Name.String()),
		Type: kind, Transport: transport, Response: dnsHistoryResponse(answer),
		DurationUS: elapsed.Microseconds(), Cached: cached, Blocked: blocked,
	})
}

func dnsHistoryResponse(answer []byte) string {
	var parser dnsmessage.Parser

	header, err := parser.Start(answer)
	if err != nil {
		return "NO_RESPONSE"
	}

	code := header.RCode

	if binary.BigEndian.Uint16(answer[10:dnsHeaderSize]) != 0 &&
		parser.SkipAllQuestions() == nil && parser.SkipAllAnswers() == nil && parser.SkipAllAuthorities() == nil {
		for item, err := parser.AdditionalHeader(); err == nil; item, err = parser.AdditionalHeader() {
			if item.Type == dnsmessage.TypeOPT {
				code = item.ExtendedRCode(code)
				break
			}

			if parser.SkipAdditional() != nil {
				break
			}
		}
	}

	switch code {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	case dnsBadEDNSVersion:
		return "BADVERS"
	default:
		return "RCODE" + strconv.Itoa(int(code))
	}
}
