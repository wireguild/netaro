package master

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Master) changeError(r *http.Request, c Change) string {
	if r.URL.Path == apiPath {
		return "invalid change or revision"
	}

	var rev int
	if err := n.RegisteredRevision(r.Context(), c.Gateway).Scan(&rev); err != nil || rev != c.Revision {
		return "Шлюз недоступен или ревизия изменилась. Обновите страницу и повторите действие."
	}

	if c.Action == domain.PortField || c.Action == ActionListener || c.Action == domain.ActionCreate && c.Resource.IsInstance() {
		return "Изменение отклонено. Проверьте IP-адрес, порт и резервные назначения. Для изменения параметров подключения остановите сервер."
	}

	return "Изменение отклонено. Проверьте параметры операции, состояние и связи выбранных ресурсов."
}

func (c *Change) PanelOptions(f func(string) string) error {
	if c.Action == actionObfuscation {
		if f("replace") != c.Action {
			return domain.ErrInvalid
		}

		c.awgForm = f

		return nil
	}
	// Older generic forms submitted empty listener and IPv6 fields when changing just the port.
	if (c.Action == editExit || c.Action == ActionListener || c.Action == ActionIPv6 || c.Action == domain.KindPolicy) && f("replace") != c.Action {
		return errors.New("обновите страницу и используйте форму редактирования выбранного ресурса")
	}

	if raw := strings.TrimSpace(f("batch")); raw != "" && domain.DecodeMessage(strings.NewReader(raw), &c.Batch) != nil {
		return errors.New("проверьте массив дополнительных операций Batch")
	}

	if c.Action == setPanelAccess {
		c.Resource.PanelAccess = f("panelaccess") == "on"
		return nil
	}

	if c.Action == domain.ActionCreate && c.Resource.Kind == domain.KindProfile {
		if f("policy") == "+" {
			if c.Batch != nil || c.displayName == "" {
				return domain.ErrInvalid
			}

			c.createDirectPolicy = true
		}

		if f("device") == "+" {
			return c.addClientParents(f)
		}
	}

	if c.Action == domain.KindPolicy || c.Action == domain.ActionCreate && c.Resource.Kind == domain.KindPolicy {
		return readPolicy(&c.Resource, f)
	}

	return c.readExitOptions(f)
}

func (c *Change) readExitOptions(f func(string) string) error {
	if c.Action == domain.ActionCreate || c.Action == editExit {
		url, err := domain.ExitCheckURL(f("checkurl"))
		if err != nil {
			return errors.New("проверьте адрес проверки выхода. Укажите HTTP или HTTPS без логина, пароля и параметров запроса")
		}

		c.Resource.CheckURL = url
		for key, dst := range map[string]*int{"checkseconds": &c.Resource.CheckSeconds, "failurethreshold": &c.Resource.FailureThreshold} {
			if raw := f(key); raw != "" {
				value, e := strconv.Atoi(raw)
				if e != nil {
					return domain.ErrInvalid
				}

				*dst = value
			}
		}
	}

	if (c.Action == domain.ActionCreate || c.Action == editExit) && c.Resource.Kind == domain.ExitWARP && f("reserved") != "" {
		if domain.DecodeMessage(strings.NewReader(f("reserved")), &c.Resource.Reserved) != nil {
			return errors.New("WARP Reserved требует ровно три целых числа от 0 до 255 в массиве JSON")
		}
	}

	return nil
}

// The console uses "+" for a new record. Keep the profile last so it
// inherits access from its device within the same revision and transaction.
func (c *Change) addClientParents(f func(string) string) error {
	if c.Batch != nil || c.displayName == "" || f("owner") != "+" && !domain.IsID(c.Owner) {
		return domain.ErrInvalid
	}

	parent := func(action, key string) Change {
		name := strings.TrimSpace(f(key))
		if name == "" {
			name = c.displayName
		}

		return Change{Action: action, Resource: domain.Resource{ID: domain.NewID()}, displayName: name}
	}

	device := parent(deviceAction, "devicename")
	device.Owner = c.Owner
	c.Resource.Device = device.Resource.ID

	if !validName(device.displayName) {
		return domain.ErrInvalid
	}

	first := device
	rest := []Change{*c}

	if f("owner") == "+" {
		first = parent(domain.UserField, "username")
		if !validName(first.displayName) {
			return domain.ErrInvalid
		}

		device.Owner = first.Resource.ID
		rest = []Change{device, *c}
	}

	first.createdID = c.createdID
	first.Gateway, first.Revision, first.Batch = c.Gateway, c.Revision, rest
	*c = first

	return nil
}

func readPolicy(v *domain.Resource, f func(string) string) error {
	switch f("transport") {
	case "", domain.TransportUDP, domain.TransportTCP, transportDoT, transportDoH:
	default:
		return domain.ErrInvalid
	}

	v.Outbound = strings.TrimSpace(f("outbound"))
	v.DNS = strings.TrimSpace(f("dns"))
	v.DNSExit = domain.Route(strings.TrimSpace(f("dnsexit")))

	v.DockerClients = f("dockerclients") == "on"
	v.Strict = f("strict") == "on"
	v.ClientDNS = f("clientdns") == "on"
	v.DNSRedirect = f("dnsredirect") == "on"
	v.DNSHistory = f("dnshistory") == "on"
	v.DNSFallback = strings.TrimSpace(f("dnsfallback"))

	v.DNSTCP = f("dnstcp") == "on" || f("transport") == domain.TransportTCP

	v.DNSTLS = f("transport") == transportDoT

	v.DNSHTTPS = f("transport") == transportDoH
	if v.EncryptedDNS() {
		v.DNSTLSName = strings.TrimSpace(f("dnstlsname"))
		if v.DNSFallback != "" {
			v.DNSFallbackTLSName = strings.TrimSpace(f("dnsfallbacktlsname"))
		}
	}

	for key, dst := range map[string]*int{"downloadkb": &v.DownloadKB, "dnsttl": &v.DNSTTL, "dnstimeout": &v.DNSTimeout} {
		if raw := f(key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				return domain.ErrInvalid
			}

			*dst = n
		}
	}

	v.RequireDomain = f("requireDomain") == "on"

	v.Balance = f("balance") == "on"
	v.DefaultBalance = f("defaultbalance")

	if raw := f("ratekb"); raw != "" {
		rate, err := strconv.Atoi(raw)
		if err != nil || rate < 0 {
			return errors.New("введите целое неотрицательное ограничение скорости")
		}

		v.RateKB = rate
	}

	for _, field := range []struct {
		name string
		dst  any
	}{{"rules", &v.Rules}, {"rulesets", &v.RuleSets}, {"domains", &v.Domains}, {"groups", &v.Groups}, {"balancefallbacks", &v.BalanceFallbacks}} {
		if raw := strings.TrimSpace(f(field.name)); raw != "" && domain.DecodeMessage(strings.NewReader(raw), field.dst) != nil {
			return errors.New("проверьте JSON в поле " + field.name)
		}
	}

	if f("prefix") != "" || f("exit") != "" {
		if f("prefix") == "" || f("exit") == "" || f("rules") != "" {
			return errors.New("укажите либо одну пару назначения и выхода, либо массив Rules")
		}

		v.Rules = []domain.Rule{{Destination: f("prefix"), Exit: domain.Route(f("exit"))}}
	}

	return nil
}
