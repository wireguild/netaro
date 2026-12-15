package state

import (
	"errors"
	"fmt"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
)

var errMissingState = errors.New("state must be an object")

// Validate checks the structure and identifiers of a decoded state without
// applying defaults or changing the state.
func Validate(state data.Object) error {
	if state == nil {
		return errMissingState
	}

	if err := validateIDs(state); err != nil {
		return err
	}

	return validateState(state)
}

func validateIDs(state data.Object) error {
	if err := validateIDRows(state, "lists", "lists"); err != nil {
		return err
	}

	if err := validateIDRows(state, keyUpstreams, keyUpstreams); err != nil {
		return err
	}

	if err := validateIDRows(data.Map(state["routing"]), "rules", "routing.rules"); err != nil {
		return err
	}

	for key, value := range data.Map(state["clients"]) {
		if err := validateIDRows(data.Map(value), "rules", "clients."+key+".rules"); err != nil {
			return err
		}
	}

	return nil
}

func validateIDRows(parent data.Object, key, path string) error {
	seen := map[string]bool{}

	return validateRows(parent, key, path, func(row data.Object, path string) error {
		rowID := data.String(row["id"])
		if !routeid.Valid(rowID) {
			return fmt.Errorf("%s.id is invalid", path)
		}

		if seen[rowID] {
			return fmt.Errorf("%s.id is duplicated", path)
		}

		seen[rowID] = true

		if key == keyUpstreams {
			if own, present := row["own_list"]; present && own != "" && !routeid.Valid(data.String(own)) {
				return fmt.Errorf("%s.own_list is invalid", path)
			}
		}

		return nil
	})
}

func validateState(state data.Object) error {
	for _, key := range []string{"clients", "client_names", "client_enabled_pending", "keys", keyLimits, "shares", "cps", "chost", "settings", "routing"} {
		if value, present := state[key]; present && data.Map(value) == nil {
			return fmt.Errorf("%s must be an object", key)
		}
	}

	for key, value := range data.Map(state["client_names"]) {
		if name, ok := value.(string); !ok || name == "" {
			return fmt.Errorf("client_names.%s must be a non-empty string", key)
		}
	}

	for key, value := range data.Map(state["client_enabled_pending"]) {
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("client_enabled_pending.%s must be a boolean", key)
		}
	}

	for _, key := range []string{keyUpstreams, "lists"} {
		if err := validateRows(state, key, key, nil); err != nil {
			return err
		}
	}

	if err := validateRouting(data.Map(state["routing"])); err != nil {
		return err
	}

	if err := validateSettings(data.Map(state["settings"])); err != nil {
		return err
	}

	return validateClients(data.Map(state["clients"]))
}

func validateRouting(routing data.Object) error {
	if value, present := routing["default"]; present && data.String(value) == "" {
		return errors.New("routing.default must be a non-empty string")
	}

	if err := validateBooleans(routing, "routing", "strict"); err != nil {
		return err
	}

	if value, present := routing["balance"]; present {
		balance := data.Map(value)
		if balance == nil {
			return errors.New("routing.balance must be an object")
		}

		if err := validateBooleans(balance, "routing.balance", "on"); err != nil {
			return err
		}

		if err := validateStringLists(balance, "routing.balance", "skip"); err != nil {
			return err
		}
	}

	return validateRules(routing, "routing")
}

func validateSettings(settings data.Object) error {
	if err := validateBooleans(settings, "settings", "panel_dns", "dns_history_enabled", "dom_filter", "fallback_dns_on", "exit_history_enabled"); err != nil {
		return err
	}

	if value, present := settings["dns_history_limit"]; present && !ValidDNSHistoryLimit(value) {
		return errors.New("settings.dns_history_limit must be a positive safe integer")
	}

	for _, key := range []string{ExitCheckIntervalKey, ExitFailureThresholdKey} {
		if value, present := settings[key]; present && !ValidExitHealthSetting(key, value) {
			return fmt.Errorf("settings.%s must be a supported non-negative integer", key)
		}
	}

	if value, present := settings["exit_history_raw_hours"]; present && !ValidExitHistoryHours(value) {
		return fmt.Errorf("settings.exit_history_raw_hours must be an integer from 1 to %d", maxExitHistoryHours)
	}

	if err := validateStrings(settings, "settings", "out_main", "out_main6", "panel_dns_enc", "on_stop"); err != nil {
		return err
	}

	return validateStringLists(settings, "settings", "out_hosts", "extra_hosts", "client_dns", "fallback_dns")
}

func validateClients(clients data.Object) error {
	for id, value := range clients {
		client := data.Map(value)

		path := "clients." + id
		if client == nil {
			return fmt.Errorf("%s must be an object", path)
		}

		if err := validateStrings(client, path, "outbound", "rules_mode"); err != nil {
			return err
		}

		if err := validateRules(client, path); err != nil {
			return err
		}
	}

	return nil
}

func validateRules(policy data.Object, path string) error {
	return validateRows(policy, "rules", path+".rules", func(row data.Object, path string) error {
		if err := validateBooleans(row, path, "enabled"); err != nil {
			return err
		}

		if err := validateStringLists(row, path, "lists", "balance", "dns"); err != nil {
			return err
		}

		if data.String(row["outbound"]) == "" {
			return fmt.Errorf("%s.outbound must be a non-empty string", path)
		}

		return validateStrings(row, path, "id", "balance_fb", "quota_action")
	})
}

func validateBooleans(row data.Object, path string, keys ...string) error {
	for _, key := range keys {
		if value, present := row[key]; present {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s.%s must be a boolean", path, key)
			}
		}
	}

	return nil
}

func validateStrings(row data.Object, path string, keys ...string) error {
	for _, key := range keys {
		if value, present := row[key]; present {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("%s.%s must be a string", path, key)
			}
		}
	}

	return nil
}

func validateStringLists(row data.Object, path string, keys ...string) error {
	for _, key := range keys {
		if value, present := row[key]; present {
			values := data.Array(value)
			if values == nil {
				return fmt.Errorf("%s.%s must be an array of strings", path, key)
			}

			for _, item := range values {
				if _, ok := item.(string); !ok {
					return fmt.Errorf("%s.%s must contain strings", path, key)
				}
			}
		}
	}

	return nil
}

func validateRows(parent data.Object, key, path string, validate func(data.Object, string) error) error {
	value, present := parent[key]
	if !present {
		return nil
	}

	rows := data.Array(value)
	if rows == nil {
		return fmt.Errorf("%s must be an array", path)
	}

	for i, value := range rows {
		row := data.Map(value)
		if row == nil {
			return fmt.Errorf("%s[%d] must be an object", path, i)
		}

		if validate != nil {
			if err := validate(row, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}

	return nil
}
