package domain

import (
	"encoding/json"
	"slices"
	"strconv"
)

func linkReady(raw, address string) bool {
	var links []struct {
		Flags     []string
		Addresses []struct {
			Local  string
			Prefix int `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(raw), &links) != nil || len(links) != 1 || !slices.Contains(links[0].Flags, "UP") {
		return false
	}

	for _, a := range links[0].Addresses {
		if a.Local+"/"+strconv.Itoa(a.Prefix) == address {
			return true
		}
	}

	return false
}
