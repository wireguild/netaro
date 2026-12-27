//go:build !linux

package agent

func nftGeneration() uint32 { return 0 }

func namedCounters(string, uint32) map[string]int64 { return nil }

func applyElements(string, []elementChange) bool { return false }

func linkAlias(string) (string, bool, bool) { return "", false, false }

func readLink(string, *linkCounters) (string, bool, bool) { return "", false, false }

func (*router) seedPolicyCommit(string) string { return "" }

func (*router) applyPolicyChains(_, script string) error {
	_, err := runTool(script, "nft", "-f", "-")
	return err
}
