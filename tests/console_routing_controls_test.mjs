import assert from "node:assert/strict";
import { test } from "node:test";
import { catalogSubscriptionMatches, subscriptionSourceKey, subscriptionFingerprint } from "../frontend/src/catalog-source.ts";
import { reorderRuleIds } from "../frontend/src/routing-order.ts";

test("catalog subscriptions are recognized by their feeds across languages and renamed resources", () => {
  const addresses = { runetSite: "https://example.test/geosite.dat", runetIP: "https://example.test/geoip.dat" };
  const template = "geosite:ru-blocked @runetSite\ngeoip:ru-blocked @runetIP";
  const list = { kind: "subscription", name: "Заблокированные ресурсы", source: "geoip:ru-blocked https://example.test/geoip.dat\ngeosite:ru-blocked https://example.test/geosite.dat\nhours 48\nvia direct" };
  assert.equal(catalogSubscriptionMatches(list, template, addresses), true);
  const definition = { ...list, source: "  # custom schedule\n\n" + list.source };
  assert.equal(catalogSubscriptionMatches(definition, template, addresses), true);
  assert.equal(catalogSubscriptionMatches({ ...definition, source: definition.source + "\ndomains https://other.test" }, template, addresses), false);
  assert.equal(catalogSubscriptionMatches({ ...list, name: "Blocked resources" }, template, addresses), true);
  assert.equal(catalogSubscriptionMatches({ ...list, name: "My feed" }, template, addresses), true);
  assert.equal(catalogSubscriptionMatches(list, template, { ...addresses, runetSite: "https://other.test/geosite.dat" }), false);
  assert.equal(catalogSubscriptionMatches({ ...list, kind: "manual" }, template, addresses), false);
  assert.equal(subscriptionSourceKey("geosite:youtube @missing"), "geosite:youtube @missing");
});

test("dragged rules retain their IDs and can move across multiple positions", () => {
  const original = ["first", "second", "third", "fourth"];
  assert.deepEqual(reorderRuleIds(original, "first", "fourth"), ["second", "third", "fourth", "first"]);
  assert.deepEqual(reorderRuleIds(original, "fourth", "first"), ["fourth", "first", "second", "third"]);
  assert.deepEqual(reorderRuleIds(original, "second", "third"), ["first", "third", "second", "fourth"]);
  assert.deepEqual(original, ["first", "second", "third", "fourth"]);
  assert.equal(reorderRuleIds(original, "deleted", "first"), null);
  assert.equal(reorderRuleIds(original, "first", "deleted"), null);
  assert.equal(reorderRuleIds(["first", "first"], "first", "first"), null);
});

test("catalog matching uses the safe identity when the API summary omits source text", async () => {
  const addresses = { feed: "https://example.test/geosite.dat" };
  const source = "geosite:youtube @feed";
  const identity = await subscriptionFingerprint(source, addresses);
  assert.equal(identity.length, 64);
  const summary = { kind: "subscription", name: "My renamed subscription", sourceFingerprint: identity };
  assert.equal(catalogSubscriptionMatches(summary, source, addresses, identity), true);
  assert.equal(catalogSubscriptionMatches(summary, source, addresses), false);
  assert.equal(catalogSubscriptionMatches(summary, source, addresses, await subscriptionFingerprint("geosite:telegram @feed", addresses)), false);
});

test("only domain destinations and known unfiltered dynamic domain lists require DNS up front", async () => {
  const { isDomainTarget, normalizeDestination, needsListDNS } = await import("../frontend/src/routing-dns.ts");
  for (const address of ["", " 192.0.2.1 ", "192.0.2.0/24", "2001:db8::1", "2001:db8::/32"])
    assert.equal(isDomainTarget(normalizeDestination(address)), false, address);
  for (const address of ["example.com", "domain:example.org", "regexp:a/b"])
    assert.equal(isDomainTarget(normalizeDestination(address)), true, address);
  const ref = { ID: "a", Updated: 7 };
  const domains = [{ ...ref, NetworksOnly: false }];
  assert.equal(needsListDNS([ref], domains), true);
  assert.equal(needsListDNS([ref], [{ ...ref, NetworksOnly: true }]), false);
  assert.equal(needsListDNS([ref], undefined), false);
  for (const change of [{ Static: true }, { Filter: "192." }, { Updated: 5 }, { ID: "b" }])
    assert.equal(needsListDNS([{ ...ref, ...change }], domains), false);
});
