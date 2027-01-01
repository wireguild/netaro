import assert from "node:assert/strict";
import { test } from "node:test";
import { routingDefault, balanceMembers, exitReferences } from "../frontend/src/routing-default.ts";

test("the proposed default is direct, blocking is explicit and balancing needs two distinct exits", () => {
  const initial = routingDefault(undefined);
  assert.equal(initial.mode, "direct");
  const denied = initial.change("deny", [], []);
  assert.equal(routingDefault(denied).mode, "deny");
  assert.throws(() => initial.change("balance", ["a", "a"], []));
  assert.throws(() => routingDefault({ RequireDomain: true }).change("direct", [], []));
});

test("balance targets both families after specific routes and avoids group collisions", () => {
  const Rules = [{ Destination: "192.0.2.0/24", Exit: "deny" }];
  const Groups = { "netaro-default": ["c"] };
  const initial = { Direct: true, Balance: false, DefaultBalance:"",BalanceFallbacks:{}, Rules, Groups };
  const route = routingDefault(initial);
  assert.equal(route.mode, "direct");
  const next = route.change("balance", ["a","b"], ["netaro-default-2"]);
  assert.deepEqual(next.Rules, [...Rules, {Destination:"0.0.0.0/0", Exit:"netaro-default-3"}, {Destination:"::/0", Exit:"netaro-default-3"}]);
  assert.equal(next.Direct, false);
  assert.equal(next.Balance, false);
  assert.equal(next.DefaultBalance,"netaro-default-3");
  const balanced = routingDefault(next);
  assert.equal(balanced.mode, "balance");
  assert.deepEqual(balanced.rules, Rules);
  assert.deepEqual(balanced.members, ["a", "b"]);
  assert.deepEqual(balanced.change("direct", [], []), initial);
});

test("a manual catch-all is visible and never confused with the default pool", () => {
  const policy = {Direct:true, Rules:[{Destination:"0.0.0.0/0",Exit:"wg"}]};
  assert.equal(routingDefault(policy).mode, "custom");
  assert.deepEqual(routingDefault(policy).rules,policy.Rules);
});

test("catalog catch-all pairs show the effective choice even if the implicit fallback differs", () => {
  for (const Exit of ["direct", "deny"]) {
    const Rules = ["0.0.0.0/0","::/0"].map(Destination=>({Destination, Exit}));
    const route = routingDefault({Direct:Exit==="deny",Rules});
    assert.equal(route.mode,Exit);
    assert.deepEqual(route.rules,[]);
    assert.equal(route.replacesRules,true);
  }
});

test("enabling a default pool preserves the existing balance setting on removal", () => {
  for (const Balance of [true,false]) {
    const initial = {Direct:true,Balance,DefaultBalance:"",BalanceFallbacks:{},Rules:[],Groups:{manual:["x","y"]}};
    const next = routingDefault(initial).change("balance",["x","y"],[]);
    assert.equal(next.Balance,Balance);
    assert.deepEqual(routingDefault(next).change("direct",[],[]),initial);
  }
});

test("switching between a subset and a fixed exit leaves other groups intact",()=>{
 const Rules=[{Destination:"8.8.8.8/32", Exit:"manual"}]
 const Groups={manual:["a","b"]}
 const next=routingDefault({Rules,Groups}).change("balance",["a","c"],[])
 const updated=routingDefault(next).change("balance",["b","c"],[])
 assert.deepEqual(routingDefault(updated).members,["b","c"])
 const fixed=routingDefault(updated).change("exit:a",["a","b","c"],[])
 assert.equal(routingDefault(fixed).mode,"exit:a")
 assert.deepEqual(fixed.Groups,Groups)
 assert.deepEqual(fixed.Rules,[...Rules,{Destination:"0.0.0.0/0",Exit:"a"},{Destination:"::/0",Exit:"a"}])
 assert.throws(()=>routingDefault(fixed).change("exit:b",["a"],[]))
})

test("resaving an older auto-created pool restores the original balance flag", () => {
  for (const [Exit, Balance] of [["netaro-default", false], ["netaro-default-shared-2", true]]) {
    const policy = {
      Balance: true,
      Groups: { manual: ["x", "y"], [Exit]: ["a", "b"] },
      Rules: [
        { Destination: "9.9.9.9/32", Exit: "manual" },
        { Destination: "0.0.0.0/0", Exit },
        { Destination: "::/0", Exit },
      ],
    };
    const next = routingDefault(policy).change("balance", ["b", "c"], []);
    assert.equal(next.Balance, Balance);
    assert.deepEqual(next.Groups.manual, ["x", "y"]);
    assert.deepEqual(next.Groups[next.DefaultBalance], ["b", "c"]);
  }
});

test("rule pools and their fallbacks are separate from the default and each other", () => {
  const base = routingDefault(undefined).change("balance", ["a","b"], [], "direct")
  const rule = {Destination:"8.8.8.8/32", Exit:":balance"}
  const other = {Destination:"9.9.9.9/32", Exit:":balance"}
  const first = {...base,...routingDefault(base).updateRule([rule,...base.Rules],undefined,{members:["c","d"],fallback:"e"},[])}
  const second = {...first,...routingDefault(first).updateRule([other,...first.Rules],undefined,{members:["a","c"],fallback:"deny"},[])}
  const [one,two] = second.Rules
  assert.notEqual(one.Exit,two.Exit)
  assert.deepEqual(routingDefault(second).ruleBalance(two.Exit),{members:["c","d"],fallback:"e"})
  assert.equal(routingDefault(second).fallback,"direct")
  const removed = {...second,...routingDefault(second).updateRule(second.Rules.slice(1),one.Exit,undefined,[])}
  assert.deepEqual(removed,first)
  const direct = routingDefault(removed).change("direct",[],[])
  assert.deepEqual(direct.BalanceFallbacks,{[two.Exit]:"e"})
  assert.deepEqual(direct.Groups,{[two.Exit]:["c","d"]})
})

test("keeping a stopped member does not reshuffle clients or allow a new one-member pool", () => {
  assert.deepEqual(balanceMembers(["a"], ["b","a"], ["a","b"]), ["b","a"]);
  assert.deepEqual(balanceMembers(["a","c"], ["b","a"], ["a","b","c"]), ["b","a","c"]);
  assert.deepEqual(balanceMembers(["a","c"], ["b","a"], ["a","c"]), ["a","c"]);
  assert.deepEqual(balanceMembers(["a"], [], ["a","b"]), []);
  assert.deepEqual(balanceMembers(["a","b"], [], ["a","a"]), []);
});

test("exit replacement includes policies that only route DNS through the exit", () => {
  const policy = { DNS: "1.1.1.1", DNSExit: "a", Direct: true };
  assert.equal(exitReferences(policy, "a").used, true);
  assert.equal(exitReferences(policy, "b").used, false);
});

test("exit replacement accounts for reserve-only references and rejects pool collisions", () => {
  const policy={Groups:{main:["a","b"],other:["a","c","d"]},DefaultBalance:"main",BalanceFallbacks:{main:"s",other:"deny"}};
  const backup=exitReferences(policy,"s");
  assert.equal(backup.used,true);
  assert.deepEqual([...backup.excluded],["a","b"]);
  const member=exitReferences(policy,"a");
  assert.ok(member.excluded.has("b"));
  assert.ok(member.excluded.has("s"));
  assert.ok(!member.excluded.has("c"));
  assert.equal(exitReferences(policy,"unused").used,false);
  assert.equal(exitReferences({Rules:[{Destination:"8.8.8.8/32",Exit:"a"}]},"a").used,true);
});

test("domain-only mode hides the managed default pool from editable rule rows", () => {
  const initial=routingDefault(undefined).change("balance",["a","b"],[],"direct");
  const route=routingDefault({...initial,RequireDomain:true});
  assert.equal(route.mode,"deny");
  assert.deepEqual(route.rules,[]);
  assert.deepEqual(route.groups,{});
  const updated=route.updateRule([{Destination:"a.example",Exit:"direct"},...initial.Rules],undefined,undefined,[]);
  assert.deepEqual(updated.Groups,initial.Groups);
  assert.deepEqual(updated.BalanceFallbacks,initial.BalanceFallbacks);
});

test("traffic distinguishes hidden default routes from ordinary rules and fallback", () => {
  const Rules = ["example.org", "0.0.0.0/0", "::/0"].map(Destination => ({ Destination, Exit: "direct" }));
  const route = routingDefault({ Rules });
  assert.deepEqual([0, 1, 2, 3, 4].map(route.defaultFamily), [undefined, undefined, "IPv4", "IPv6", undefined]);
  assert.equal(routingDefault({ Rules: Rules.slice(0, 2) }).defaultFamily(2), undefined);
});
