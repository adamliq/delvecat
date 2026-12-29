// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { Entity } from "../../generated/catalog";
import { CLUSTER_ABOVE } from "./clusters";
import { GraphKey, PathStrip, TypeKey, typeKeyOf } from "./GraphKeys";
import type { Node } from "./parts";
import { clustered, filtered, groupedByMachine, shownGraph, type Edge } from "./shownGraph";

const ent = (type: string, name: string): Entity => ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i" } as Entity);
const node = (type: string, name: string, stage = "s"): Node => ({ id: `i:${type}:${name}`, entity: ent(type, name), stage, label: name, weight: 1, x: 0, y: 0 });
const edge = (a: Node, b: Node, kind = "reads"): Edge => ({ key: `${a.id}>${b.id}`, kind, kinds: [kind], source: a, target: b });
const byId = (ns: Node[]) => new Map(ns.map((n) => [n.id, n]));

describe("shownGraph (the bloom graph's filters, machines and clusters)", () => {
  const host = node("host", "web01");
  const fwd = node("forwarder", "web01");
  const ix = node("index", "web");
  const s1 = node("savedSearch", "s1");
  const all = [host, fwd, ix, s1];
  const links = [edge(host, ix, "feeds"), edge(fwd, ix, "feeds"), edge(s1, ix)];

  it("leaves everything as it is with no filter, no machines and few objects", () => {
    const clusterNodes = new Map<string, Node>();
    const got = shownGraph(all, links, { filtersOn: false, roots: [host.id], passes: () => true, hiddenKinds: new Set(), nodes: byId(all), keep: () => false, openClusters: new Set(), clusterNodes });
    expect(got.list).toEqual(all);
    expect(got.links).toEqual(links);
    expect(got.context.size + got.unreachable + got.repOf.size + got.clusterIdOf.size).toBe(0);
  });

  it("greys an object a filter hides when it joins a shown one to the start", () => {
    const got = filtered(all, links, { roots: [host.id], passes: (n) => n.id !== ix.id, hiddenKinds: new Set() });
    expect([...got.context]).toEqual([ix.id]);
    expect(got.list.length).toBe(4);
  });

  it("drops links of a hidden kind and what only they reach", () => {
    const got = filtered(all, links, { roots: [host.id], passes: () => true, hiddenKinds: new Set(["reads"]) });
    expect(got.list.map((n) => n.id)).not.toContain(s1.id);
    expect(got.unreachable).toBe(1);
    expect(got.links.every((e) => e.kind !== "reads")).toBe(true);
  });

  it("draws a machine's roles as one, at its host, and merges their links", () => {
    const got = groupedByMachine(all, links, { sameMachine: (id) => (id === host.id ? [fwd.id] : id === fwd.id ? [host.id] : []), nodes: byId(all) });
    expect(got.repOf.get(fwd.id)).toBe(host.id);
    expect(got.membersOf.get(host.id)?.map((n) => n.id)).toEqual([host.id, fwd.id]);
    expect(got.list.map((n) => n.id)).not.toContain(fwd.id);
    // host→index and forwarder→index become one link.
    expect(got.links.filter((e) => (e.target as Node).id === ix.id && (e.source as Node).id === host.id)).toHaveLength(1);
  });

  it("clusters many objects of one type in one area, keeps those it must, and drops stale clusters", () => {
    const many = Array.from({ length: CLUSTER_ABOVE + 10 }, (_, i) => node("savedSearch", `s${i}`));
    const list = [ix, ...many];
    const ls = many.map((s) => edge(s, ix));
    const clusterNodes = new Map<string, Node>([["cluster:old", { id: "cluster:old", stage: "s", label: "", weight: 0 }]]);
    const got = clustered(list, ls, { keep: (n) => n.id === many[0].id, openClusters: new Set(), nodes: byId(list), clusterNodes });
    expect(got.clusterIdOf.size).toBe(many.length - 1);
    expect(got.clusterIdOf.has(many[0].id)).toBe(false);
    expect(clusterNodes.has("cluster:old")).toBe(false);
    const cluster = got.list.find((n) => n.cluster)!;
    expect(cluster.label).toMatch(/^159 /);
    // One link from the cluster to the index, plus the kept search's own.
    expect(got.links).toHaveLength(2);
  });
});

describe("the graph's keys", () => {
  it("lists the types drawn most first, a hidden one where it was", () => {
    const list = [node("index", "a"), node("index", "b"), node("lookup", "l")];
    expect(typeKeyOf(list, new Set(), () => "s", []).map((r) => r[0])).toEqual(["index", "lookup"]);
    expect(typeKeyOf(list, new Set(["index"]), () => "s", ["index", "lookup"]).map((r) => r.slice(0, 2))).toEqual([["index", 2], ["lookup", 1]]);
    expect(typeKeyOf([], new Set(["app"]), () => "x", [])).toEqual([["app", 0, "x"]]);
  });

  it("draws the type key, the key and the path strip", () => {
    const keys = renderToStaticMarkup(<TypeKey rows={[["index", 3, "s"]]} hiddenTypes={new Set()} setHiddenTypes={() => undefined} stageDef={() => undefined} />);
    expect(keys).toContain("bloom-type-key");
    expect(keys).toContain("3");
    expect(renderToStaticMarkup(<TypeKey rows={[]} hiddenTypes={new Set()} setHiddenTypes={() => undefined} stageDef={() => undefined} />)).toBe("");
    const key = renderToStaticMarkup(<GraphKey flowToggle={false} sameMachine greyed={2} machines={0} groups={0} badges={0} rings={[["k", "Other stack", "5 3"]]} />);
    expect(key).toContain("same machine");
    expect(key).toContain("greyed");
    expect(key).not.toContain("M: a machine");
    expect(key).toContain("imported from Other stack");
    const strip = renderToStaticMarkup(<PathStrip ids={new Set(["a", "b"])} names={["Alpha", "Beta"]} typeOf={() => "index"} selected="b" onSelect={() => undefined} onClear={() => undefined} />);
    expect(strip).toContain("Alpha");
    expect(strip).toContain("bloom-path-step on");
  });
});
