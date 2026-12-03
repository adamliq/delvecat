# Systems and vendors: entering vendor, product, system ID and owner

Status: **proof of concept** (web app and Splunk app; not yet in catalog builds or exports).

## What it does

Catalog publishers enter, by hand, four values for inputs, sourcetypes, sources and hosts:

| Value | Example | Inherited by |
|---|---|---|
| Vendor | Palo Alto Networks | inputs, from the sourcetype they feed |
| Product | PAN-OS | inputs, from the sourcetype they feed |
| System ID | SYS-PERIMETER | — |
| Owner | Network Security (a team or person name) | — |

An **entry** names one object (`web01`), or many with a pattern (`web-*`, `pan:*`,
`/var/log/nginx/*`), on one stack or every stack. Names are matched ignoring case. For each
object and value the most specific entry wins:

1. an exact name before a pattern;
2. an entry for the object's stack before one for every stack;
3. a longer pattern (more literal characters) before a shorter one;
4. the newer entry when two are otherwise equal.

An input with no vendor or product of its own takes them from the sourcetype it feeds
(the catalog's `input → feeds → sourcetype` links). Every value shows where it came from:
*set here*, *rule web-\**, or *from sourcetype pan:traffic*.

## Where it shows

- **Explore → Systems and vendors** (`#/systems`): coverage tiles (objects with each value),
  the entries (with how many objects each applies to), objects by vendor and product, by
  system ID (with owners), and every object with its values, filterable by kind and by a
  missing value. Every table downloads as CSV.
- **Object pages** of inputs, sourcetypes, sources and hosts: a *System and vendor* panel
  with each value and its origin; publishers change the object's own entry there.

## Storage and permissions

In Splunk, entries are documents in the app's own KV store collection
`delvecat_enrichment` (`default/collections.conf`):

```
_key  "en-<hash of type, stack and lower-cased pattern>"   (re-entering replaces)
{type, instance?, pattern, vendor?, product?, systemId?, owner?, note?, by, at}
```

| | Read | Write |
|---|---|---|
| `delvecat_enrichment` | `admin`, `sc_admin`, `delvecat_user`, `delvecat_publisher` | `admin`, `sc_admin`, `delvecat_publisher` |

Entries apply at once for everyone, with no new build: the page reads the collection with
the viewer's own Splunk session. Outside Splunk (the demo, a catalog opened from a file),
entries are kept in the browser only.

**Privacy.** Values and notes that look like an email address are refused in the form and
again before saving, so none are stored. Values are limited to 120 characters, patterns to
200, notes to 500. Reading a row keeps only the known fields.

## Tested

- Unit tests (`web/src/lib/enrichment.test.ts`): validation, precedence, stack scoping,
  inheritance, pattern escaping, browser and Splunk stores.
- Live Splunk 10.4 (`splunk-app/test/e2e.cjs`, section `enrichment`):
  - a publisher enters values in the UI and they are saved with `by`;
  - an email address is refused;
  - a viewer sees the values on the sourcetype page and the page, with no edit controls;
  - a viewer's REST write is refused (403), and a user without the app roles can't read
    (404, because the app is hidden from them);
  - a publisher removes the entry.

## Next steps (not in the POC)

1. **Catalog builds and exports** include the resolved values (with origin), so they reach
   the SQL console, saved copies, other stacks and the REST catalog endpoint.
2. **Browse and search**: filters and columns, `vendor:"Palo Alto Networks"`.
3. **Bulk entry**: paste or upload CSV rows (`type,pattern,vendor,product,systemId,owner`),
   with a preview of what each row matches and the same validation.
4. **Health findings**: data with no owner, sourcetypes with no vendor, entries that match
   nothing.
5. **More inheritance** where the catalog can link objects: host → sources and inputs via
   forwarders and deployment clients; sourcetype → sources.
6. **Audit**: keep previous values (who changed what, when) in the same collection.
7. **Scale**: measured on the demo only so far. Exact names are looked up in a map and
   patterns are checked in winning order, stopping once all four values are found. To
   check at 300k objects and thousands of entries.
