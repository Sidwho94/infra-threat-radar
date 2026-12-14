# Data model

Everything lives in the artifact's database. The page subscribes to these docs and collections and re-renders when they change.

## `meta/config` (settings, written by you)

```json
{"org": "Example Co", "team": "IT", "estate": "one short paragraph", "sites": ["HQ", "BR1"], "outOfScope": ["..."]}
```

## `meta/stack` (inventory, written by you or the page)

```json
{"groups": [{"name": "Network edge", "area": "edge", "items": [
  {"vendor": "Fortinet", "name": "HQ-FW-1", "notes": "", "deployments": [{"site": "HQ", "version": "7.4.4", "note": ""}]}
]}]}
```

- `area` is one of `edge`, `lan`, `endpoint`, `identity` or `cloud`.
- A blank `version` makes matching advisories come out as **Check** instead of a firm verdict.
- The page also keeps summary fields `sites` and `version` on each item, and an `updated` ISO timestamp on the `meta/stack` document.

## `meta/state` (sweep bookkeeping)

| Field | Meaning |
| --- | --- |
| `lastRunAt` | When the last sweep finished |
| `lastResult` | `quiet`, `found` or `error` |
| `runs[]` | The last 24 runs, each `{at, result, note}` |
| `sweepTaskId` | Scheduled task fired by **Sweep now** |
| `sweepRequestedAt` | Set by the page, cleared by the sweep |
| `everyHours` | Expected gap between sweeps, used to flag a stale radar |

## `meta/news` (security news digest)

| Field | Meaning |
| --- | --- |
| `updatedAt` | When the digest last changed |
| `lastCheckedAt` | When the news task last ran |
| `items[]` | Stories, each `{id, title, url, source, published, summary, tags, stack, why, item}` |
| `newsTaskId` | Scheduled task fired by **Refresh now** |
| `newsRequestedAt` | Set by the page, cleared by the news task |

## `items/<id>` (findings, written by the sweep)

- **Identity and type:** `title`, `kind`, `area`, `severity`, `verdict` (`affected`, `check`, `watch` or `clear`)
- **Exploit flags:** `exploited`, `kev`, `verified`
- **Product and versions:** `cve`, `tech`, `running`, `fixed`, `sites`
- **Dates:** `published`, `foundAt`, `updatedAt`
- **Content:** `summary`, `forUs`, `actions[]`, `evidence[]`, `sources[{title,url,primary}]`
- **Fix recommendations:** `recs`, saved by **Recommend fixes**. Sweeps never overwrite it.

## `resolutions/<itemId>` (written by people on the page)

`{status, outcome, ticket, note, at, by, title}`. `status` is `resolved` or `open`; `outcome` is one of `patched`, `mitigated`, `not-affected`, `risk-accepted`, or `vendor-fixed`; `by` is the signed-in user's id.

## `vendors/<id>` (status tiles)

- **Set up by you:** `name`, `url`, `feed`, `components[]`, `region`, `source` (`official`, `mirror` or `none`)
- **Written by the sweep:** `status` (`ok`, `degraded`, `down` or `unchecked`), `note`, `checkedAt`

## `log/<id>` (history)

`{type, title, item, from, to, outcome, ticket, note, at, by, agent}`. `type` is one of `added`, `verdict`, `resolved`, `reopened`, `inventory`, `verified`, `status`, or `note`.
