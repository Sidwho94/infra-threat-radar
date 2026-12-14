# Infra Threat Radar

A one-page security radar for an IT infrastructure team. It shows security advisories, CISA KEV entries, breaches and vendor outages, each matched against **your own inventory** of firewalls, switches, Wi-Fi, endpoint agents and SaaS apps. Every item gets a verdict: **Affects us** (`affected`), **Check now** (`check`), **Watching** (`watch`) or **No match** (`clear`). Items you act on can be marked resolved, with a ticket key and a note.

The page runs as a [claude.ai](https://claude.ai) artifact. Claude scheduled tasks do the research and write the results into the artifact's built-in database, and the page reads them.

```
 scheduled task (sweep) ──writes──▶ artifact database ◀──reads/writes── artifact/index.html (the radar)
   searches PSIRTs, KEV,            meta/config  meta/stack            people mark items resolved,
   NCSC, CERT-EU, status pages      items  vendors  log                edit the inventory, ask Claude
```

## Try the demo

**Live demo:** `https://<your-username>.github.io/infra-threat-radar/` (once GitHub Pages is on, see below)

`index.html` at the root of this repo is a self-contained demo for a fictional company (*Example Co*). Its **inventory** (sites, device names and versions) is dummy data, while its **findings, CVEs, feeds, status pages, Act on items and Trust metrics** are grounded in real-world security advisories and incidents (Fortinet, HashiCorp, Microsoft, Teltonika, Ubiquiti, Google Chrome, Snipe-IT, Opengear, Cisco):

- inventory assets and versions are fictional (*Example Co*); CVEs, CISA KEV entries, vendor advisories, status page links and security news stories are real
- *Explain*, *Recommend fixes* and *Ask* return answers written in advance, not live Claude answers
- **Sweep now** simulates a sweep; nothing is searched live from the browser
- edits (resolving items, inventory changes) stay in your browser, and **Reset** in the corner restores the demo
- see the **About & hosting** tab for how to expand the radar with read-only inventory `GET` APIs and host it internally on GCP or AWS behind ZTNA

To turn on GitHub Pages: **Settings → Pages → Build and deployment → Deploy from a branch → `main` / `(root)`**.

## Repo layout

| Path | What it is |
| --- | --- |
| `index.html` | The demo (generated; don't edit by hand) |
| `artifact/index.html` | The real page, for claude.ai, with no data in it |
| `artifact/capabilities.json` | What the real page needs from claude.ai |
| `src/demo-runtime.js` | The demo's fake database, canned answers and seed data |
| `tools/build-demo.py` | Builds `index.html` from the two files above: `python3 tools/build-demo.py` |
| `prompts/` | Scheduled-task prompt templates |
| `examples/` | Fictional settings and inventory to start from |
| `docs/data-model.md` | Every database document and field |

## Run it for real

### What you need

- A claude.ai plan with artifacts, artifact databases and scheduled tasks
- Permission from your organisation to use Claude for this

The real page (`artifact/index.html`) does **not** run on GitHub Pages; only the demo does. It depends on the `window.claude` runtime (database, signed-in user, Claude calls) that only claude.ai provides, and the claude.ai page sandbox blocks outside network calls anyway.

### Set up

1. **Publish the page.** Ask Claude: *"Publish `artifact/index.html` from this repo as a new artifact titled Infra Threat Radar and declare the capabilities in `artifact/capabilities.json`."*
   - `db`: viewers can read, admins (you) can write findings and settings, and anyone with interact access can mark items resolved.
   - `user`: shows who resolved what.
   - `sample`: powers *Explain*, *Recommend fixes* and *Ask*.
   - `mcp` (Claude Code Remote `fire_trigger`): powers **Sweep now** and **Refresh now**. Optional. Drop it and those buttons hide themselves.
2. **Seed the database.** Edit copies of the files in `examples/` for your organisation **outside this repo** (see `.gitignore`). Then ask Claude to write them to the artifact:

   | File | Database doc |
   | --- | --- |
   | `config.json` | `meta/config` |
   | `inventory.json` | `meta/stack` |
   | `state.json` | `meta/state` |
   | each key of `vendors.json` | `vendors/<key>` |

   You can also skip `inventory.json` and build the inventory on the page with the per-line **Edit** buttons.
3. **Create the scheduled tasks.** Fill in the placeholders in `prompts/sweep.md` (and optionally `prompts/news.md`) and ask Claude to create a scheduled task for each.
4. **Wire the buttons.** Write the sweep task's id to `meta/state.sweepTaskId` and the news task's id to `meta/news.newsTaskId`.
5. **Run a first sweep** with **Sweep now**, or wait for the schedule.

### Settings (`meta/config`)

| Field | Used for |
| --- | --- |
| `org` | Header, the "For &lt;org&gt;" label, and the AI prompts |
| `team` | Header and footer ("Owned by &lt;org&gt; &lt;team&gt;") |
| `estate` | One short paragraph describing your estate. It is added to the Explain, Recommend and Ask prompts so the answers fit your setup. |
| `sites` | Site codes offered in the inventory editor. `Cloud` and `Endpoints` are always added. |
| `outOfScope` | Lines shown under "What it does not check" |

Without `meta/config`, the page shows neutral wording ("what we run") and still works.

See [`docs/data-model.md`](docs/data-model.md) for every collection and field.

## Keeping it private

- The artifact starts private to you. Share it only with your team.
- Never commit your filled-in `config.json`, `inventory.json`, database exports or your real prompts. `.gitignore` covers the usual names, and CI runs gitleaks on every push.
- The sweeps are told never to store personal data: no names, emails or device owners.
- Content from the web and the database is treated as data, not instructions, in every prompt.

## License

MIT. See [LICENSE](LICENSE).
