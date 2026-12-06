# Falcon Dashboards

This folder holds community dashboards for CrowdStrike Falcon Next-Gen SIEM. Everything in here is published automatically to the **Dashboards** tab of the [CQL Hub](https://www.byteray.com/cql-hub) once a pull request is merged.

Dashboards are contributed **by pull request only**. There is no web form for them, because a dashboard submission is three files, not one text field, and the people who export Falcon dashboards are comfortable with git anyway.

## What a contribution looks like

One folder per dashboard, named in lowercase with hyphens. The folder name becomes the URL slug on the site (`byteray.com/cql-hub-dashboards/<folder-name>`), so choose it carefully: it should not change later.

```
dashboards/
  rdp-exposure-overview/
    dashboard.yaml     required  the unmodified Falcon export (schema v0.17.0)
    meta.yml           required  Hub metadata: what it is, who built it, what it needs
    screenshot.png     optional  16:9 preview with demo data (strongly recommended)
```

Nothing else goes in the folder. Folders starting with `_` are ignored by the site sync (`_template/` is the one you copy from).

### `dashboard.yaml`

The template exactly as Falcon exports it: *Next-Gen SIEM → Dashboards → ⋯ → Export template*. Do not add Hub-specific keys to it; the Falcon importer rejects unknown fields and the file must stay importable as is.

Before you commit it:

- Remove anything tenant-specific from widget queries and notes: hostnames, usernames, CIDs, internal domains, customer names.
- Make sure every query runs in a plain Next-Gen SIEM tenant. Queries that need a custom lookup file should reference one from [`lookup-files/`](../lookup-files) or explain the dependency in `meta.yml`.
- Keep the file name `dashboard.yaml` (not the export's original name).

### `meta.yml`

Describes the dashboard for the site. Same vocabulary as the query files in `queries/`, so the same values are allowed.

| Field | Required | Notes |
|---|---|---|
| `name` | yes | Title shown on the site. May differ from the `name` inside `dashboard.yaml` (which is what Falcon shows after import) |
| `description` | yes | One or two sentences on **what the dashboard shows**. This is the text on the tile |
| `explanation` | recommended | The detail: what each section answers, which telemetry it needs, how to read the key widgets, known limitations. Markdown, rendered on the detail page |
| `author` | recommended | Your name or team. This is how you get credit |
| `tags` | optional | List; allowed: `Hunting`, `Monitoring`, `Detection` |
| `log_sources` | optional | List; allowed: `Endpoint`, `Network`, `Identity`, `Cloud`, `Mail`, `Other` |
| `cs_required_modules` | optional | List; allowed: `Insight`, `Identity`, `Spotlight`, `CSPM / ASPM / DSPM`, `Data Protection`, `IT Automation` |
| `mitre_ids` | optional | List of technique IDs, e.g. `T1021.001` (must start with `T`) |
| `requirements` | optional | Free text list: lookup files, parsers, third-party connectors the dashboard depends on |

Everything else on the site (widget count, widget types, the data sources each widget queries, a section overview built from your note widgets, links to matching Hub queries) is derived from `dashboard.yaml` automatically. You do not maintain it. Tip: a short note widget at the top of each section becomes that section's description on the site.

Minimal example:

```yaml
name: RDP Exposure Overview
description: Shows internet-facing RDP listeners, inbound accepts from public IPs and the accounts that log on over RDP, so you can see exposure and lateral movement in one place.
author: Jane Doe

tags:
  - Monitoring
  - Hunting
log_sources:
  - Endpoint
  - Identity
cs_required_modules:
  - Insight
mitre_ids:
  - T1021.001
  - T1133

explanation: |
  **Section 1 · Exposure** answers which hosts accept RDP from public address space ...

  **Telemetry needed:** `NetworkListenIP4`, `NetworkReceiveAcceptIP4`, `UserLogon` from the Falcon sensor.

  **Tuning:** Exclude your jump hosts on `ComputerName` in the first two widgets.
```

### `screenshot.png`

A screenshot of the dashboard with the widgets filled, taken in Falcon after importing the template.

- PNG or JPG, **16:9**, at least **1600 × 900 px**, at most **1.5 MB**. Crop to the dashboard area, no browser chrome.
- **Demo or lab data only.** No customer hostnames, usernames, IPs, CIDs or domains. Reviewers will send the PR back if the screenshot leaks anything, and we cannot un-publish git history.
- If you cannot provide a clean screenshot, leave the file out. The site then shows a schematic layout preview generated from the widget grid in `dashboard.yaml`. A real screenshot is much better for the tile, so add one when you can.

## Opening the pull request

1. Fork the repository and create a branch.
2. Copy `dashboards/_template/` to `dashboards/<your-slug>/`, replace the files.
3. Run the checks locally if you like:

   ```
   pip install pyyaml pillow
   python .github/scripts/validate_dashboard.py dashboards/<your-slug>
   python .github/scripts/render_dashboard_preview.py dashboards/<your-slug> --out /tmp/preview.png
   ```

4. Open the PR using the dashboard template: append `?template=dashboard.md` to the compare URL, or pick it when GitHub asks. Fill in the checklist.
5. The `Validate Dashboards` check runs automatically. We review, may ask for changes in the PR, and merge. The dashboard appears on the site a few minutes after the merge.

## Updating a dashboard

Change the files in the existing folder and open a PR. The folder name (and therefore the URL) stays. If the screenshot changes, the site picks up the new image on the next sync.

## License

By contributing you agree that the YAML and metadata are published under the repository license and that the screenshot may be shown on byteray.com and in the Falcon Foundry version of the CQL Hub.
