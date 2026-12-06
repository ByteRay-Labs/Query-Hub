<!-- Dashboard contribution. One folder under dashboards/<slug>/ with dashboard.yaml, meta.yml and (recommended) screenshot.png. See dashboards/README.md -->

## Dashboard

**Folder:** `dashboards/<slug>/`

**What it shows (one paragraph):**

**Tested in a Next-Gen SIEM tenant on (date):**

## Checklist

- [ ] `dashboard.yaml` is the unmodified Falcon export and imports without errors
- [ ] Every widget query runs in a plain tenant, or `meta.yml → requirements` lists what it needs
- [ ] No tenant-specific values in queries, notes or titles (hostnames, usernames, CIDs, domains, customer names)
- [ ] `meta.yml` filled in: name, description, author, tags, log sources, modules, MITRE IDs
- [ ] `screenshot.png` is 16:9, ≥ 1600×900 px, ≤ 1.5 MB and shows **demo data only** (or no screenshot, schematic preview is fine)
- [ ] Folder name is final (it becomes the public URL)

## Notes for reviewers

<!-- caveats, known false positives, which widgets need which modules, anything you want us to double-check -->
