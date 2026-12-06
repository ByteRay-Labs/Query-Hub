#!/usr/bin/env python3
"""
Sync dashboards/<slug>/ into the Webflow "CQL Hub Dashboards" collection.

Same strategy as sync_webflow.py (full reconciliation, repo = desired state):
  - match folders to items via the `source-folder` field
  - create missing items, update changed ones, delete items whose folder is gone
  - bulk *live* endpoints, so no site publish is needed
  - `related-queries` links each dashboard to the Hub queries it contains (exact CQL match)
    plus the closest queries by MITRE / log source / tags / title words
  - `screenshot` is handed to Webflow as a raw.githubusercontent.com URL pinned to the commit SHA;
    Webflow downloads and hosts a copy. A new SHA = new URL = re-download, so screenshot updates propagate.
    Without a screenshot the committed preview.png (schematic, see render_dashboard_preview.py) is used.

Env: WEBFLOW_API_TOKEN, WEBFLOW_DASHBOARDS_COLLECTION_ID, WEBFLOW_COLLECTION_ID (queries, for related links),
     GITHUB_REPOSITORY (default ByteRay-Labs/Query-Hub), GITHUB_SHA (default: git rev-parse HEAD)
"""
from __future__ import annotations

import argparse
import html
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dashboardlib import DashboardContribution, contribution_folders, load_contribution, normalize_cql  # noqa: E402
from sync_webflow import (MAX_DELETE_FRACTION, Webflow, _tokens, diff_fields, git_dates, html_text,  # noqa: E402
                          join_list, log, md_to_html, slugify)

PAGE_PREFIX = "/cql-hub-dashboards/"
QUERY_PAGE_PREFIX = "/cql-hub/"
RELATED_COUNT = 4
IMG_FIELD = "screenshot"


def repo_and_sha() -> tuple[str, str]:
    repo = os.environ.get("GITHUB_REPOSITORY") or "ByteRay-Labs/Query-Hub"
    sha = os.environ.get("GITHUB_SHA")
    if not sha:
        try:
            sha = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        except Exception:
            sha = "main"
    return repo, sha


def raw_url(repo: str, sha: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"


def jsdelivr_url(repo: str, path: str) -> str:
    return f"https://cdn.jsdelivr.net/gh/{repo}@main/{path}"


# ----------------------------------------------------------------------------- hub queries (for related links)
def load_hub_queries(qdir: Path) -> list[dict]:
    import yaml
    out = []
    for f in sorted(list(qdir.glob("*.yml")) + list(qdir.glob("*.yaml"))):
        try:
            d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("name") or not d.get("cql"):
            continue

        def lst(k):
            v = d.get(k)
            return [v] if isinstance(v, str) else [str(x) for x in (v or [])]
        out.append({"source_file": f.name, "name": str(d["name"]), "cql_norm": normalize_cql(str(d["cql"])),
                    "mitre": set(lst("mitre_ids")), "tags": set(lst("tags")), "log_sources": set(lst("log_sources")),
                    "tokens": _tokens(str(d["name"]))})
    return out


def related_for(c: DashboardContribution, hub: list[dict]) -> list[str]:
    """source_files of Hub queries: exact CQL matches first, then best-scoring, max RELATED_COUNT (min: all exact)."""
    widget_norms = {normalize_cql(w.query or "") for w in c.query_widgets}
    exact = [q["source_file"] for q in hub if q["cql_norm"] in widget_norms]
    mitre = set(c.meta_list("mitre_ids"))
    fams = {m.split(".")[0] for m in mitre}
    tags, ls = set(c.meta_list("tags")), set(c.meta_list("log_sources"))
    toks = _tokens(c.meta.get("name") or "") | _tokens(c.dashboard.get("name") or "")
    ds = {d.lower() for d in c.data_sources}
    scored = []
    for q in hub:
        if q["source_file"] in exact:
            continue
        s = 5 * len(mitre & q["mitre"]) + 2 * len(fams & {m.split(".")[0] for m in q["mitre"]}) \
            + 3 * len(ls & q["log_sources"]) + 2 * len(toks & q["tokens"]) + len(tags & q["tags"]) \
            + 2 * sum(1 for d in ds if d in q["cql_norm"])
        if s >= 4:
            scored.append((s, q["source_file"]))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return exact + [sf for _, sf in scored[:max(0, RELATED_COUNT - len(exact))]]


# ----------------------------------------------------------------------------- field mapping
def widgets_html(c: DashboardContribution) -> str:
    """Server-rendered section overview for the detail page (rich text): per section its title,
    the text of its note widget(s) and the widget titles. Queries are deliberately not listed;
    the YAML download has them."""
    parts = []
    sections = c.sections or [{"id": "_all", "title": "", "widgetIds": [w.id for w in c.widgets]}]
    by_id = {w.id: w for w in c.widgets}
    for s in sections:
        ws = [by_id[i] for i in s["widgetIds"] if i in by_id]
        if not ws:
            continue
        notes = [w for w in ws if w.type == "note" and (w.description or "").strip()]
        qs = [w for w in ws if w.type == "query"]
        if s.get("title"):
            parts.append(f"<h4>{html.escape(str(s['title']))}</h4>")
        for n in notes:
            parts.append(md_to_html(n.description.strip()) or "")
        if qs:
            titles = " · ".join(html.escape(w.title or w.id) for w in qs)
            parts.append(f"<p><em>{len(qs)} widget{'s' if len(qs) != 1 else ''}:</em> {titles}</p>")
    return "\n".join(parts)


def field_data(c: DashboardContribution, repo: str, sha: str, related_ids: list[str]) -> dict:
    page = PAGE_PREFIX + c.slug
    created, updated = git_dates(c.folder / "meta.yml")
    img_path = c.screenshot or c.preview
    fd = {
        "name": (c.meta.get("name") or c.dashboard.get("name") or c.slug)[:256],
        "slug": c.slug,
        "description": c.meta.get("description"),
        "explanation": md_to_html(c.meta.get("explanation")),
        "author": c.meta.get("author"),
        "tags": join_list(c.meta_list("tags")),
        "log-sources": join_list(c.meta_list("log_sources")),
        "required-modules": join_list(c.meta_list("cs_required_modules")),
        "mitre-ids": join_list(c.meta_list("mitre_ids")),
        "requirements": join_list(c.meta_list("requirements")),
        "data-sources": join_list(c.data_sources),
        "data-source-groups": join_list(c.data_source_groups),
        "widget-count": len(c.widgets),
        "query-count": len(c.query_widgets),
        "section-count": len(c.sections),
        "widget-types": join_list(c.widget_types),
        "widgets-html": widgets_html(c),
        "falcon-name": str(c.dashboard.get("name") or ""),
        "default-time": str((c.dashboard.get("sharedTimeInterval") or {}).get("start") or ""),
        "labels": join_list(c.dashboard.get("labels")),
        "yaml-url": jsdelivr_url(repo, f"dashboards/{c.slug}/dashboard.yaml"),
        "github-url": f"https://github.com/{repo}/tree/main/dashboards/{c.slug}",
        "source-folder": c.slug,
        "schematic-preview": c.screenshot is None,
        # text fields instead of switch-bound visibility: Webflow does not hide a switch-bound element on false
        "preview-note": ("Schematic layout preview generated from the template. No screenshot was contributed yet."
                         if c.screenshot is None else ""),
        "preview-badge": "Schematic preview" if c.screenshot is None else "",
        "created": created,
        "updated": updated,
        "page-url": page,
        "page-link": page,
        "related-queries": related_ids,
    }
    if img_path:
        fd[IMG_FIELD] = {"url": raw_url(repo, sha, f"dashboards/{c.slug}/{img_path.name}"),
                         "alt": f"{fd['name']} – Falcon Next-Gen SIEM dashboard"}
    return fd


def diff_dashboard_fields(desired: dict, existing: dict) -> list[str]:
    changed = []
    for k, v in desired.items():
        e = existing.get(k)
        if k in ("explanation", "widgets-html"):
            if html_text(v) != html_text(e):
                changed.append(k)
        elif k == "related-queries":
            if list(v or []) != list(e or []):
                changed.append(k)
        elif k == IMG_FIELD:
            # Webflow rewrites the url to its CDN; we track the source url in `screenshot-source`
            continue
        elif k == "schematic-preview":
            if bool(v) != bool(e):
                changed.append(k)
        elif k in ("created", "updated"):
            if str(v or "")[:10] != str(e or "")[:10]:   # Webflow returns full ISO timestamps
                changed.append(k)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            if e is None or float(v) != float(e):
                changed.append(k)
        else:
            if (v or "") != (e or "") and str(v or "").strip() != str(e or "").strip():
                changed.append(k)
    src = desired.get("screenshot-source")
    if src and src != existing.get("screenshot-source"):
        changed.append(IMG_FIELD)
    return changed


# ----------------------------------------------------------------------------- run
def run(args) -> int:
    token = os.environ.get("WEBFLOW_API_TOKEN")
    cid = os.environ.get("WEBFLOW_DASHBOARDS_COLLECTION_ID")
    qcid = os.environ.get("WEBFLOW_COLLECTION_ID")
    for k, v in (("WEBFLOW_API_TOKEN", token), ("WEBFLOW_DASHBOARDS_COLLECTION_ID", cid)):
        if not v:
            log(f"{k} not set")
            return 2
    repo, sha = repo_and_sha()
    ddir = Path(os.environ.get("DASHBOARDS_DIR", "dashboards"))
    qdir = Path(os.environ.get("QUERIES_DIR", "queries"))

    contribs: list[DashboardContribution] = []
    bad = 0
    for f in contribution_folders(ddir):
        c = load_contribution(f)
        if c.errors:
            bad += 1
            for e in c.errors:
                log(f"✗ {f}: {e}")
            continue
        if not c.screenshot and not c.preview:
            log(f"✗ {f}: no screenshot and no preview.png – run render_dashboard_preview.py --missing-only first")
            bad += 1
            continue
        contribs.append(c)
    if bad:
        raise SystemExit(f"{bad} dashboard folder(s) invalid – aborting sync (validate should have caught this)")
    log(f"Loaded {len(contribs)} dashboard(s) from {ddir}/ at {sha[:7]}")

    wf = Webflow(token, cid, dry_run=args.dry_run)
    existing = wf.list_items()
    log(f"Fetched {len(existing)} dashboard items from Webflow")
    existing_by_folder = {}
    for it in existing:
        sf = (it["fieldData"].get("source-folder") or "").strip()
        if sf and sf not in existing_by_folder:
            existing_by_folder[sf] = it

    # related queries -> item ids in the queries collection
    hub_ids: dict[str, str] = {}
    hub = []
    if qcid:
        qwf = Webflow(token, qcid, dry_run=True)
        for it in qwf.list_items():
            sf = (it["fieldData"].get("source-file") or "").strip()
            if sf:
                hub_ids[sf] = it["id"]
        hub = load_hub_queries(qdir)
        log(f"Loaded {len(hub)} hub queries, {len(hub_ids)} mapped to Webflow items")
    else:
        log("WEBFLOW_COLLECTION_ID not set – related-queries will be empty")

    # slugs: folder name is the slug by contract; keep an existing item's slug if it differs (URL stability)
    for c in contribs:
        ex = existing_by_folder.get(c.slug)
        if ex and ex["fieldData"].get("slug") and ex["fieldData"]["slug"] != c.slug:
            log(f"ℹ {c.slug}: keeping existing slug '{ex['fieldData']['slug']}'")
            c.slug_override = ex["fieldData"]["slug"]  # type: ignore[attr-defined]

    desired_all: dict[str, dict] = {}
    for c in contribs:
        rel = [hub_ids[sf] for sf in related_for(c, hub) if sf in hub_ids]
        fd = field_data(c, repo, sha, rel)
        if getattr(c, "slug_override", None):
            fd["slug"] = c.slug_override  # type: ignore[attr-defined]
            fd["page-url"] = PAGE_PREFIX + fd["slug"]
        if IMG_FIELD in fd:
            fd["screenshot-source"] = fd[IMG_FIELD]["url"]
        desired_all[c.slug] = fd

    repo_folders = set(desired_all)
    to_delete = [it for sf, it in existing_by_folder.items() if sf not in repo_folders]
    to_create = [sf for sf in desired_all if sf not in existing_by_folder]
    log("")
    log(f"Plan: create {len(to_create)}, delete {len(to_delete)}, check {len(desired_all) - len(to_create)} for changes")
    for sf in to_create:
        log(f"  + create  dashboards/{sf}  ->  {PAGE_PREFIX}{desired_all[sf]['slug']}")
    for it in to_delete:
        log(f"  - delete  dashboards/{it['fieldData'].get('source-folder')}")

    if to_delete and not args.no_delete and existing:
        frac = len(to_delete) / len(existing)
        if frac > MAX_DELETE_FRACTION and not args.force and len(existing) >= 5:  # small collections: deletes are expected
            log(f"\n✗ Refusing to delete {len(to_delete)}/{len(existing)} items ({frac:.0%}) – exceeds "
                f"{MAX_DELETE_FRACTION:.0%} safety limit. Re-run with --force if intended.")
            return 3

    if to_create:
        wf.create_live([desired_all[sf] for sf in to_create])
        log(f"Created {len(to_create)} item(s)")

    updates, change_log = [], []
    for sf, fd in desired_all.items():
        ex = existing_by_folder.get(sf)
        if not ex:
            continue
        changed = diff_dashboard_fields(fd, ex["fieldData"])
        if changed:
            body = dict(fd)
            if IMG_FIELD not in changed:
                body.pop(IMG_FIELD, None)   # don't make Webflow re-download an unchanged image
            updates.append((ex["id"], body))
            change_log.append(f"  ~ update  dashboards/{sf}  [{', '.join(changed)}]")
    for line in change_log:
        log(line)
    if updates:
        wf.update_live(updates)
    log(f"Updated {len(updates)} item(s)")

    if to_delete and not args.no_delete:
        wf.delete([it["id"] for it in to_delete])
        log(f"Deleted {len(to_delete)} item(s)")

    summary = (f"{'DRY RUN – ' if args.dry_run else ''}dashboards: created {len(to_create)}, updated {len(updates)}, "
               f"deleted {0 if args.no_delete else len(to_delete)}, API calls {wf.calls}")
    log(f"\n{summary}")
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(f"### Webflow dashboard sync\n{summary}\n\n")
            for line in [f"  + create  dashboards/{sf}" for sf in to_create] + change_log + \
                        [f"  - delete  dashboards/{it['fieldData'].get('source-folder')}" for it in to_delete]:
                fh.write(f"- `{line.strip()}`\n")
    return 0


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-delete", action="store_true")
    p.add_argument("--force", action="store_true")
    sys.exit(run(p.parse_args()))


if __name__ == "__main__":
    main()
