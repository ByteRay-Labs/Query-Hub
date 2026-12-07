#!/usr/bin/env python3
"""
Shared code for dashboards/<slug>/ contributions: loading, validation and derived metadata.

Used by validate_dashboard.py (CI check), render_dashboard_preview.py (schematic fallback image)
and sync_dashboards.py (Webflow sync). Keep it dependency-light: PyYAML only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Same vocabulary as queries/ (see .github/workflows/validate.yml)
VALID_TAGS = ["Hunting", "Monitoring", "Detection"]
VALID_LOG_SOURCES = ["Endpoint", "Network", "Identity", "Cloud", "Mail", "Other"]
VALID_MODULES = ["Insight", "Identity", "Spotlight", "CSPM / ASPM / DSPM", "Data Protection", "IT Automation"]

DASHBOARD_FILE = "dashboard.yaml"
META_FILE = "meta.yml"
SCREENSHOT_NAMES = ("screenshot.png", "screenshot.jpg", "screenshot.jpeg")
PREVIEW_FILE = "preview.png"            # generated schematic fallback, committed by CI
ALLOWED_FILES = {DASHBOARD_FILE, META_FILE, PREVIEW_FILE, "README.md", *SCREENSHOT_NAMES}

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCHEMA_PREFIX = "https://schemas.humio.com/dashboard/"

SCREENSHOT_MIN_W = 1600
SCREENSHOT_MIN_H = 900
SCREENSHOT_MAX_BYTES = 1_500_000
SCREENSHOT_RATIO = 16 / 9
SCREENSHOT_RATIO_TOL = 0.06   # ±6 % around 16:9

# tag fields in CQL that identify a data source: #event_simpleName=…, #repo=…, #event.dataset=…
_TAG_ASSIGN = re.compile(r"#(event_simpleName|event\.dataset|event\.module|event\.kind|repo|Vendor|Product|type)"
                         r"\s*(?:=|:=)\s*(?:\"([^\"]+)\"|/([^/]+)/|([A-Za-z0-9_.\-*]+))")
_TAG_IN = re.compile(r"#?(event_simpleName|event\.dataset|event\.module|repo)\s*=\s*in\(\s*\[([^\]]+)\]|"
                     r"in\(\s*field\s*=\s*\"?#?(event_simpleName|event\.dataset|event\.module|repo)\"?\s*,\s*values\s*=\s*\[([^\]]+)\]")
_PLAIN_ESN = re.compile(r"(?<![#\w])event_simpleName\s*=\s*(?:\"([^\"]+)\"|([A-Za-z0-9_]+))")


@dataclass
class Widget:
    id: str
    type: str                 # query | note | parameterPanel
    title: str
    x: int
    y: int
    width: int
    height: int
    section: str | None = None
    visualization: str | None = None
    query: str | None = None
    description: str | None = None


@dataclass
class DashboardContribution:
    folder: Path
    slug: str
    meta: dict
    dashboard: dict
    widgets: list[Widget]
    sections: list[dict]          # [{id, title, order, widgetIds}]
    screenshot: Path | None
    preview: Path | None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # ---- derived ---------------------------------------------------------
    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def query_widgets(self) -> list[Widget]:
        return [w for w in self.widgets if w.type == "query"]

    @property
    def widget_types(self) -> list[str]:
        seen = []
        for w in self.widgets:
            t = w.visualization if w.type == "query" else w.type
            if t and t not in seen:
                seen.append(t)
        return seen

    @property
    def data_sources(self) -> list[str]:
        """Values of #event_simpleName / #repo / #event.dataset … across all widget queries, in first-seen order."""
        out: list[str] = []
        for w in self.query_widgets:
            for v in extract_data_sources(w.query or ""):
                if v not in out:
                    out.append(v)
        return out

    @property
    def data_source_keys(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for w in self.query_widgets:
            for k, v in extract_data_source_pairs(w.query or ""):
                out.setdefault(k, [])
                if v not in out[k]:
                    out[k].append(v)
        return out

    @property
    def data_source_groups(self) -> list[str]:
        """Coarse data-source families for the site filter: 'Falcon sensor', 'Identity Protection',
        'Falcon audit', or ONE entry per third-party product ('VMware vCenter', 'Microsoft Entra ID').
        Derived from data_source_keys. Datasets of the same product collapse into that product, and the
        bare vendor is only listed when the queries name nothing more specific - otherwise every
        '#event.dataset' value of a third-party dashboard would become its own filter chip."""
        vendors: list[str] = []
        families: list[str] = []
        for key, vals in self.data_source_keys.items():
            for v in vals:
                g = group_data_source(key, v)
                if not g:
                    continue
                target = vendors if key == "Vendor" else families
                if g not in target:
                    target.append(g)
        known = set(_DATASET_NAMES.values()) | set(_FALCON_FAMILIES)
        out: list[str] = []
        has_product = False
        for f in families:
            if f not in _FALCON_FAMILIES:
                has_product = True
                # unknown product of a single vendor: "Vendor Product" instead of two separate entries
                if f not in known and len(vendors) == 1 and not f.lower().startswith(vendors[0].lower()):
                    f = f"{vendors[0]} {f}"
            if f not in out:
                out.append(f)
        if not has_product:
            out += [v for v in vendors if v not in out]
        return out

    def meta_list(self, key: str) -> list[str]:
        v = self.meta.get(key)
        if v is None:
            return []
        if isinstance(v, str):
            return [v]
        return [str(x) for x in v]


# ----------------------------------------------------------------------------- CQL data sources
def _expand_value(val: str) -> list[str]:
    """Turn a regex-ish tag value into plain names: ^Prefix(A|B)Suffix$ -> PrefixASuffix, PrefixBSuffix.
    Values that stay regex-like (wildcards, classes, quantifiers) are dropped."""
    v = val.strip().strip("^$")
    if not v:
        return []
    m = re.fullmatch(r"([A-Za-z0-9_.\-]*)\(([A-Za-z0-9_.\-|]+)\)([A-Za-z0-9_.\-]*)", v)
    if m:
        return [m.group(1) + alt + m.group(3) for alt in m.group(2).split("|") if alt]
    if re.search(r"[\\\[\]()*+?{}|^$]", v):
        return []
    return [v]


def extract_data_source_pairs(cql: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    cql_nc = "\n".join(line.split("//")[0] for line in cql.splitlines())  # strip // comments
    for m in _TAG_ASSIGN.finditer(cql_nc):
        key = m.group(1)
        val = m.group(2) or m.group(3) or m.group(4)
        for v in _expand_value(val or ""):
            pairs.append((key, v))
    for m in _TAG_IN.finditer(cql_nc):
        key = m.group(1) or m.group(3)
        vals = m.group(2) or m.group(4) or ""
        for v in re.findall(r"\"([^\"]+)\"|([A-Za-z0-9_.\-]+)", vals):
            val = v[0] or v[1]
            for x in _expand_value(val or ""):
                pairs.append((key, x))
    for m in _PLAIN_ESN.finditer(cql_nc):
        val = m.group(1) or m.group(2)
        for x in _expand_value(val or ""):
            pairs.append(("event_simpleName", x))
    # de-dupe, keep order
    seen, out = set(), []
    for p in pairs:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


_IDP_PREFIXES = ("ActiveDirectory", "Idp", "IdentityProtection")
_AUDIT_HINTS = ("falcon_audit", "falcon.audit", "falcon.cloud", "cs.audit")
_FALCON_FAMILIES = ("Falcon sensor", "Identity Protection", "Falcon audit", "Falcon detections", "Third-party logs")
_VENDOR_NAMES = {"microsoft": "Microsoft", "crowdstrike": "CrowdStrike", "okta": "Okta", "cisco": "Cisco",
                 "vmware": "VMware", "broadcom": "Broadcom",
                 "paloalto": "Palo Alto", "palo_alto": "Palo Alto", "fortinet": "Fortinet", "aws": "AWS",
                 "amazon": "AWS", "google": "Google", "gcp": "Google Cloud", "azure": "Azure", "zscaler": "Zscaler",
                 "proofpoint": "Proofpoint", "abnormal": "Abnormal", "vectra": "Vectra", "checkpoint": "Check Point"}
_DATASET_NAMES = {"defender-identity": "Microsoft Defender for Identity", "defender-endpoint": "Microsoft Defender",
                  "entra": "Microsoft Entra ID", "azuread": "Microsoft Entra ID", "o365": "Microsoft 365",
                  "office365": "Microsoft 365", "m365": "Microsoft 365", "cloudtrail": "AWS CloudTrail", "okta": "Okta",
                  "vcenter": "VMware vCenter", "esxi": "VMware ESXi", "vsphere": "VMware vSphere",
                  "falcon.identity": "Identity Protection", "sensor_metadata": "Falcon sensor",
                  "detections": "Falcon detections"}


def group_data_source(key: str, value: str) -> str:
    """Map one (tag key, value) pair to a coarse family label."""
    v = value.strip()
    lv = v.lower()
    if key == "event_simpleName":
        if v.startswith(_IDP_PREFIXES):
            return "Identity Protection"
        return "Falcon sensor"
    if any(h in lv for h in _AUDIT_HINTS):
        return "Falcon audit"
    if key == "Vendor":
        return _VENDOR_NAMES.get(lv, v.replace("_", " ").title())
    if key in ("event.kind", "type"):
        return ""
    if key in ("event.module", "event.dataset", "Product", "repo"):
        for k, name in _DATASET_NAMES.items():
            if k in lv:
                return name
        if lv in ("search-all", "third-party", "base_sensor", "falcon"):
            return "Falcon sensor" if lv != "third-party" else "Third-party logs"
        # '#event.dataset=module.dataset': the module names the product, the dataset is detail
        base = v.split(".", 1)[0] if key == "event.dataset" else v
        return base.replace("_", " ").replace("-", " ").title()
    return v


def extract_data_sources(cql: str) -> list[str]:
    return [v for _, v in extract_data_source_pairs(cql)]


def normalize_cql(cql: str) -> str:
    """For matching dashboard widget queries against Hub queries: drop comments, collapse whitespace."""
    lines = []
    for line in cql.splitlines():
        line = line.split("//")[0].strip()
        if line:
            lines.append(line)
    s = " ".join(lines)
    s = re.sub(r"\s*\|\s*", " | ", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip().lower()


# ----------------------------------------------------------------------------- loading
def _as_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v]


def load_contribution(folder: Path) -> DashboardContribution:
    """Load + validate one dashboards/<slug>/ folder. Never raises; problems land in .errors / .warnings."""
    folder = Path(folder)
    errors: list[str] = []
    warnings: list[str] = []
    slug = folder.name
    meta: dict = {}
    dash: dict = {}
    widgets: list[Widget] = []
    sections: list[dict] = []

    if not SLUG_RE.match(slug):
        errors.append(f"folder name '{slug}' must be lowercase letters, digits and single hyphens (it becomes the URL)")

    # unexpected files
    for p in sorted(folder.iterdir()):
        if p.name.startswith("."):
            continue
        if p.is_dir():
            errors.append(f"unexpected sub-folder '{p.name}' (only files are allowed)")
        elif p.name not in ALLOWED_FILES:
            errors.append(f"unexpected file '{p.name}' (allowed: dashboard.yaml, meta.yml, screenshot.png/jpg)")

    # ---- meta.yml
    mp = folder / META_FILE
    if not mp.exists():
        errors.append(f"missing {META_FILE}")
    else:
        try:
            meta = yaml.safe_load(mp.read_text(encoding="utf-8")) or {}
            if not isinstance(meta, dict):
                errors.append(f"{META_FILE}: root must be a mapping")
                meta = {}
        except yaml.YAMLError as e:
            errors.append(f"{META_FILE}: YAML parse error: {e}")
            meta = {}
        if meta:
            for key in ("name", "description"):
                v = meta.get(key)
                if not isinstance(v, str) or not v.strip():
                    errors.append(f"{META_FILE}: '{key}' is required and must be a non-empty string")
            if isinstance(meta.get("name"), str) and len(meta["name"]) > 120:
                errors.append(f"{META_FILE}: 'name' longer than 120 characters")
            if isinstance(meta.get("description"), str) and len(meta["description"]) > 400:
                warnings.append(f"{META_FILE}: 'description' is long ({len(meta['description'])} chars); the tile shows ~2 lines")
            for key, allowed in (("tags", VALID_TAGS), ("log_sources", VALID_LOG_SOURCES),
                                 ("cs_required_modules", VALID_MODULES)):
                vals = meta.get(key)
                if vals is None:
                    continue
                if not isinstance(vals, list):
                    errors.append(f"{META_FILE}: '{key}' must be a list")
                    continue
                for v in vals:
                    if v not in allowed:
                        errors.append(f"{META_FILE}: invalid value '{v}' in '{key}'. Must be one of {allowed}")
            mids = meta.get("mitre_ids")
            if mids is not None:
                if not isinstance(mids, list):
                    errors.append(f"{META_FILE}: 'mitre_ids' must be a list")
                else:
                    for v in mids:
                        if not isinstance(v, str) or not re.match(r"^T\d{4}(\.\d{3})?$", v):
                            errors.append(f"{META_FILE}: MITRE id '{v}' must look like T1021 or T1021.001")
            for key in ("explanation", "author"):
                if key in meta and meta[key] is not None and not isinstance(meta[key], str):
                    errors.append(f"{META_FILE}: '{key}' must be a string")
            if not meta.get("author"):
                warnings.append(f"{META_FILE}: no 'author', the dashboard will be shown without credit")
            if not meta.get("explanation"):
                warnings.append(f"{META_FILE}: no 'explanation', the detail page will only have the description")
            unknown = set(meta) - {"name", "description", "explanation", "author", "tags", "log_sources",
                                   "cs_required_modules", "mitre_ids", "requirements"}
            for k in sorted(unknown):
                warnings.append(f"{META_FILE}: unknown field '{k}' is ignored")

    # ---- dashboard.yaml
    dp = folder / DASHBOARD_FILE
    if not dp.exists():
        errors.append(f"missing {DASHBOARD_FILE}")
    else:
        try:
            dash = yaml.safe_load(dp.read_text(encoding="utf-8")) or {}
            if not isinstance(dash, dict):
                errors.append(f"{DASHBOARD_FILE}: root must be a mapping")
                dash = {}
        except yaml.YAMLError as e:
            errors.append(f"{DASHBOARD_FILE}: YAML parse error: {e}")
            dash = {}
        if dash:
            schema = str(dash.get("$schema") or "")
            if not schema.startswith(SCHEMA_PREFIX):
                errors.append(f"{DASHBOARD_FILE}: '$schema' must be {SCHEMA_PREFIX}vX.Y.Z (is this a Falcon export?)")
            if not isinstance(dash.get("name"), str) or not dash["name"].strip():
                errors.append(f"{DASHBOARD_FILE}: 'name' is required")
            wraw = dash.get("widgets")
            if not isinstance(wraw, dict) or not wraw:
                errors.append(f"{DASHBOARD_FILE}: 'widgets' must be a non-empty mapping keyed by widget id")
                wraw = {}
            sraw = dash.get("sections")
            if sraw is not None and not isinstance(sraw, dict):
                errors.append(f"{DASHBOARD_FILE}: 'sections' must be a mapping keyed by section id")
                sraw = {}
            sraw = sraw or {}
            section_of: dict[str, str] = {}
            for sid, s in sraw.items():
                if not isinstance(s, dict):
                    errors.append(f"{DASHBOARD_FILE}: section '{sid}' must be a mapping")
                    continue
                ids = _as_list(s.get("widgetIds"))
                for wid in ids:
                    section_of[wid] = sid
                sections.append({"id": sid, "title": s.get("title") or sid,
                                 "order": s.get("order", 0), "widgetIds": ids})
            sections.sort(key=lambda s: (s["order"], s["id"]))
            for wid, w in wraw.items():
                if not isinstance(w, dict):
                    errors.append(f"{DASHBOARD_FILE}: widget '{wid}' must be a mapping")
                    continue
                wtype = str(w.get("type") or ("query" if "queryString" in w else "note"))
                try:
                    x, y, wd, ht = int(w.get("x", 0)), int(w.get("y", 0)), int(w.get("width", 0)), int(w.get("height", 0))
                except (TypeError, ValueError):
                    errors.append(f"{DASHBOARD_FILE}: widget '{wid}' has non-integer x/y/width/height")
                    continue
                if not (0 <= x <= 11 and 1 <= wd <= 12 and x + wd <= 12 and y >= 0 and ht >= 0):
                    errors.append(f"{DASHBOARD_FILE}: widget '{wid}' is outside the 12-column grid (x={x}, width={wd})")
                title = str(w.get("title") or "")
                q = w.get("queryString") if wtype == "query" else None
                if wtype == "query" and (not isinstance(q, str) or not q.strip()):
                    errors.append(f"{DASHBOARD_FILE}: query widget '{wid}' has an empty queryString")
                widgets.append(Widget(id=str(wid), type=wtype, title=title, x=x, y=y, width=wd, height=ht,
                                      section=section_of.get(str(wid)),
                                      visualization=w.get("visualization") if wtype == "query" else None,
                                      query=q if isinstance(q, str) else None,
                                      description=(w.get("text") if wtype == "note" else w.get("description"))
                                      if isinstance(w.get("text") if wtype == "note" else w.get("description"), str) else None))
            if sraw:
                listed = set(section_of)
                for w in widgets:
                    if w.id not in listed:
                        warnings.append(f"{DASHBOARD_FILE}: widget '{w.id}' is not listed in any section")
            if not any(w.type == "query" for w in widgets):
                errors.append(f"{DASHBOARD_FILE}: no query widgets found")
            # tenant-specific smells (warn only, reviewers decide)
            for w in widgets:
                blob = " ".join(filter(None, [w.title, w.query or "", w.description or ""]))
                if re.search(r"\b[0-9a-f]{32}\b", blob):
                    warnings.append(f"{DASHBOARD_FILE}: widget '{w.id}' contains a 32-hex value (CID/AID?) – remove tenant specifics")
                if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob) and not re.search(r"\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.", blob):
                    warnings.append(f"{DASHBOARD_FILE}: widget '{w.id}' contains a public IPv4 literal – make sure it is not tenant-specific")

    # ---- screenshot / preview
    screenshot = next((folder / n for n in SCREENSHOT_NAMES if (folder / n).exists()), None)
    preview = folder / PREVIEW_FILE if (folder / PREVIEW_FILE).exists() else None
    if screenshot:
        size = screenshot.stat().st_size
        if size > SCREENSHOT_MAX_BYTES:
            errors.append(f"{screenshot.name}: {size/1e6:.2f} MB exceeds the {SCREENSHOT_MAX_BYTES/1e6:.1f} MB limit (compress it)")
        try:
            from PIL import Image  # optional dependency
            with Image.open(screenshot) as im:
                w, h = im.size
                fmt = (im.format or "").upper()
            if fmt not in ("PNG", "JPEG"):
                errors.append(f"{screenshot.name}: must be PNG or JPEG, got {fmt or 'unknown'}")
            if w < SCREENSHOT_MIN_W or h < SCREENSHOT_MIN_H:
                errors.append(f"{screenshot.name}: {w}×{h} px is below the minimum {SCREENSHOT_MIN_W}×{SCREENSHOT_MIN_H}")
            ratio = w / h if h else 0
            if abs(ratio - SCREENSHOT_RATIO) / SCREENSHOT_RATIO > SCREENSHOT_RATIO_TOL:
                errors.append(f"{screenshot.name}: aspect ratio {ratio:.2f} is not 16:9 (±6 %) – crop to the dashboard area")
        except ImportError:
            warnings.append("Pillow not installed, screenshot dimensions not checked")
        except Exception as e:  # corrupt file etc.
            errors.append(f"{screenshot.name}: cannot be opened as an image ({e})")
    else:
        warnings.append("no screenshot.png – the site will show a schematic layout preview instead")

    return DashboardContribution(folder=folder, slug=slug, meta=meta, dashboard=dash, widgets=widgets,
                                 sections=sections, screenshot=screenshot, preview=preview,
                                 errors=errors, warnings=warnings)


def contribution_folders(root: Path) -> list[Path]:
    """All real dashboard folders under dashboards/ (skips _template and other _-prefixed folders)."""
    root = Path(root)
    if not root.exists():
        return []
    return sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(("_", ".")))
