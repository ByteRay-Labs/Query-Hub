#!/usr/bin/env python3
"""
Validate dashboard contributions (dashboards/<slug>/dashboard.yaml + meta.yml + screenshot).

CLI:
  python .github/scripts/validate_dashboard.py                 # all folders under dashboards/
  python .github/scripts/validate_dashboard.py dashboards/foo  # one or more folders
Exit code 1 if any folder has errors. Warnings never fail the check.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dashboardlib import contribution_folders, load_contribution  # noqa: E402


def main(argv: list[str]) -> int:
    folders = [Path(a) for a in argv] or contribution_folders(Path("dashboards"))
    if not folders:
        print("No dashboard folders found, nothing to validate.")
        return 0
    failed = 0
    for f in folders:
        if not f.is_dir():
            print(f"❌ {f}: not a folder")
            failed += 1
            continue
        c = load_contribution(f)
        for w in c.warnings:
            print(f"⚠️  {f}: {w}")
        for e in c.errors:
            print(f"❌ {f}: {e}")
        if c.ok:
            print(f"✅ {f}: {len(c.widgets)} widgets ({len(c.query_widgets)} queries), "
                  f"{len(c.sections)} sections, data sources: {', '.join(c.data_sources) or 'none detected'}, "
                  f"screenshot: {'yes' if c.screenshot else 'no (schematic preview)'}")
        else:
            failed += 1
    print(f"\n{len(folders) - failed} ok, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
