# SPDX-License-Identifier: Apache-2.0
"""Deterministic weekly catalog classification, dedup & gap report generator."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _domain(url: str | None) -> str:
    if not url:
        return ""
    try:
        return (urlparse(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def analyze_catalog(catalog: dict[str, Any], *, thin_threshold: int = 8) -> dict[str, Any]:
    entries = catalog.get("entries") if isinstance(catalog, dict) else []
    if not isinstance(entries, list):
        entries = []

    by_cat: Counter[str] = Counter()
    by_access: Counter[str] = Counter()
    by_domain: dict[str, list[str]] = defaultdict(list)
    ids: Counter[str] = Counter()
    mcp_explicit = 0
    x402_enabled = 0
    missing_hc: list[str] = []
    missing_hc_blocked: list[str] = []

    for e in entries:
        if not isinstance(e, dict):
            continue
        eid = str(e.get("id") or "")
        if eid:
            ids[eid] += 1
        by_cat[str(e.get("category") or "uncategorized")] += 1
        acc = e.get("agent_access") or (e.get("access") if isinstance(e.get("access"), str) else None) or "unknown"
        by_access[str(acc)] += 1
        if e.get("supports_mcp") is True or e.get("mcp") or any("mcp" in str(k).lower() for k in (e.get("interfaces") or [])):
            mcp_explicit += 1
        x402_meta = e.get("x402")
        if e.get("supports_x402") is True or (isinstance(x402_meta, dict) and (x402_meta.get("supported") or x402_meta.get("enabled"))):
            x402_enabled += 1
        hc = e.get("healthcheck_url")
        if not hc:
            if str(acc) == "blocked":
                missing_hc_blocked.append(eid)
            else:
                missing_hc.append(eid)
        dom = _domain(hc or e.get("docs_url"))
        if dom and eid:
            by_domain[dom].append(eid)

    dup_ids = sorted(k for k, v in ids.items() if v > 1)
    shared_domains = {k: sorted(v) for k, v in sorted(by_domain.items()) if len(v) > 2}
    thin_cats = sorted(c for c, n in by_cat.items() if n < thin_threshold and c != "blocked-with-alternatives")

    return {
        "totalEntries": len(entries),
        "byCategory": dict(sorted(by_cat.items(), key=lambda x: (-x[1], x[0]))),
        "byAccess": dict(sorted(by_access.items(), key=lambda x: (-x[1], x[0]))),
        "mcpExplicit": mcp_explicit,
        "x402Enabled": x402_enabled,
        "duplicateIds": dup_ids,
        "sharedDomains": shared_domains,
        "thinCategories": thin_cats,
        "missingHealthcheckCount": len(missing_hc),
        "missingHealthcheckBlockedSkipped": len(missing_hc_blocked),
        "missingHealthcheckTotal": len(missing_hc) + len(missing_hc_blocked),
        "missingHealthcheckSample": sorted(missing_hc)[:10],
    }


def render_markdown(rep: dict[str, Any]) -> str:
    lines = [
        "## Weekly `agentapis` Classification & Balance Report",
        "",
        f"- **Total entries**: `{rep['totalEntries']}`",
        f"- **Explicit MCP entries**: `{rep['mcpExplicit']}`",
        f"- **Active x402 entries**: `{rep['x402Enabled']}`",
        f"- **Missing `healthcheck_url` (actionable, excl. blocked)**: `{rep['missingHealthcheckCount']}` (blocked skipped: `{rep.get('missingHealthcheckBlockedSkipped', 0)}`)",
        f"- **Duplicate IDs**: `{len(rep['duplicateIds'])}`",
        "",
        "### Category Distribution",
        "| Category | Count | Status |",
        "| :--- | :---: | :--- |",
    ]
    for cat, cnt in rep["byCategory"].items():
        st = "⚠️ Thin (expand)" if cat in rep["thinCategories"] else "OK"
        lines.append(f"| `{cat}` | {cnt} | {st} |")

    lines.extend(["", "### Access Policy Breakdown"])
    for acc, cnt in rep["byAccess"].items():
        lines.append(f"- `{acc}`: **{cnt}**")

    if rep["duplicateIds"]:
        lines.extend(["", "### Duplicate IDs (Action Needed)"])
        lines.extend(f"- `{d}`" for d in rep["duplicateIds"])

    if rep["sharedDomains"]:
        lines.extend(["", "### Shared Hosts (Portal/Docs Grouping)"])
        for dom, eids in list(rep["sharedDomains"].items())[:10]:
            lines.append(f"- `{dom}` ({len(eids)}): {', '.join(f'`{x}`' for x in eids)}")

    lines.extend([
        "",
        "_Automated read-only report (`agentapis.triage`). Changes require PR review, DCO `-s`, CI green, and maintainer approval._",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate weekly agentapis classification report")
    ap.add_argument("--catalog", default="dist/catalog.json")
    ap.add_argument("--out-md", default="")
    ap.add_argument("--out-json", default="")
    ap.add_argument("--allow-duplicates", action="store_true", help="Exit 0 even when duplicate IDs are found (report still flags them).")
    args = ap.parse_args(argv)

    data = json.loads(Path(args.catalog).read_text(encoding="utf-8"))
    rep = analyze_catalog(data)
    md = render_markdown(rep)
    if args.out_md:
        Path(args.out_md).write_text(md + "\n", encoding="utf-8")
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(md)
    return 0 if (args.allow_duplicates or not rep["duplicateIds"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
