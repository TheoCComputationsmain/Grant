#!/usr/bin/env python3
"""Grant Radar crawler: indexes public MCP/agent tools and upserts audit records.

Uses grant.db adapter (SQLite locally, Neon Postgres when DATABASE_URL is set).
Never touches unprefixed mira_* tables.

Usage:
  python scripts/crawl_ecosystem.py --limit 100
  DATABASE_URL=... python scripts/crawl_ecosystem.py --limit 100
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from grant.radar import run_radar_crawl  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--db", default="", help="Optional local SQLite path override (sets GRANT_DB).")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.db:
        os.environ["GRANT_DB"] = args.db
    if args.dry_run:
        from grant.radar import collect_radar_records
        recs = collect_radar_records(args.limit)
        print(f"collected={len(recs)}")
        for r in recs[:5]:
            print(f"- {r.get('source')}: {r.get('name')}")
        return
    result = run_radar_crawl(limit=args.limit)
    # do not print secrets / DSNs
    print(f"collected={result.get('collected')} upserted={result.get('upserted')} errors={result.get('errors')} total_audits={result.get('total_audits')} postgres={result.get('postgres')}")


if __name__ == "__main__":
    main()
