#!/usr/bin/env python3
# Read a Home Assistant SQLite recorder snapshot and write ha_states.csv.
import argparse
from contextlib import closing
import csv
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile


# HA 2025.1 stores entity IDs in states_meta and Unix seconds in last_updated_ts.
# old_state_id points to the previous recorded row, which may have been purged.
# Include all domains. A row needs an entity ID and epoch to enter this export.
# context_user_id links a state change to the authenticated user session that caused
# it: it is populated for owner actions through the HA UI/API and NULL for state
# changes driven straight through MQTT (the attacker). It is the hub-zone discriminator
# between the owner's unlock (G0) and the attacker's unlock (G5). Depending on the HA
# version it is a TEXT column (context_user_id) or a BLOB (context_user_id_bin); the
# column is detected at runtime and normalised to a hex string either way.
# https://github.com/home-assistant/core/blob/2025.1.0/homeassistant/components/recorder/db_schema.py


def _context_expr(connection) -> str:
    """Return a SQL expression yielding the context user id as text, or '' literal.

    Recent Home Assistant keeps the user context in the BLOB column
    context_user_id_bin and leaves the legacy TEXT column context_user_id empty,
    so we coalesce the first NON-EMPTY of whichever columns exist (BLOB rendered
    as lowercase hex). Selecting the text column alone would wrongly report every
    context as empty.
    """
    cols = {row[1] for row in connection.execute("PRAGMA table_info(states)")}
    exprs = []
    if "context_user_id" in cols:
        exprs.append("nullif(current.context_user_id, '')")
    if "context_user_id_bin" in cols:
        exprs.append("nullif(lower(hex(current.context_user_id_bin)), '')")
    if not exprs:
        return "''"
    return "coalesce(" + ", ".join(exprs) + ", '')"


def _query(context_expr: str) -> str:
    return f"""
SELECT current.last_updated_ts, meta.entity_id, current.state, previous.state,
       {context_expr}
FROM states AS current
JOIN states_meta AS meta ON meta.metadata_id = current.metadata_id
LEFT JOIN states AS previous
    ON previous.state_id = current.old_state_id
    AND previous.metadata_id = current.metadata_id
WHERE current.last_updated_ts IS NOT NULL AND meta.entity_id IS NOT NULL
ORDER BY current.last_updated_ts, current.state_id
"""


def export_states(database, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / "ha_states.csv"

    # Work on an offline copy so SQLite can recover its journal or rebuild its
    # WAL index without writing beside the evidence. Acquire the DB and its
    # sidecars together before running this script.
    # https://www.sqlite.org/wal.html
    with tempfile.TemporaryDirectory(dir=out_dir) as stage:
        scratch = Path(stage) / "recorder.db"
        shutil.copyfile(database, scratch)
        for suffix in ("-wal", "-journal"):
            sidecar = database.with_name(database.name + suffix)
            if sidecar.exists():
                shutil.copyfile(sidecar, scratch.with_name(scratch.name + suffix))

        staged_csv = Path(stage) / output.name
        with closing(sqlite3.connect(scratch)) as connection:
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA query_only = ON")
            rows = connection.execute(_query(_context_expr(connection)))
            with staged_csv.open("x", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(("ts_utc", "entity_id", "state", "old_state", "context_user_id"))
                for epoch, entity, state, old_state, ctx in rows:
                    utc = datetime.fromtimestamp(epoch, timezone.utc)
                    writer.writerow((utc.isoformat(timespec="microseconds"), entity,
                                     state, old_state, ctx or ""))
        os.link(staged_csv, output)
    return output


def main():
    parser = argparse.ArgumentParser(
        description="Export all recorder domains, including lock, binary_sensor and switch."
    )
    parser.add_argument("database", type=Path, help="Offline home-assistant_v2.db snapshot")
    parser.add_argument("--out-dir", type=Path, default=Path("analysis-out"))
    args = parser.parse_args()
    if not args.database.is_file():
        parser.exit(1, f"Missing Home Assistant database: {args.database}\n")
    try:
        output = export_states(args.database, args.out_dir)
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, f"Cannot export states from {args.database}: {exc}\n")
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
