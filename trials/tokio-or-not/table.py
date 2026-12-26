"""table.py FILE COLUMN...: the middle of the rounds for each lane and load, and (least to most) of the first column."""
import collections, json, statistics, sys
rows = [json.loads(line) for line in open(sys.argv[1])]
columns = sys.argv[2:]
loads = list(dict.fromkeys((row["load"], row["where"]) for row in rows))
for load in loads:
    print(f"\n### {load[0]} ({load[1]})\n\n| Lane | " + " | ".join(columns) + " | stolen ms |\n| --- |" + " ---: |" * (len(columns) + 1))
    for lane in dict.fromkeys(row["lane"] for row in rows):
        mine = [row for row in rows if row["lane"] == lane and (row["load"], row["where"]) == load]
        if not mine: continue
        cells = []
        for at, column in enumerate(columns):
            values = [row[column] for row in mine if column in row]
            middle = statistics.median(values) if values else 0
            cells.append(f"{middle:,.1f}" if middle < 1000 else f"{middle:,.0f}")
            if at == 0 and len(values) > 1: cells[-1] += f" ({min(values):,.0f} to {max(values):,.0f})"
        print(f"| {lane} | " + " | ".join(cells) + f" | {max(row.get('stolen_ms', 0) for row in mine)} |")
