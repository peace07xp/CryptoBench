
import csv
import sys
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit("Usage: python my_project.py results/run-1")

output_dir = Path(sys.argv[1])
output_dir.mkdir(parents=True, exist_ok=True)

csv_path = output_dir / "raw.csv"

with csv_path.open("w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "part", "algorithm", "operation",
        "message_bytes", "run", "nanoseconds"
    ])

print(f"Created {csv_path}")

