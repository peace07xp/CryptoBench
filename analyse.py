"""Validate real CryptoBench CSV files and produce report tables/plots.

Usage: python analyse.py
Requires matplotlib for plotting: python -m pip install matplotlib

Never creates or modifies benchmark measurements. All published numbers come
only from the user's raw.csv files (with warm-up run 0 excluded).
"""

import csv
import statistics
from collections import defaultdict
from pathlib import Path

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError as exc:
    raise SystemExit("Install matplotlib first: python -m pip install matplotlib") from exc

KEM = [
    "RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384",
    "ECDH-P-521", "X25519", "ML-KEM-768", "ML-KEM-1024",
]
SIGNATURE = [
    "RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384",
    "ECDSA-P-521", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
]
AEAD = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
SIZES = [64, 1024, 16384, 1048576]
HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]
OUT = Path("report_assets")


def expected_keys():
    expected = {}
    for algorithm in KEM:
        for op in ("keygen", "encapsulate", "decapsulate"):
            expected[("kem", algorithm, op, 0)] = (
                21 if algorithm.startswith("RSA-OAEP") and op == "keygen" else 101
            )
    for algorithm in SIGNATURE:
        for op in ("keygen", "sign", "verify"):
            expected[("signature", algorithm, op, 0)] = (
                21 if algorithm.startswith("RSA-PSS") and op == "keygen" else 101
            )
    for algorithm in AEAD:
        for size in SIZES:
            for op in ("encrypt", "decrypt"):
                expected[("aead", algorithm, op, size)] = 101
    return expected


def read_and_validate(path):
    actual = defaultdict(dict)
    with path.open(newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != HEADER:
            raise ValueError(f"{path}: CSV header must be exactly {','.join(HEADER)}")
        for line_num, row in enumerate(reader, 2):
            try:
                key = (row["part"], row["algorithm"], row["operation"],
                       int(row["message_bytes"]))
                run = int(row["run"])
                ns = int(row["nanoseconds"])
                if run < 0 or ns <= 0:
                    raise ValueError("negative run or non-positive nanoseconds")
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{path} line {line_num}: invalid values: {row}") from exc
            if run in actual[key]:
                raise ValueError(f"{path}: duplicate run {run} for {key}")
            actual[key][run] = ns

    expected = expected_keys()
    if set(actual) != set(expected):
        missing = list(set(expected) - set(actual))
        extra = list(set(actual) - set(expected))
        raise ValueError(f"{path}: incomplete or unexpected groups. Missing={missing[:5]}, extra={extra[:5]}")
    for key, count in expected.items():
        if set(actual[key]) != set(range(count)):
            raise ValueError(f"{path}: bad run numbers for {key}; expected 0..{count - 1}")
    n_rows = sum(len(v) for v in actual.values())
    assert n_rows == 8063, n_rows
    print(f"Validated {path}: {n_rows} actual measurement rows (plus header)")
    return actual


def stats_ms(actual, key):
    # Exclude warm-up run 0, as required in the project brief.
    runs = actual[key]
    ordered = [runs[i] for i in range(1, len(runs))]
    median_ms = statistics.median(ordered) / 1_000_000
    q1, _, q3 = statistics.quantiles(ordered, n=4)
    iqr_ms = (q3 - q1) / 1_000_000
    return median_ms, iqr_ms


def fmt(value):
    return format(value, ".3g")


def table_data(actual, part):
    if part == "kem":
        algos, operations = KEM, ("keygen", "encapsulate", "decapsulate")
        items = [(alg, 0) for alg in algos]
    elif part == "signature":
        algos, operations = SIGNATURE, ("keygen", "sign", "verify")
        items = [(alg, 0) for alg in algos]
    else:
        operations = ("encrypt", "decrypt")
        items = [(alg, size) for alg in AEAD for size in SIZES]

    headers = ["Algorithm"] + (["Message bytes"] if part == "aead" else [])
    for op in operations:
        headers += [f"{op} median (ms)", f"{op} IQR (ms)"]
    rows = []
    for alg, size in items:
        row = [alg] + ([str(size)] if part == "aead" else [])
        for op in operations:
            median, iqr = stats_ms(actual, (part, alg, op, size))
            row += [fmt(median), fmt(iqr)]
        rows.append(row)
    return headers, rows


def save_csv_table(path, headers, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)


def markdown_table(headers, rows):
    line = "| " + " | ".join(headers) + " |"
    sep = "| " + " | ".join("---" for _ in headers) + " |"
    return "\n".join([line, sep] + ["| " + " | ".join(r) + " |" for r in rows])


def plot_bar(actual, part, path):
    algos = KEM if part == "kem" else SIGNATURE
    ops = ("keygen", "encapsulate", "decapsulate") if part == "kem" else ("keygen", "sign", "verify")
    xs = list(range(len(algos)))
    fig, ax = plt.subplots(figsize=(13, 6))
    width = 0.26
    for index, op in enumerate(ops):
        ys = [stats_ms(actual, (part, alg, op, 0))[0] for alg in algos]
        locations = [x + (index - 1) * width for x in xs]
        ax.bar(locations, ys, width=width, label=op)
    ax.set_xticks(xs)
    ax.set_xticklabels(algos, rotation=35, ha="right")
    ax.set_yscale("log")
    ax.set_ylabel("Median time (ms) — logarithmic scale")
    ax.set_xlabel("Algorithm")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(path, dpi=180)
    plt.close(fig)


def plot_aead(actual, path):
    fig, ax = plt.subplots(figsize=(10, 6))
    for alg in AEAD:
        ys = [stats_ms(actual, ("aead", alg, "encrypt", size))[0] for size in SIZES]
        ax.plot(SIZES, ys, marker="o", label=alg)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(SIZES)
    ax.set_xticklabels(["64 B", "1 KiB", "16 KiB", "1 MiB"])
    ax.set_xlabel("Message size (bytes) — logarithmic scale")
    ax.set_ylabel("Median encryption time (ms) — logarithmic scale")
    ax.grid(True, which="both", alpha=0.25)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=180)
    plt.close(fig)


def analyse_environment(name):
    path = Path("results") / name / "raw.csv"
    if not path.exists():
        print(f"Skipping {name}: {path} does not exist")
        return None
    measurements = read_and_validate(path)
    target = OUT / name
    target.mkdir(parents=True, exist_ok=True)
    sections = []
    for part, title in (
        ("kem", "Key Establishment"),
        ("signature", "Digital Signatures"),
        ("aead", "Authenticated Encryption"),
    ):
        headers, rows = table_data(measurements, part)
        save_csv_table(target / f"{part}_table.csv", headers, rows)
        if part == "aead":
            plot_aead(measurements, target / "aead_plot.png")
        else:
            plot_bar(measurements, part, target / f"{part}_plot.png")
        sections.append(
            f"### {title}\n\n" + markdown_table(headers, rows) +
            f"\n\n![{title} plot](report_assets/{name}/{part}_plot.png)\n"
        )
    return "\n".join(sections)


def main():
    OUT.mkdir(exist_ok=True)
    first = analyse_environment("run-1")
    if first is None:
        raise SystemExit("No results/run-1/raw.csv yet. Finish a complete run first.")
    second = analyse_environment("run-2")

    report = [
        "# CryptoBench — report draft from real measurements",
        "",
        "**Replace every square-bracketed placeholder with information from your own experiments.**",
        "",
        "## Part 1: Experimental Setup",
        "",
        "Environment 1: [CPU model and architecture; physical cores; RAM; OS; Python, cryptography and OpenSSL versions; mains/battery].",
        "",
        "Environment 2: [same details; explain battery setting, second device, or VM/hypervisor with cores/RAM].",
        "",
        "GitHub/GitLab repository: [URL]",
        "",
        "Measurement method: single-threaded, 101 separate timings per operation, except RSA keygen (21). Run 0 saved but excluded; report uses median and IQR calculated from the remaining runs. For AEAD a fresh nonce was generated before each encryption timer.",
        "",
        "## Part 2: Key Establishment — Environment 1",
        "",
        first.split("### Digital Signatures")[0],
        "## Part 3: Digital Signatures — Environment 1",
        "",
        "### Digital Signatures" + first.split("### Digital Signatures", 1)[1].split("### Authenticated Encryption")[0],
        "## Part 4: Authenticated Encryption — Environment 1",
        "",
        "### Authenticated Encryption" + first.split("### Authenticated Encryption", 1)[1],
        "## Part 5: Second Environment",
        "",
        (second or "[Run the unchanged script in environment 2 and repeat the three tables and three plots.]"),
        "",
        "## Part 6: Discussion of Results",
        "",
        "[Discuss fastest and slowest operations, citing exact median times from the tables.]",
        "",
        "[Discuss whether increasing security levels increases runtime, with numbers.]",
        "",
        "[Discuss how authenticated-encryption times change as message size grows.]",
        "",
        "[Compare classical and post-quantum KEMs and signatures with measured numbers.]",
        "",
        "[Explain environment 1 vs environment 2 differences using the CPU/power/VM information.]",
        "",
        "## References",
        "",
        "[Reference course notes and any external material actually used.]",
    ]
    output = Path("report_draft.md")
    output.write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"Report draft created: {output}")
    print(f"Tables and graphs saved under: {OUT}")


if __name__ == "__main__":
    main()
