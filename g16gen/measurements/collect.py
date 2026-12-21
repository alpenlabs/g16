"""Write paired Fq measurements to stdout using a release g16gen binary."""

import csv
import json
import subprocess
import sys


def collect(binary):
    columns = (
        "target primary_inputs outputs source_gates and_gates xor_gates emitted_gates "
        "normalized_ids estimated_fanout_bytes max_fanout peak_scratch_slots "
        "zero_credit_outputs peak_transient_slots key_source_blake3"
    ).split()
    writer = csv.DictWriter(sys.stdout, columns, lineterminator="\n")
    writer.writeheader()
    for op in "double add sub neg half div6 mul square mul-gamma mul-delta inverse sqrt".split():
        for curve, width in [("bn254", 254), ("bls12-381", 381)]:
            target = f"{curve}-fq-{op}"
            raw = subprocess.check_output([binary, "measure", "--exact", target])
            report = json.loads(raw)
            outputs = report["output_ids"]
            expected = 1 if op == "sqrt" else width
            if report["target"] != target or len(outputs) != len(set(outputs)) or len(outputs) != expected:
                raise ValueError(f"unexpected target or outputs for {target}")
            report["outputs"] = len(outputs)
            report.setdefault("key_source_blake3", "")
            writer.writerow({k: report[k] for k in columns})


if __name__ == "__main__":
    collect(sys.argv[1])
