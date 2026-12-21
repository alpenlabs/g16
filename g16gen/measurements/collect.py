"""Write field and Miller loop measurements to stdout using a release g16gen binary."""

import csv
import json
import subprocess
import sys

MILLER = "bls12-381-miller-loop"


def targets():
    """Yield name, input width, output width and leading inputs passed through."""
    for op in "double add sub neg half div6 mul square mul-gamma mul-delta inverse sqrt".split():
        for curve, width in [("bn254", 254), ("bls12-381", 381)]:
            inputs = 2 * width if op in ("add", "sub", "mul") else width
            yield f"{curve}-fq-{op}", inputs, 1 if op == "sqrt" else width, 0
    for op, inputs, passed in [
        ("mul", 9144, 0),
        ("square", 4572, 0),
        ("cyclotomic-square", 4572, 0),
        ("inverse", 4572, 0),
        ("conjugate", 4572, 2286),
        ("frobenius-1", 4572, 381),
        ("frobenius-2", 4572, 762),
        ("mul-by-014", 6858, 0),
        ("mul-by-014-gamma", 6096, 0),
        ("mul-by-014-delta", 6096, 0),
    ]:
        yield f"bls12-381-fq12-{op}", inputs, 4572, passed
    yield MILLER, 5715, 4572, 0


def collect(binary):
    columns = (
        "target primary_inputs outputs source_gates and_gates xor_gates emitted_gates "
        "normalized_ids estimated_fanout_bytes max_fanout peak_scratch_slots "
        "zero_credit_outputs peak_transient_slots key_source_blake3"
    ).split()
    writer = csv.DictWriter(sys.stdout, columns, lineterminator="\n")
    writer.writeheader()
    for target, inputs, expected, passed in targets():
        flag = "--counts-only" if target == MILLER else "--exact"
        report = json.loads(subprocess.check_output([binary, "measure", flag, target]))
        if target == MILLER:
            # Counts-only omits the target name and some replay fields.
            report.setdefault("target", target)
            for field in (
                "max_fanout", "peak_scratch_slots", "zero_credit_outputs", "peak_transient_slots"
            ):
                if report.setdefault(field, None) is not None:
                    raise ValueError(f"unexpected {field} for {target}")
        outputs = report["output_ids"]
        if (
            report["target"] != target
            or report["primary_inputs"] != inputs
            or len(outputs) != expected
            or len(set(outputs)) != expected
            or outputs[:passed] != list(range(2, 2 + passed))
            or any(not 2 + inputs <= i < report["normalized_ids"] for i in outputs[passed:])
            or (target != MILLER and report["zero_credit_outputs"] < expected - passed)
        ):
            raise ValueError(f"unexpected inputs or outputs for {target}")
        report["outputs"] = len(outputs)
        report.setdefault("key_source_blake3", "")
        writer.writerow({k: report[k] for k in columns})


if __name__ == "__main__":
    collect(sys.argv[1])
