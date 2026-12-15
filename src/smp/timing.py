import argparse
import hmac
import json
import secrets
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Callable


def naive_modexp(base: int, exponent: int, modulus: int) -> int:
    result = 1
    base %= modulus
    for bit in bin(exponent)[2:]:
        result = (result * result) % modulus
        if bit == "1":
            result = (result * base) % modulus
    return result


def exponent_with_weight(bits: int, ones: int) -> int:
    if not 1 <= ones <= bits:
        raise ValueError("ones must be between 1 and bits")
    positions = list(range(bits - 1))
    chosen = {bits - 1}
    while len(chosen) < ones:
        chosen.add(positions[secrets.randbelow(len(positions))])
    return sum(1 << p for p in chosen)


def naive_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
    return True


def median_ns(fn: Callable[[], object], samples: int, repeats: int) -> float:
    timings = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        for _ in range(repeats):
            fn()
        timings.append((time.perf_counter_ns() - start) / repeats)
    return statistics.median(timings)


def _pair(label_a: str, a: float, label_b: str, b: float) -> dict[str, Any]:
    return {label_a: round(a / 1000, 2), label_b: round(b / 1000, 2), "ratio": round(b / a, 2) if a else None}


def run_lesson(bits: int = 1024, samples: int = 15, repeats: int = 3, compare_bytes: int = 4096) -> dict[str, Any]:
    modulus = secrets.randbits(bits) | (1 << (bits - 1)) | 1
    base = secrets.randbelow(modulus - 2) + 2
    low = exponent_with_weight(bits, max(1, bits // 16))
    high = exponent_with_weight(bits, bits - bits // 16)
    naive = _pair(
        "low_weight_us", median_ns(lambda: naive_modexp(base, low, modulus), samples, repeats),
        "high_weight_us", median_ns(lambda: naive_modexp(base, high, modulus), samples, repeats),
    )
    builtin = _pair(
        "low_weight_us", median_ns(lambda: pow(base, low, modulus), samples, repeats * 4),
        "high_weight_us", median_ns(lambda: pow(base, high, modulus), samples, repeats * 4),
    )
    secret = secrets.token_bytes(compare_bytes)
    first = bytes([secret[0] ^ 1]) + secret[1:]
    last = secret[:-1] + bytes([secret[-1] ^ 1])
    early = _pair(
        "mismatch_first_byte_us", median_ns(lambda: naive_equal(secret, first), samples, repeats * 10),
        "mismatch_last_byte_us", median_ns(lambda: naive_equal(secret, last), samples, repeats * 10),
    )
    constant = _pair(
        "mismatch_first_byte_us", median_ns(lambda: hmac.compare_digest(secret, first), samples, repeats * 200),
        "mismatch_last_byte_us", median_ns(lambda: hmac.compare_digest(secret, last), samples, repeats * 200),
    )
    return {
        "generated_at": time.time(),
        "parameters": {"bits": bits, "low_weight_ones": bin(low).count("1"), "high_weight_ones": bin(high).count("1"), "compare_bytes": compare_bytes, "samples": samples},
        "modexp_naive": naive,
        "modexp_builtin": builtin,
        "compare_naive": early,
        "compare_constant_time": constant,
    }


def summary_lines(result: dict[str, Any]) -> list[str]:
    p = result["parameters"]
    return [
        f"[timing] {p['bits']}-bit exponent with {p['low_weight_ones']} vs {p['high_weight_ones']} one-bits",
        f"[timing] naive square-and-multiply: {result['modexp_naive']['low_weight_us']} us vs {result['modexp_naive']['high_weight_us']} us (x{result['modexp_naive']['ratio']})",
        f"[timing] python pow(): {result['modexp_builtin']['low_weight_us']} us vs {result['modexp_builtin']['high_weight_us']} us (x{result['modexp_builtin']['ratio']})",
        f"[timing] early-exit compare, mismatch at first vs last of {p['compare_bytes']} bytes: {result['compare_naive']['mismatch_first_byte_us']} us vs {result['compare_naive']['mismatch_last_byte_us']} us (x{result['compare_naive']['ratio']})",
        f"[timing] hmac.compare_digest, same test: {result['compare_constant_time']['mismatch_first_byte_us']} us vs {result['compare_constant_time']['mismatch_last_byte_us']} us (x{result['compare_constant_time']['ratio']})",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m smp.timing", description="Measure timing side channels in naive crypto code")
    parser.add_argument("--bits", type=int, default=1024)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    result = run_lesson(bits=args.bits, samples=args.samples)
    for line in summary_lines(result):
        print(line, flush=True)
    if args.out:
        Path(args.out).write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
