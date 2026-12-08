"""Bounded synthetic-only RD6 experiment on the exact sealed 10x47 baseline."""

import argparse
import hashlib
from concurrent.futures import ProcessPoolExecutor
import json
import time
from pathlib import Path

SEALED = json.loads("{\"weights_bp\":[[-2254,-3301,-3792,14863,14946,23000,14489,15421,6024,-3165,-46021,-12578,-7778,-11709,-10645,-17916,-29143,-9889,-13406,-8012,417,2863,-8927,8763,2453,-13381,9573,1361,-6545,-3370,7121,-8257,3860,9909,-7495,4870,-17917,-10101,-8458,-7750,-13460,2035,-7446,-6716,-15033,-3971,-2355],[-2254,-3301,-3792,-4988,-3973,4479,4803,-11092,-6352,-9381,2531,-2338,-2227,-1464,-2279,-1453,6211,2572,-4027,-9545,-2807,-8973,-4136,-4657,-7603,-1554,424,154,1973,34309,-7942,-4364,-6571,-3271,-3330,-2316,-4803,38930,-5871,-5450,-4957,-2813,-2909,-2038,-707,32657,13273],[-2254,-3301,-3792,-3466,-4281,-4410,3613,-8397,-6034,-8161,3598,-2150,-1812,-1688,-1188,-1343,2998,2536,21955,7230,-2959,-9691,-3833,-3320,-7524,-1684,2623,-100,2613,-6113,38140,-8727,-5995,-3022,-5902,-4545,-3595,-5324,42553,-7284,-3802,-1163,-9199,-1464,5531,-4628,15960],[-2377,-3301,-3792,-4120,-4149,-3701,8454,-6648,-2856,-6611,1665,-2505,-1960,-1328,-1473,-1220,3578,2969,15544,2009,-3591,-8303,-3742,-3994,-6522,-2071,2483,-537,1076,-5027,-8482,40811,-5499,-2831,-8333,-1944,-5298,-5077,-8286,40194,-5573,-1820,-9706,-1917,17796,-4573,-6468],[-2254,-3301,-3792,-2567,-1765,-5134,-7413,6766,10578,3305,5824,-3126,-3545,-1450,-4313,-3506,7401,1219,-10324,-9873,-2087,-10656,-4188,-11198,21596,-4692,-8640,513,-202,-5289,-7733,-4610,35949,-8272,-3193,-2689,-8384,-5549,-4689,-2846,44378,-5955,-2035,-1414,-8421,-6362,8151],[-2254,-3301,-3792,-4956,-5884,-5872,-5779,17812,16767,16774,6832,-4868,-888,-3123,-873,35163,2117,-1615,-5224,-6707,-6012,-1,-6110,-1677,-6701,-836,-9192,923,-811,-2292,-2676,-1773,-4713,20397,-1560,-5693,23712,-2509,-2310,-1440,-5001,21012,-1971,-4883,-4391,-2424,-7136],[-2254,-3301,-3792,-634,-488,-486,-2598,-8162,-3295,3641,8913,23407,-2231,37741,-2095,-2697,1664,-314,-7818,19670,12785,22121,18890,-3625,-5163,-2199,1117,-997,-1326,-1909,-2391,-2036,-2986,-3268,-2718,-13244,5886,-1207,-2857,-2503,-1730,-1150,-2607,-12657,-5717,-1617,-2864],[-2254,-3301,-3792,7338,6770,-3903,-8409,-6266,-4789,-6700,2214,-2452,-1941,-2603,-3066,-1521,2905,2008,16400,11810,-2584,-7269,-3249,-3212,-6795,-2662,1530,231,3446,-5171,-9419,-7404,-4356,-2747,35297,-4016,-4105,-4126,-6254,-8563,-2966,-2618,39346,-1538,22598,-5050,-9235],[-2254,-3301,-3792,143,-228,-707,-3282,-6312,-4610,-7554,10262,-2637,23031,-1891,27374,-1186,1912,603,-7113,4237,-5300,1371,-3314,24789,21049,30018,-3731,-1063,766,-2077,-2352,-2374,-5354,-2197,-1641,-2755,-4984,-2144,-1876,-2604,-3746,-2486,-1794,-1654,-6257,-2443,-4168],[-2254,-3301,-3792,-1614,-948,-3265,-3878,6879,-5433,17852,4182,9247,-650,-12485,-1443,-4321,357,-89,-5988,-10821,12138,18538,18608,-1870,-4790,-940,3814,-484,-990,-3061,-4267,-1267,-4334,-4698,-1126,32332,19487,-2893,-1950,-1756,-3142,-5042,-1680,34280,-5401,-1590,-5158]],\"bias_bp\":[76663,2236,-6003,-1253,2398,-18498,-16956,-7606,-6547,-24435],\"min_benign_margin_bp\":[0,51431,51791,54474,54375,17472,8000,24377,8000,27882],\"min_score_threshold_bp\":[0,10000,10000,10000,10000,10000,10000,10000,10000,10000],\"min_runner_up_margin_bp\":2500,\"repack_host_sdk_guard\":true,\"repack_index\":26,\"independent_indices\":[10,11,12,13,14,15],\"artifact_sha256\":\"cc361ed1f8796fe192a82ff0ffdaa905c3046015d638a3a8b2578f7d6e9a46ee\",\"file_sha256\":\"af3889d344f5b69598642c149354b15ca9e9cad7c4267c689e954d5f2bbd8057\"}")
MODEL = SEALED["weights_bp"]
BIAS = SEALED["bias_bp"]
MARGIN = SEALED["min_benign_margin_bp"]
FLOOR = SEALED["min_score_threshold_bp"]
RUNNER = SEALED["min_runner_up_margin_bp"]
INDEP = SEALED["independent_indices"]
REPACK = SEALED["repack_index"]
SPLITS = (("train", 0, 1000, 111), ("holdout_a", 1000, 200, 222),
          ("holdout_b", 1200, 200, 333))
STEP = 1024
STEPS = 32
PAIRS = 20
# Columns are public calibrated-model feature indices, not real observations.
DOMAIN = ((34, 42, 44), (29, 37, 45), (31, 39, 44), (30, 38, 18))
TARGET = (7, 1, 3, 2)
assert all(len(row) == 47 for row in MODEL)
assert max(abs(b) + sum(map(abs, w)) for b, w in zip(BIAS, MODEL, strict=True)) + STEP * STEPS < (1 << 61)


def verify_model(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SEALED["file_sha256"]:
        raise ValueError("sealed weight file SHA-256 mismatch")
    exact = json.loads(raw)
    for key, value in SEALED.items():
        if key in exact and value != exact[key]:
            raise ValueError(f"sealed model differs: {key}")
    names = exact["feature_names"]
    if names.index("repack_suspected") != REPACK:
        raise ValueError("sealed repack index mismatch")
    if [names.index(name) for name in exact["independent_c2_or_stealer_features"]] != INDEP:
        raise ValueError("sealed independent-feature indices mismatch")


def vector(index, family, seed):
    # Synthetic identifiers vary independently of the outcome archetype.
    kind = family % 8
    shell = (family // 8 + seed) % 5
    signal = (family // 40 + seed) % 4
    container = kind in {1, 3, 4, 5, 6}
    risk = kind in {2, 3, 4, 5, 7}
    benign = kind in {0, 1, 2, 6}
    truth = TARGET[signal] if kind in {3, 4, 5, 7} else 0
    noise = (index ^ (seed * 1009)) & 0x7FFF_FFFF
    noise = ((noise ^ (noise >> 16)) * 1103515245) & 0x7FFF_FFFF
    noise = ((noise ^ (noise >> 13)) * 1103515245) & 0x7FFF_FFFF
    vec = [0] * 47
    for i, slot in enumerate((3, 4, 5, 7, 8, 9, 18, 19, 24, 27, 28, 33, 36, 41, 46)):
        vec[slot] = (noise >> i) & 1
    vec[6] = int(container)
    vec[REPACK] = int(kind in {4, 6})
    vec[10] = int(kind == 4 and bool((noise >> 15) & 1))
    if risk:
        for i, slot in enumerate(DOMAIN[signal]):
            vec[slot] |= int(bool((noise >> (i + 16)) & 1) or (kind != 2 and i < 2))
    if kind == 2:  # benign signal-only activity; no cross activation
        vec[3] = vec[4] = 1
    return tuple(vec), shell * 4 + signal, container and risk, benign, truth


def baseline(vec):
    idxs = [j for j, bit in enumerate(vec) if bit]
    scores = [b + sum(row[j] for j in idxs) for b, row in zip(BIAS, MODEL, strict=True)]
    top, runner = sorted(range(1, 10), key=lambda j: -scores[j])[:2]
    needed = max(0, MARGIN[top] - (scores[top] - scores[0]),
                 FLOOR[top] - scores[top], RUNNER - (scores[top] - scores[runner]))
    allowed = not (SEALED["repack_host_sdk_guard"] and vec[REPACK]
                   and not any(vec[j] for j in INDEP))
    return top, needed, allowed, scores


def rows(start, families, per_family, seed):
    for i in range(start * per_family, (start + families) * per_family):
        yield vector(i, i // per_family, seed)


def exec_cpu(records, offsets, fit):
    hist = [[0] * (STEPS + 1) for _ in range(PAIRS)]
    counts = [0] * 11
    for vec, pair, active, benign, truth in records:
        top, needed, allowed, _ = baseline(vec)
        old = top if allowed and needed == 0 else 0
        level = (needed + STEP - 1) // STEP
        if fit:
            if active and allowed and 1 <= level <= STEPS:
                hist[pair][level] += int(top == truth) - int(truth == 0)
            continue
        new = old or (top if active and allowed and 1 <= level <= offsets[pair] else 0)
        repack_benign = benign and bool(vec[REPACK])
        fields = (old == truth, new == truth, old == truth and new != truth,
                  benign and new != 0, benign and active, benign,
                  bool(truth) and old == truth, bool(truth) and new == truth,
                  benign and old == 0 and new != 0,
                  repack_benign and old != 0, repack_benign and new != 0)
        counts = [old_n + delta for old_n, delta in zip(counts, fields, strict=True)]
    return hist, counts


def run_shard(job):
    start, families, per_family, seed, offsets, fitting = job
    return exec_cpu(rows(start, families, per_family, seed), offsets, fitting)


def aggregate(jobs, pool):
    hist = [[0] * (STEPS + 1) for _ in range(PAIRS)]
    totals = [0] * 11
    results = map(run_shard, jobs) if pool is None else pool.map(run_shard, jobs)
    for partial_hist, partial_totals in results:
        for pair in range(PAIRS):
            hist[pair] = [a + b for a, b in zip(hist[pair], partial_hist[pair], strict=True)]
        totals = [a + b for a, b in zip(totals, partial_totals, strict=True)]
    return hist, totals


def solve(per_family, workers, pool):
    offsets = [0] * PAIRS
    reports = {}
    fields = ("base_correct", "new_correct", "sample_regressions",
              "benign_fp", "benign_cross_nonzero", "benign_count",
              "base_true_positive", "new_true_positive", "added_benign_fp",
              "base_repack_benign_fp", "repack_benign_fp")
    for name, start, families, seed in SPLITS:
        width = (families + workers - 1) // workers
        jobs = [
            (position, min(width, start + families - position), per_family, seed,
             tuple(offsets), name == "train")
            for position in range(start, start + families, width)
        ]
        hist, totals = aggregate(jobs, pool)
        if name == "train":
            for pair, gains in enumerate(hist):
                best = net = 0
                for level, gain in enumerate(gains):
                    net += gain
                    if net > best:
                        best, offsets[pair] = net, level
        else:
            reports[name] = dict(zip(fields, totals, strict=True)) | {"samples": families * per_family}
    return {
        "sealed_model_file_sha256": SEALED["file_sha256"],
        "family_ranges": {name: [start, start + n - 1] for name, start, n, _ in SPLITS},
        "device": "CPU", "workers": workers,
        "fit_samples": SPLITS[0][2] * per_family,
        "holdouts": reports,
        "nonzero_residual_slots": sum(offset > 0 for offset in offsets),
        "threshold_step_bp": STEP, "threshold_cap_bp": STEP * STEPS,
        "synthetic_gate_passed": all(
            h["repack_benign_fp"] == h["added_benign_fp"]
            == h["sample_regressions"] == h["benign_cross_nonzero"] == 0
            and h["benign_count"] > 0 and h["new_true_positive"] >= h["base_true_positive"]
            for h in reports.values()
        ) and any(h["new_true_positive"] > h["base_true_positive"] for h in reports.values()),
        "scope": "artificial vectors, exact sealed baseline, no historical validation",
        "production_promoted": False,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--samples-per-family", type=int, default=1000)
    parser.add_argument("--verify-model", type=Path)
    parser.add_argument("--receipt", type=Path)
    parsed = parser.parse_args()
    if not 1 <= parsed.samples_per_family <= 1000:
        parser.error("samples-per-family must be in [1, 1000]")
    if not 1 <= parsed.workers <= 16:
        parser.error("workers must be in [1, 16]")
    if parsed.verify_model:
        verify_model(parsed.verify_model)
    start = time.monotonic()
    if parsed.workers == 1:
        result = solve(parsed.samples_per_family, 1, None)
    else:
        with ProcessPoolExecutor(max_workers=parsed.workers) as pool:
            result = solve(parsed.samples_per_family, parsed.workers, pool)
    result["elapsed_seconds"] = round(time.monotonic() - start, 3)
    text = json.dumps(result, sort_keys=True)
    if parsed.receipt:
        with parsed.receipt.open("x", encoding="utf-8") as file:
            file.write(text + "\n")
    print(text, flush=True)


if __name__ == "__main__":
    main()
