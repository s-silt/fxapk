"""Zero-bp parity for Python int, Node BigInt and Java long on the test transports.

Node receives decimal bp strings, not the original numeric JSON artifact.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from fxapk.calibration.artifact import (
    UnifiedArtifact,
    load_calibrated_weights,
    parity_vector,
    parse_unsigned_artifact,
    score,
    seal_artifact,
)
from fxapk.core.tools import safe_which

WEIGHTS_PATH = (
    Path(__file__).resolve().parents[2]
    / "fxapk"
    / "rules"
    / "sideload_dual_plane_weights.v1.json"
)

_NODE_EVALUATOR = r"""
import fs from "node:fs";
const raw = fs.readFileSync(process.argv[2], "utf8");
const model = JSON.parse(raw);

function bp(text) {
  if (typeof text !== "string" || text.length > 20) throw new TypeError("expected decimal int64");
  const n = BigInt(text);
  if (n.toString() !== text || BigInt.asIntN(64, n) !== n) throw new RangeError("invalid int64");
  return n;
}

function evalHead(head, activeSet) {
  let plane = 0;
  for (const id of activeSet) {
    plane |= model.feature_specs[id].plane_bit;
  }
  let distinct = 0;
  for (let b = plane; b > 0; b &= b - 1) distinct++;
  if (distinct < head.required_distinct_planes) {
    return { type: model.undetermined_class, score_bp: "0", margin_bp: "0" };
  }
  const C = model.classes.length;
  const scores = new Array(C);
  for (let c = 0; c < C; c++) {
    let s = bp(head.bias_bp[c]);
    const w = head.weights_bp[c];
    for (const k of activeSet) {
      s += bp(w[k]);
    }
    scores[c] = s;
  }
  for (const it of head.interactions_bp) {
    if (activeSet.has(it.i) && activeSet.has(it.j)) {
      for (let c = 0; c < C; c++) {
        scores[c] += bp(it.delta_bp[c]);
      }
    }
  }
  const riskClasses = [];
  for (let c = 1; c < C; c++) riskClasses.push(c);
  riskClasses.sort((a, b) => {
    if (scores[a] > scores[b]) return -1;
    if (scores[a] < scores[b]) return 1;
    return a - b;
  });
  const best = riskClasses[0];
  const second = riskClasses.length > 1 ? riskClasses[1] : 0;
  const scoreBp = scores[best];
  const marginBp = scoreBp - scores[0];
  let blocked = false;
  if (
    head.repack_guard_enabled &&
    head.repack_suspected_feature_id !== null &&
    activeSet.has(head.repack_suspected_feature_id)
  ) {
    const unlocked = head.guard_unlock_feature_ids.some((u) => activeSet.has(u));
    if (!unlocked) blocked = true;
  }
  if (!blocked && marginBp < bp(head.min_benign_margin_bp[best])) blocked = true;
  if (!blocked && scoreBp < bp(head.min_score_threshold_bp[best])) blocked = true;
  if (!blocked && scoreBp - scores[second] < bp(head.min_runner_up_margin_bp)) blocked = true;
  return {
    type: blocked ? model.undetermined_class : model.classes[best],
    score_bp: scoreBp.toString(),
    margin_bp: marginBp.toString(),
  };
}

const out = model.parity_test_vectors.map((vec) => {
  const active = new Set(vec.active_feature_ids);
  const p = evalHead(model.heads.primary, active);
  const r = evalHead(model.heads.review, active);
  return {
    active_feature_ids: vec.active_feature_ids,
    heads: [p.type, p.score_bp, p.margin_bp, r.type, r.score_bp, r.margin_bp],
  };
});
process.stdout.write(JSON.stringify(out));
"""

_JAVA_EVALUATOR = r"""
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class SideloadParityRunner {
    static final class Head {
        int requiredPlanes;
        boolean repackGuardEnabled;
        int repackSuspectId;
        int[] unlockIds;
        long[] bias;
        long[][] weights;
        int[] interI;
        int[] interJ;
        long[][] interDelta;
        long[] minBenignMargin;
        long[] minScore;
        long minRunnerUp;
    }

    static final class Result {
        String type;
        long scoreBp;
        long marginBp;
        Result(String t, long s, long m) { this.type = t; this.scoreBp = s; this.marginBp = m; }
    }

    static Result evalHead(
        String[] classes, String undetermined, int[] planeBits, Head h, Set<Integer> active
    ) {
        int plane = 0;
        for (int id : active) plane |= planeBits[id];
        if (Integer.bitCount(plane) < h.requiredPlanes) {
            return new Result(undetermined, 0L, 0L);
        }
        int C = classes.length;
        long[] scores = new long[C];
        for (int c = 0; c < C; c++) {
            long s = h.bias[c];
            long[] w = h.weights[c];
            for (int k : active) s += w[k];
            scores[c] = s;
        }
        for (int idx = 0; idx < h.interI.length; idx++) {
            if (active.contains(h.interI[idx]) && active.contains(h.interJ[idx])) {
                for (int c = 0; c < C; c++) scores[c] += h.interDelta[idx][c];
            }
        }
        Integer[] risk = new Integer[C - 1];
        for (int c = 1; c < C; c++) risk[c - 1] = c;
        Arrays.sort(risk, (a, b) -> {
            int cmp = Long.compare(scores[b], scores[a]);
            return cmp != 0 ? cmp : Integer.compare(a, b);
        });
        int best = risk[0];
        int second = risk.length > 1 ? risk[1] : 0;
        long scoreBp = scores[best];
        long marginBp = scoreBp - scores[0];
        boolean blocked = false;
        if (h.repackGuardEnabled && h.repackSuspectId >= 0 && active.contains(h.repackSuspectId)) {
            boolean unlocked = false;
            for (int u : h.unlockIds) {
                if (active.contains(u)) { unlocked = true; break; }
            }
            if (!unlocked) blocked = true;
        }
        if (!blocked && marginBp < h.minBenignMargin[best]) blocked = true;
        if (!blocked && scoreBp < h.minScore[best]) blocked = true;
        if (!blocked && (scoreBp - scores[second]) < h.minRunnerUp) blocked = true;
        return new Result(blocked ? undetermined : classes[best], scoreBp, marginBp);
    }

    static long[] parseLongs(String line) {
        if (line.isEmpty()) return new long[0];
        String[] parts = line.split(",");
        long[] out = new long[parts.length];
        for (int i = 0; i < parts.length; i++) out[i] = Long.parseLong(parts[i]);
        return out;
    }

    static int[] parseInts(String line) {
        if (line.isEmpty()) return new int[0];
        String[] parts = line.split(",");
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) out[i] = Integer.parseInt(parts[i]);
        return out;
    }

    static Head readHead(List<String> lines, int[] cursor, int C) {
        Head h = new Head();
        String[] hdr = lines.get(cursor[0]++).split(",");
        h.requiredPlanes = Integer.parseInt(hdr[0]);
        h.repackGuardEnabled = hdr[1].equals("1");
        h.repackSuspectId = Integer.parseInt(hdr[2]);
        h.minRunnerUp = Long.parseLong(hdr[3]);
        h.unlockIds = parseInts(lines.get(cursor[0]++));
        h.bias = parseLongs(lines.get(cursor[0]++));
        h.minBenignMargin = parseLongs(lines.get(cursor[0]++));
        h.minScore = parseLongs(lines.get(cursor[0]++));
        h.weights = new long[C][];
        for (int c = 0; c < C; c++) h.weights[c] = parseLongs(lines.get(cursor[0]++));
        int nInter = Integer.parseInt(lines.get(cursor[0]++));
        h.interI = new int[nInter];
        h.interJ = new int[nInter];
        h.interDelta = new long[nInter][];
        for (int k = 0; k < nInter; k++) {
            String[] p = lines.get(cursor[0]++).split("\\|");
            h.interI[k] = Integer.parseInt(p[0]);
            h.interJ[k] = Integer.parseInt(p[1]);
            h.interDelta[k] = parseLongs(p[2]);
        }
        return h;
    }

    public static void main(String[] args) throws Exception {
        List<String> lines = Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8);
        int[] cursor = new int[] { 0 };
        String[] classes = lines.get(cursor[0]++).split(",");
        String undetermined = lines.get(cursor[0]++);
        int[] planeBits = parseInts(lines.get(cursor[0]++));
        Head primary = readHead(lines, cursor, classes.length);
        Head review = readHead(lines, cursor, classes.length);
        int nVec = Integer.parseInt(lines.get(cursor[0]++));
        for (int v = 0; v < nVec; v++) {
            int[] ids = parseInts(lines.get(cursor[0]++));
            Set<Integer> active = new HashSet<>();
            for (int id : ids) active.add(id);
            Result p = evalHead(classes, undetermined, planeBits, primary, active);
            Result r = evalHead(classes, undetermined, planeBits, review, active);
            System.out.println(
                p.type + "|" + p.scoreBp + "|" + p.marginBp + "|" +
                r.type + "|" + r.scoreBp + "|" + r.marginBp
            );
        }
    }
}
"""


def _resolve_node() -> str | None:
    env_node = os.environ.get("FXAPK_NODE")
    if env_node and Path(env_node).is_file():
        return env_node
    return safe_which("node")


def _resolve_jdk_bins() -> tuple[str, str] | None:
    ext = ".exe" if os.name == "nt" else ""
    for env_var in ("FXAPK_JAVA_HOME", "JAVA_HOME"):
        root = os.environ.get(env_var)
        if root:
            jc = Path(root) / "bin" / f"javac{ext}"
            jv = Path(root) / "bin" / f"java{ext}"
            if jc.is_file() and jv.is_file():
                return str(jc), str(jv)
    jc_path = safe_which("javac")
    jv_path = safe_which("java")
    if jc_path and jv_path:
        return jc_path, jv_path
    return None


def _write_java_input(spec_path: Path, raw_model: dict) -> None:
    lines: list[str] = []
    lines.append(",".join(raw_model["classes"]))
    lines.append(raw_model["undetermined_class"])
    lines.append(",".join(str(s["plane_bit"]) for s in raw_model["feature_specs"]))
    for head_name in ("primary", "review"):
        h = raw_model["heads"][head_name]
        suspect = -1 if h["repack_suspected_feature_id"] is None else h["repack_suspected_feature_id"]
        lines.append(
            f"{h['required_distinct_planes']},{1 if h['repack_guard_enabled'] else 0},"
            f"{suspect},{h['min_runner_up_margin_bp']}"
        )
        lines.append(",".join(str(x) for x in h["guard_unlock_feature_ids"]))
        lines.append(",".join(str(x) for x in h["bias_bp"]))
        lines.append(",".join(str(x) for x in h["min_benign_margin_bp"]))
        lines.append(",".join(str(x) for x in h["min_score_threshold_bp"]))
        for row in h["weights_bp"]:
            lines.append(",".join(str(x) for x in row))
        inters = h["interactions_bp"]
        lines.append(str(len(inters)))
        for it in inters:
            deltas = ",".join(str(x) for x in it["delta_bp"])
            lines.append(f"{it['i']}|{it['j']}|{deltas}")
    vecs = raw_model["parity_test_vectors"]
    lines.append(str(len(vecs)))
    for v in vecs:
        lines.append(",".join(str(x) for x in v["active_feature_ids"]))
    spec_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture(params=[0, 2**53 + 1, -(2**53 + 1)], ids=["shipped", "large-pos", "large-neg"])
def weights_path(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    load_calibrated_weights(WEIGHTS_PATH)
    shift = request.param
    if not shift:
        return WEIGHTS_PATH
    raw = json.loads(WEIGHTS_PATH.read_bytes())
    del raw["artifact_sha256"]
    raw["model_version"] = "synthetic_int64"
    vectors = raw.pop("parity_test_vectors")
    for head in raw["heads"].values():
        head["bias_bp"] = [-shift, shift, shift]
        head["min_benign_margin_bp"] = [0, -(2**63), -(2**63)]
        head["min_score_threshold_bp"] = [0, shift + 60_000, 2**63 - 1]
    model = parse_unsigned_artifact(raw)
    raw["parity_test_vectors"] = [parity_vector(model, v["active_feature_ids"]) for v in vectors]
    assert any(
        v["expected_primary_score_bp"] == shift + 60_000
        and v["expected_primary_margin_bp"] == 2 * shift + 60_000
        and v["expected_primary_type"] == raw["classes"][1]
        for v in raw["parity_test_vectors"]
    )
    # A blocked review still has a score, distinct from its margin and primary's zero.
    assert any(
        v["expected_primary_score_bp"] == 0
        and v["expected_review_type"] == raw["undetermined_class"]
        and v["expected_review_margin_bp"] == 2 * shift + 40_500
        and score(model, v["active_feature_ids"])[1].score_bp == shift + 40_500
        for v in raw["parity_test_vectors"]
    )
    path = tmp_path / "synthetic.json"
    path.write_bytes(seal_artifact(raw))
    return path


def _node_transport(value: object, field: str = "") -> object:
    """Only bp integers cross JSON as decimal strings; IDs and plane bits stay numeric."""
    if isinstance(value, dict):
        return {k: _node_transport(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_node_transport(v, field) for v in value]
    return str(value) if field.endswith("_bp") and type(value) is int else value


def _expected_heads(model: UnifiedArtifact, active_ids: list[int]) -> tuple[str, ...]:
    """The sealed vector omits review score; use production inference without extending it."""
    p, r = score(model, active_ids)
    return p.type, str(p.score_bp), str(p.margin_bp), r.type, str(r.score_bp), str(r.margin_bp)


def test_python_parity_vectors_zero_bp(weights_path: Path) -> None:
    raw = json.loads(weights_path.read_text(encoding="utf-8"))
    model = load_calibrated_weights(weights_path)
    assert len(raw["parity_test_vectors"]) >= 16
    for expected in raw["parity_test_vectors"]:
        actual = parity_vector(model, expected["active_feature_ids"])
        assert actual == expected


def test_node_bigint_parity_zero_bp(tmp_path: Path, weights_path: Path) -> None:
    node = _resolve_node()
    if node is None:
        if os.environ.get("FXAPK_REQUIRE_NODE_PARITY") == "1":
            pytest.fail("FXAPK_REQUIRE_NODE_PARITY=1 set but node executable not found")
        pytest.skip("node executable not available on PATH")
    raw = json.loads(weights_path.read_text(encoding="utf-8"))
    transport = tmp_path / "node-input.json"
    transport.write_text(json.dumps(_node_transport(raw)), encoding="utf-8")
    script = tmp_path / "eval_sideload.mjs"
    script.write_text(_NODE_EVALUATOR, encoding="utf-8")
    proc = subprocess.run(
        [node, str(script), str(transport)],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    model = load_calibrated_weights(weights_path)
    node_vectors = json.loads(proc.stdout)
    assert len(node_vectors) == len(raw["parity_test_vectors"])
    for got, exp in zip(node_vectors, raw["parity_test_vectors"], strict=True):
        assert got["active_feature_ids"] == exp["active_feature_ids"]
        assert tuple(got["heads"]) == _expected_heads(model, exp["active_feature_ids"])


def test_java_long_parity_zero_bp(tmp_path: Path, weights_path: Path) -> None:
    jdk = _resolve_jdk_bins()
    if jdk is None:
        if os.environ.get("FXAPK_REQUIRE_JAVA_PARITY") == "1":
            pytest.fail("FXAPK_REQUIRE_JAVA_PARITY=1 set but javac/java not found")
        pytest.skip("JDK javac/java not available")
    javac_exe, java_exe = jdk
    raw = json.loads(weights_path.read_text(encoding="utf-8"))
    java_src = tmp_path / "SideloadParityRunner.java"
    java_src.write_text(_JAVA_EVALUATOR, encoding="utf-8")
    spec_file = tmp_path / "model.txt"
    _write_java_input(spec_file, raw)

    env = dict(os.environ)
    env["TEMP"] = str(tmp_path)
    env["TMP"] = str(tmp_path)

    subprocess.run(
        [javac_exe, str(java_src)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    proc = subprocess.run(
        [java_exe, "-cp", str(tmp_path), "SideloadParityRunner", str(spec_file)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    model = load_calibrated_weights(weights_path)
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == len(raw["parity_test_vectors"])
    for line, expected in zip(lines, raw["parity_test_vectors"], strict=True):
        assert tuple(line.split("|")) == _expected_heads(model, expected["active_feature_ids"])
