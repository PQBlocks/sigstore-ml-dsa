"""Standard PQC test vector loader reading from ~/.cache/pqc-vectors/ (or PQC_VECTORS_DIR)."""

from __future__ import annotations

import json
import os
from pathlib import Path


def get_vectors_root() -> Path:
    """Return the PQC test vector cache root directory."""
    env_dir = os.environ.get("PQC_VECTORS_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".cache" / "pqc-vectors"


def load_acvp_groups(set_name: str) -> list[dict]:
    """Load NIST ACVP testGroups for a given ML-DSA vector set name."""
    root = get_vectors_root()
    set_dir = root / "ACVP-Server" / "gen-val" / "json-files" / set_name
    internal_proj = set_dir / "internalProjection.json"
    if internal_proj.is_file():
        data = json.loads(internal_proj.read_text(encoding="utf-8"))
        return data.get("testGroups", [])

    prompt_path = set_dir / "prompt.json"
    expected_path = set_dir / "expectedResults.json"
    if prompt_path.is_file() and expected_path.is_file():
        prompt = json.loads(prompt_path.read_text(encoding="utf-8"))
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
        expected_by_tg = {
            g["tgId"]: {t["tcId"]: t for t in g.get("tests", [])}
            for g in expected.get("testGroups", [])
        }
        groups = []
        for g in prompt.get("testGroups", []):
            tg_map = expected_by_tg.get(g.get("tgId"), {})
            merged_tests = []
            for t in g.get("tests", []):
                merged = dict(t)
                merged.update(tg_map.get(t.get("tcId"), {}))
                merged_tests.append(merged)
            g_copy = dict(g)
            g_copy["tests"] = merged_tests
            groups.append(g_copy)
        return groups

    raise FileNotFoundError(
        f"ACVP vector set {set_name!r} not found under {set_dir} "
        "(set PQC_VECTORS_DIR or populate ~/.cache/pqc-vectors/)"
    )


def load_wycheproof_groups(set_name: str) -> list[dict]:
    """Load Project Wycheproof testGroups for a given ML-DSA vector set name."""
    root = get_vectors_root()
    vec_path = root / "wycheproof" / "testvectors_v1" / f"{set_name}.json"
    if not vec_path.is_file():
        raise FileNotFoundError(
            f"Wycheproof vector set {set_name!r} not found at {vec_path} "
            "(set PQC_VECTORS_DIR or populate ~/.cache/pqc-vectors/)"
        )
    data = json.loads(vec_path.read_text(encoding="utf-8"))
    return data.get("testGroups", [])
