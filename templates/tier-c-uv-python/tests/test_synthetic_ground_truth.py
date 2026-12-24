"""Synthetic ground-truth tests for Tier C Uv Assay (`tier-c-uv-assay`).

Enforces LABSTYLE_STRICT=1 and validates osi-standards contracts when installed.
Compatible with both `python3 -m unittest` and `pytest`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("LABSTYLE_STRICT", "1")

APP_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = APP_ROOT / "fixtures" / "synthetic_input.json"


def _load_adapter():
    spec = importlib.util.spec_from_file_location("osi_app_adapter", APP_ROOT / "adapter.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SyntheticGroundTruthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.adapter = _load_adapter()
        self.fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    def test_closed_schema_and_auto_ui_hints(self) -> None:
        listed = self.adapter.list_tools()
        self.assertGreaterEqual(len(listed), 1)
        analyze = next(t for t in listed if t["name"] == "analyze")
        schema = analyze["inputSchema"]
        self.assertIs(schema["additionalProperties"], False)
        props = schema["properties"]
        self.assertEqual(props["inline_sequence"]["x-osi-widget"], "sequence-editor")
        self.assertEqual(props["inline_sequence"]["type"], "string")
        self.assertEqual(props["plate_map"]["x-osi-widget"], "plate-map")
        self.assertEqual(props["plate_map"]["type"], "object")
        self.assertNotIn("x-osi-widget", props["inputPath"])

    def test_synthetic_ground_truth_and_labstyle_strict(self) -> None:
        os.environ["LABSTYLE_STRICT"] = "1"
        result = self.adapter.run_tool(
            "analyze",
            {
                "inputPath": "fixtures/synthetic_input.json",
                "inline_sequence": self.fixture["inline_sequence"],
                "um_per_px": 0.5,
                "dryRun": True,
            },
            {"workspace_root": str(APP_ROOT)},
        )
        expected = self.fixture["expected"]
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["labstyleStrict"])
        self.assertEqual(result["palette"], expected["palette"])
        self.assertEqual(result["privacyFloor"], expected["privacyFloor"])
        self.assertEqual(result["calibration"], {"status": "measured", "um_per_px": 0.5})
        self.assertEqual(result["metrics"]["n_points"], expected["n_points"])
        self.assertAlmostEqual(result["metrics"]["mean_y"], expected["mean_y"], places=6)
        self.assertAlmostEqual(result["metrics"]["sd_y"], expected["sd_y"], places=6)
        self.assertAlmostEqual(result["metrics"]["cv_percent"], expected["cv_percent"], places=6)
        self.assertAlmostEqual(result["metrics"]["gc_fraction"], expected["gc_fraction"], places=6)

    def test_missing_calibration_is_refused_never_defaulted(self) -> None:
        result = self.adapter.run_tool(
            "analyze",
            {"inputPath": "fixtures/synthetic_input.json", "dryRun": True},
            {"workspace_root": str(APP_ROOT)},
        )
        self.assertEqual(result["calibration"]["status"], "refused")
        self.assertIsNone(result["calibration"]["um_per_px"])

    def test_osi_standards_envelope_integration_when_available(self) -> None:
        try:
            from osi_standards.envelope import OsiRunEnvelope, validate_envelope
        except ImportError:
            # Pure stdlib offline execution remains self-contained when osi_standards is not installed.
            self.assertEqual(os.environ.get("LABSTYLE_STRICT"), "1")
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            outdir = Path(tmpdir) / "Stats" / "run1"
            outdir.mkdir(parents=True)
            run = OsiRunEnvelope(
                self.adapter.APP_ID,
                outdir,
                {"design": self.fixture["design"]},
                app=self.adapter.APP_ID,
            )
            run.set_calibration(um_per_px=0.5, source="user_confirmed")
            run.metric("mean_y", self.fixture["expected"]["mean_y"], "au")
            env = run.write({"synthetic": True})
            validate_envelope(env)
            self.assertEqual(env["styleContract"]["paletteId"], "okabe-ito")


if __name__ == "__main__":
    unittest.main()
