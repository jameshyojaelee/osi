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
                "plate_map": {"A1": "Control", "B12": "Sample"},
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

    def test_adversarial_traversal_boolean_calibration_csv_json_and_design_guards(self) -> None:
        with tempfile.TemporaryDirectory() as parent_tmp:
            parent = Path(parent_tmp)
            ws = parent / "ws"
            ws.mkdir()
            outside = parent / "outside.json"
            outside.write_text(json.dumps({"series": [{"x": 1, "y": 42}, {"x": 2, "y": 42}]}), encoding="utf-8")
            (ws / "single.json").write_text(json.dumps({"series": [{"x": 1, "y": 10.0}]}), encoding="utf-8")
            (ws / "bool_series.json").write_text(
                json.dumps({"series": [{"x": 1, "y": True}, {"x": 2, "y": False}]}),
                encoding="utf-8",
            )
            (ws / "extra_col.csv").write_text("x,y\n1.0,10.0,999\n", encoding="utf-8")
            (ws / "single_col.csv").write_text("x,y\ncorrupt_only_one\n2.0,20.0\n", encoding="utf-8")
            (ws / "corrupt_row0.csv").write_text("bad_x,10.0\n2.0,20.0\n", encoding="utf-8")
            (ws / "unconfirmed_design.json").write_text(
                json.dumps({"schemaVersion": "design.v1", "source": "inferred"}),
                encoding="utf-8",
            )
            (ws / "confirmed_design.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": "design.v1",
                        "source": "user_confirmed",
                        "experimentalUnit": "mouse",
                        "unitVsCondition": "nested",
                        "samples": [
                            {"sampleId": "s1", "unitId": "u1", "condition": "ctrl", "role": "control_baseline"},
                            {"sampleId": "s2", "unitId": "u2", "condition": "ctrl", "role": "control_baseline"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (ws / "empty_design.json").write_text(
                json.dumps({"schemaVersion": "design.v1", "source": "user_confirmed"}),
                encoding="utf-8",
            )
            os.symlink(outside, ws / "escape_link.json")

            # 1. Path traversal & symlink rejected
            with self.assertRaises(PermissionError):
                self.adapter.run_tool("analyze", {"inputPath": "../outside.json"}, {"workspace_root": str(ws)})
            with self.assertRaises(PermissionError):
                self.adapter.run_tool("analyze", {"inputPath": "escape_link.json"}, {"workspace_root": str(ws)})

            # 2. Boolean um_per_px=True rejected (never coerced to 1.0!)
            with self.assertRaisesRegex(ValueError, "CALIBRATION_REFUSED"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "um_per_px": True},
                    {"workspace_root": str(ws)},
                )

            # 3. Bool JSON series & malformed/extra-col CSV rejected
            for bad_file in ("bool_series.json", "extra_col.csv", "single_col.csv", "corrupt_row0.csv"):
                with self.assertRaisesRegex(ValueError, "INVALID_ARGUMENT"):
                    self.adapter.run_tool("analyze", {"inputPath": bad_file}, {"workspace_root": str(ws)})

            # 4. n = 1 sample SD/CV is None (0 df), and DNA gc_fraction excludes ambiguous N bases while rejecting RNA U
            single_res = self.adapter.run_tool(
                "analyze",
                {
                    "inputPath": "single.json",
                    "inline_sequence": "GCATNNNN",
                    "designRef": "confirmed_design.json",
                    "dryRun": True,
                },
                {"workspace_root": str(ws)},
            )
            self.assertEqual(
                single_res["metrics"],
                {"n_points": 1, "mean_y": 10.0, "sd_y": None, "cv_percent": None, "gc_fraction": 0.5},
            )
            with self.assertRaisesRegex(ValueError, "INVALID_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "inline_sequence": "ATGU"},
                    {"workspace_root": str(ws)},
                )
            with self.assertRaisesRegex(ValueError, "INVALID_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "inline_sequence": "NNNN"},
                    {"workspace_root": str(ws)},
                )

            # 5. Direct run_tool rejects unknown args, invalid plate_map, and unconfirmed designRef
            with self.assertRaisesRegex(ValueError, "UNKNOWN_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "__unknown": 1},
                    {"workspace_root": str(ws)},
                )
            with self.assertRaisesRegex(ValueError, "UNKNOWN_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "plate_map": {"Z99": "Control"}},
                    {"workspace_root": str(ws)},
                )
            with self.assertRaisesRegex(ValueError, "INVALID_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "plate_map": {"A1": "EVIL_ROLE"}},
                    {"workspace_root": str(ws)},
                )
            with self.assertRaisesRegex(ValueError, "UNCONFIRMED_DESIGN"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "designRef": "unconfirmed_design.json"},
                    {"workspace_root": str(ws)},
                )
            with self.assertRaisesRegex(ValueError, "INVALID_ARGUMENT"):
                self.adapter.run_tool(
                    "analyze",
                    {"inputPath": "single.json", "designRef": "empty_design.json"},
                    {"workspace_root": str(ws)},
                )

    def test_osi_standards_envelope_integration_when_available(self) -> None:
        self.assertEqual(os.environ.get("LABSTYLE_STRICT"), "1")
        try:
            from osi_standards.envelope import OsiRunEnvelope, validate_envelope
        except ImportError as exc:
            if os.environ.get("OSI_REQUIRE_STANDARDS") == "1":
                self.fail(f"OSI_REQUIRE_STANDARDS=1 requires osi_standards to be installed: {exc}")
            self.skipTest("osi_standards optional dependency is not installed in this environment")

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
