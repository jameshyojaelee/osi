# Workflow evals (WF1 to WF5)

Five lab workflows, from raw files to figure, driven through the real `openscienceinfra` binary.

| Folder | What it holds |
|---|---|
| `wf*/input/` | Synthetic raw files. No real samples. |
| `wf*/expected.json` | Right answers, from the numbers used to build the files or from a second method |
| `generate.py` | Writes both. `python3 generate.py --check` fails if a file was edited by hand |
| `adapters/*.mjs` | Stand-in studios. They keep the shipped allowlist and schemas and compute from the files |
| `tests/workflows_e2e.rs` | The tests |

**Limits**

- The studios are stand-ins, except CytoCount, whose shipped reference adapter is used. These tests
  cover the brokered path. They do not measure the accuracy of the real studios.
- The engine only passes metric names from a fixed list, and that list contains the names these
  stand-ins use. The shipped tools do not declare their own names, so real results arrive as
  `metric_01`. See `results_of_a_shipped_tool_keep_their_names` in `conformance/`.
- C5 also proposes qPCR and TapeStation data, an upgrade and rollback bundle, and a separate oracle
  folder per workflow. They are not here.

To try the real studios built next to this repository:

```sh
cargo test -p osi-eval-workflows real_studios -- --ignored --nocapture
```
