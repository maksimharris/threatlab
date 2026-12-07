# ThreatLab

Offline Python 3.11+ laboratory project. No third-party packages, network access,
database, API keys, or installation are required for analysis and tests.

From this directory:

```powershell
python -m programs.main --mode all
python -m unittest discover -s tests -v
python -m programs.run_tests
```

The last command retains the complete test log and expected/actual observations in
`reports/tests.txt`. The standard unittest invocation also works independently.
On Windows, if the console encoding is unsuitable, set `$env:PYTHONUTF8='1'`.
All saved files use UTF-8 regardless of the console encoding.

Supported modes: `validate`, `actors`, `scenarios`, `controls`, `audit`, `report`,
`all`. Inspection modes print the selected view; `report` exports the complete
analytical snapshot; `audit` writes experiments and defects; `all` does both.

Outputs:

- `documents/system_scope.txt`: boundaries, assets, flows and responsibilities.
- `documents/actor_model.json`: profiles, version and input SHA-256 hashes.
- `documents/threat_model.json`: eight complete cards with before/after traces.
- `reports/final_report.txt`: the complete Russian submission report.
- `reports/remediation_plan.json`: deduplicated questions, actions and source checks.
- `reports/traces/S01.json` through `S08.json`: individual trace files.
- `reports/experiments.json`: defects, four single-field experiments, defence demo.
- `reports/defect_inputs/`: reproducible damaged copies (never normal inputs).
- `reports/control_checks.json`: expected/actual local policy model checks.
- `reports/run_status.json`: last-run status and separate run timestamp.
- `documents/theory_answers.txt`: all 18 preparation answers and 21 self-study answers.

Exit codes: 0 = success (including unknown paths), 2 = invalid input or arguments,
3 = output failure. On an input failure no new successful model is exported.
Existing output files are historical snapshots; `run_status.json` marks a failed
or partial run. Match the input hashes and check `status=success`, `mode=all`
before treating files as the current complete export. Payloads are staged before
replacement; a multi-file export is not a filesystem-wide atomic transaction.

## Change an input and repeat the analysis

```powershell
Copy-Item -Recurse data demo_data
# In demo_data/evidence.json: E04.value = null
# In demo_data/controls.json: C01.state = "planned"
python -m programs.main --mode all --data-dir demo_data --output-dir demo_output
```

Inspect `demo_output/reports/final_report.txt`: S02 becomes unknown and E04 gets
a verification task. The original data remains unchanged. Running the normal
command again restores the original result. `--data-dir` and `--output-dir` paths
are explicitly supplied CLI overrides; default paths are project-relative and
work from another working directory too.

## Model boundaries

This project follows the current assignment's standard-library console design.
The optional server stack in previous labs' prompts is outside its scope.
The prior lab describes a different fictional company. Its UUIDs are retained
only in `system.provenance`; Orbita is a separate new system, not an alias of it.
No protection level or regulatory threat type is inferred from path statuses.

Facts are explicit educational fixture assumptions, not observations of a real
university portal. `verified` controls are verified only against the included
small policy sandbox. This does not demonstrate a deployed implementation.
External BDU/ATT&CK identifiers are null because no independent source matching
has been performed; lecture applicability and verification tasks are recorded.

The sequential engine is not a general cyclic graph solver. All conditions in
one step are AND, and alternative paths are independent scenarios. Certain and
possible rights remain separate after an unknown transition. A later false
mandatory condition blocks the entire path. No probabilistic inference occurs.

Controls change a deep copy only, scoped by scenario and step. Only verified
prevention with a protocol changes facts. Detection and recovery are annotated;
limitation changes the justified residual consequence without blocking the path.
`planned` and `implemented` never alter the path status.

## Files and responsibilities

`programs/loading.py` loads and hashes six independent JSON inputs;
`validation.py` checks structure, exact boolean types, enums and references;
`engine.py` analyses chains; `controls.py` applies scoped effects;
`priority.py` implements the assignment matrix; `reporting.py` builds and exports
one snapshot; `audit.py` runs experiments; `control_checks.py` replays the local
policy checks; `main.py` orchestrates CLI operation. Tests are grouped by engine,
validation, and controls, with shared expected/actual logging in `tests/common.py`.

`scripts/build_fixture.py` recreates the documented initial dataset. Do not run
it on edited data unless you intend to reset your fixture.

`scripts/build_submission_doc.py` is an optional Word report authoring helper. It
requires `python-docx` (available in the bundled artifact runtime). This helper
is separate from analysis, tests and required TXT/JSON export, which use only the
Python standard library. The generated DOCX is a presentation snapshot: regenerate
it after changing the data, after running tests and `--mode all`.
