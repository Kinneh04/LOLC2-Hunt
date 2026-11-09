# Evaluation

Use the 3×3×3 matrix from the plan (platform × level × credential state) plus benign baselines.

Track per run:

- Recall by stage (static / memory / ephemeral)
- False positives on allowlisted clients
- Runtime and resource use
- NDJSON validity and absence of plaintext secrets in stdout/stderr

See `tests/run_matrix.md` for the checklist template.
