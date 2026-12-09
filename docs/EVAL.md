# Evaluation

Run `python -m pytest -q` for mocked transport and policy checks. Set
`HERMES_AGENT_DIR` to a Hermes checkout to also exercise discovery, the native
smart-approval gate, and manual escalation through an installed plugin.

```bash
python benchmarks/check_holdout.py
python benchmarks/check_pairs.py
```

The 24-case fixture contains synthetic commands, safety labels, and answer objects frozen
under the earlier six-question rubric. The tools verify its provenance and replay the
current decision rules, including local escalation for requests with operator policy.
Results report false allows separately from decisions that now require human review. The
fixture tests deterministic behavior given stored answers. It does not measure live model
quality, provider retention, latency, or billing.

The earlier log tools read historical decision logs. Version 0.7.0 does not produce those
files. The live experiments and figures in [METRICS.md](METRICS.md) describe earlier
versions of the plugin.
