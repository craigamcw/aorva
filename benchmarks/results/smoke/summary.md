# Aorva evaluation (smoke)

- commit `03f0815e16cb`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.005451, "min": 0.004819, "max": 0.007125, "mean": 0.005626, "p95": 0.0064, "p95_note": "exploratory: a percentile from a small within-block sample", "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.005451, "mean": 0.005626, "p95": 0.0064, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 52, "median": 0.025773, "mean": 0.026047, "p95": 0.031175, "p99": 0.033394, "median_net_of_startup": 0.020322}
- **bind**: {"n": 52, "median": 0.026248, "mean": 0.026068, "p95": 0.031147, "p99": 0.034827, "median_net_of_startup": 0.020797}
- **reconcile**: {"n": 52, "median": 0.038107, "mean": 0.038194, "p95": 0.044956, "p99": 0.047751, "median_net_of_startup": 0.032656}
- **receipt**: {"n": 52, "median": 0.028969, "mean": 0.030033, "p95": 0.036418, "p99": 0.03882, "median_net_of_startup": 0.023518}
- **ledger_commit**: {"n": 52, "median": 0.045013, "mean": 0.045903, "p95": 0.054317, "p99": 0.062776, "median_net_of_startup": 0.039562}
- **ledger_checkpoint**: {"n": 52, "median": 0.030001, "mean": 0.029843, "p95": 0.034144, "p99": 0.038519, "median_net_of_startup": 0.02455}
- **accounting_chain_e2e**: {"n": 8, "median": 0.23655, "mean": 0.235199, "p95": 0.266176, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.231099}
- **register**: {"n": 8, "median": 0.361166, "mean": 0.291689, "p95": 0.434307, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.355715}
- **authorise**: {"n": 8, "median": 0.060683, "mean": 0.062337, "p95": 0.079404, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.055232}
- **egress**: {"n": 8, "median": 0.070735, "mean": 0.068872, "p95": 0.096934, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.065284}
- **confirm**: {"n": 8, "median": 0.023679, "mean": 0.023382, "p95": 0.027172, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.018228}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.028314, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.022793, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 114688, "ledger_checkpoints": 90112, "ledger_outbox": 32768, "committed_receipts": 57, "ledger_events_row_bytes_total": 33516, "bytes_per_receipt": 588.0}
- concurrency 1: {"clients": 1, "window_seconds": 4, "windows": [4.5994, 4.5287], "settle_throughput_per_second_median": 4.564, "throughput_variability_per_second": {"min": 4.5287, "max": 4.5994}, "completed": 38, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
