# Aorva evaluation (smoke)

- commit `dbaf775bf286`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.003281, "min": 0.002752, "max": 0.003814, "mean": 0.003235, "p95": 0.003542, "p95_note": "exploratory: a percentile from a small within-block sample", "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.003281, "mean": 0.003235, "p95": 0.003542, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 75, "median": 0.01562, "mean": 0.0159, "p95": 0.020997, "p99": 0.02122, "median_net_of_startup": 0.012339}
- **bind**: {"n": 75, "median": 0.015282, "mean": 0.015655, "p95": 0.019028, "p99": 0.022508, "median_net_of_startup": 0.012001}
- **reconcile**: {"n": 75, "median": 0.022708, "mean": 0.023492, "p95": 0.029893, "p99": 0.031692, "median_net_of_startup": 0.019427}
- **receipt**: {"n": 75, "median": 0.017551, "mean": 0.017805, "p95": 0.021457, "p99": 0.02582, "median_net_of_startup": 0.01427}
- **ledger_commit**: {"n": 75, "median": 0.026446, "mean": 0.02741, "p95": 0.03378, "p99": 0.039557, "median_net_of_startup": 0.023165}
- **ledger_checkpoint**: {"n": 75, "median": 0.017846, "mean": 0.018492, "p95": 0.023559, "p99": 0.027788, "median_net_of_startup": 0.014565}
- **accounting_chain_e2e**: {"n": 8, "median": 0.13891, "mean": 0.149607, "p95": 0.181713, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.135629}
- **register**: {"n": 8, "median": 0.208798, "mean": 0.165916, "p95": 0.232635, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.205517}
- **authorise**: {"n": 8, "median": 0.035, "mean": 0.035316, "p95": 0.04354, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.031719}
- **egress**: {"n": 8, "median": 0.044975, "mean": 0.040969, "p95": 0.051969, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.041694}
- **confirm**: {"n": 8, "median": 0.013387, "mean": 0.013556, "p95": 0.015794, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.010106}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.015452, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.014335, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 131072, "ledger_checkpoints": 106496, "ledger_outbox": 32768, "committed_receipts": 80, "ledger_events_row_bytes_total": 47224, "bytes_per_receipt": 590.3}
- concurrency 1: {"clients": 1, "window_seconds": 4, "windows": [7.6351, 7.328], "settle_throughput_per_second_median": 7.4816, "throughput_variability_per_second": {"min": 7.328, "max": 7.6351}, "completed": 61, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
