# Aorva evaluation (smoke)

- commit `5acf1f8c31f6`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.003076, "min": 0.002717, "max": 0.0034, "mean": 0.003042, "p95": 0.003324, "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.003076, "mean": 0.003042, "p95": 0.003324, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 88, "median": 0.013592, "mean": 0.013586, "p95": 0.01486, "p99": 0.015579, "median_net_of_startup": 0.010516}
- **bind**: {"n": 88, "median": 0.013634, "mean": 0.013494, "p95": 0.01515, "p99": 0.01593, "median_net_of_startup": 0.010558}
- **reconcile**: {"n": 88, "median": 0.019776, "mean": 0.019879, "p95": 0.022239, "p99": 0.02342, "median_net_of_startup": 0.0167}
- **receipt**: {"n": 88, "median": 0.015502, "mean": 0.015561, "p95": 0.017589, "p99": 0.018322, "median_net_of_startup": 0.012426}
- **ledger_commit**: {"n": 88, "median": 0.023148, "mean": 0.023061, "p95": 0.02617, "p99": 0.026518, "median_net_of_startup": 0.020072}
- **ledger_checkpoint**: {"n": 88, "median": 0.015497, "mean": 0.015424, "p95": 0.017219, "p99": 0.017558, "median_net_of_startup": 0.012421}
- **accounting_chain_e2e**: {"n": 8, "median": 0.11778, "mean": 0.117146, "p95": 0.121123, "tail_note": "p99 requires n >= 20 (n=8)", "median_net_of_startup": 0.114704}
- **register**: {"n": 10, "median": 0.168073, "mean": 0.110303, "p95": 0.183926, "tail_note": "p99 requires n >= 20 (n=10)", "median_net_of_startup": 0.164997}
- **authorise**: {"n": 10, "median": 0.028139, "mean": 0.028763, "p95": 0.035688, "tail_note": "p99 requires n >= 20 (n=10)", "median_net_of_startup": 0.025063}
- **egress**: {"n": 10, "median": 0.037929, "mean": 0.031206, "p95": 0.044753, "tail_note": "p99 requires n >= 20 (n=10)", "median_net_of_startup": 0.034853}
- **confirm**: {"n": 10, "median": 0.012196, "mean": 0.01221, "p95": 0.013931, "tail_note": "p99 requires n >= 20 (n=10)", "median_net_of_startup": 0.00912}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.015029, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.014002, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 163840, "ledger_checkpoints": 114688, "ledger_outbox": 32768, "committed_receipts": 91, "ledger_events_row_bytes_total": 53736, "bytes_per_receipt": 590.5}
- concurrency 1: {"clients": 1, "window_seconds": 4, "windows": [8.7261, 8.6467], "settle_throughput_per_second_median": 8.6864, "throughput_variability_per_second": {"min": 8.6467, "max": 8.7261}, "completed": 70, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
