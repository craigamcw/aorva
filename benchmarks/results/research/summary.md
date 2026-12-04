# Aorva evaluation (research)

- commit `3672a6e16cd1`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.005615, "min": 0.004548, "max": 0.006757, "mean": 0.005716, "p95": 0.00674, "p95_note": "exploratory: a percentile from a small within-block sample", "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.005615, "mean": 0.005716, "p95": 0.00674, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 1081, "median": 0.029569, "mean": 0.031578, "p95": 0.045143, "p99": 0.089313, "median_net_of_startup": 0.023954}
- **bind**: {"n": 1081, "median": 0.029683, "mean": 0.032266, "p95": 0.045694, "p99": 0.103623, "median_net_of_startup": 0.024068}
- **reconcile**: {"n": 1081, "median": 0.061644, "mean": 0.119768, "p95": 0.25538, "p99": 0.280607, "median_net_of_startup": 0.056029}
- **receipt**: {"n": 1081, "median": 0.033372, "mean": 0.033411, "p95": 0.041902, "p99": 0.050492, "median_net_of_startup": 0.027757}
- **ledger_commit**: {"n": 1081, "median": 0.064895, "mean": 0.129174, "p95": 0.26728, "p99": 0.296136, "median_net_of_startup": 0.05928}
- **ledger_checkpoint**: {"n": 1081, "median": 0.056202, "mean": 0.126478, "p95": 0.274897, "p99": 0.307181, "median_net_of_startup": 0.050587}
- **accounting_chain_e2e**: {"n": 60, "median": 0.216698, "mean": 0.216701, "p95": 0.248793, "p99": 0.260079, "median_net_of_startup": 0.211083}
- **register**: {"n": 48, "median": 0.379034, "mean": 6.210743, "p95": 32.111999, "p99": 33.819808, "median_net_of_startup": 0.373419}
- **authorise**: {"n": 48, "median": 0.064549, "mean": 0.267376, "p95": 1.291373, "p99": 1.408917, "median_net_of_startup": 0.058934}
- **egress**: {"n": 48, "median": 0.077529, "mean": 0.893421, "p95": 4.693903, "p99": 4.874474, "median_net_of_startup": 0.071914}
- **confirm**: {"n": 48, "median": 0.020723, "mean": 0.021277, "p95": 0.027348, "p99": 0.028451, "median_net_of_startup": 0.015108}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.021474, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.030379, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 1171456, "ledger_checkpoints": 606208, "ledger_outbox": 204800, "committed_receipts": 1100, "ledger_events_row_bytes_total": 653220, "bytes_per_receipt": 593.8}
- concurrency 1: {"clients": 1, "window_seconds": 8, "windows": [4.738, 4.6858, 4.6464], "settle_throughput_per_second_median": 4.6858, "throughput_variability_per_second": {"min": 4.6464, "max": 4.738}, "completed": 114, "errors": 0}
- concurrency 4: {"clients": 4, "window_seconds": 8, "windows": [14.6058, 14.5085, 14.8734], "settle_throughput_per_second_median": 14.6058, "throughput_variability_per_second": {"min": 14.5085, "max": 14.8734}, "completed": 361, "errors": 0}
- concurrency 16: {"clients": 16, "window_seconds": 8, "windows": [20.7511, 18.9929, 18.6193], "settle_throughput_per_second_median": 18.9929, "throughput_variability_per_second": {"min": 18.6193, "max": 20.7511}, "completed": 502, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
