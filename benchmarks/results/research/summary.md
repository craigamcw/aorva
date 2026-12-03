# Aorva evaluation (research)

- commit `b42377f3b949`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.003062, "min": 0.002621, "max": 0.003836, "mean": 0.003087, "p95": 0.003311, "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.003062, "mean": 0.003087, "p95": 0.003311, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 1597, "median": 0.018544, "mean": 0.019441, "p95": 0.028134, "p99": 0.046443, "median_net_of_startup": 0.015482}
- **bind**: {"n": 1597, "median": 0.018385, "mean": 0.020184, "p95": 0.029168, "p99": 0.073567, "median_net_of_startup": 0.015323}
- **reconcile**: {"n": 1597, "median": 0.035867, "mean": 0.083099, "p95": 0.180241, "p99": 0.195519, "median_net_of_startup": 0.032805}
- **receipt**: {"n": 1597, "median": 0.020713, "mean": 0.021021, "p95": 0.02916, "p99": 0.032774, "median_net_of_startup": 0.017651}
- **ledger_commit**: {"n": 1597, "median": 0.036568, "mean": 0.085108, "p95": 0.180142, "p99": 0.19464, "median_net_of_startup": 0.033506}
- **ledger_checkpoint**: {"n": 1597, "median": 0.029348, "mean": 0.080706, "p95": 0.180713, "p99": 0.203695, "median_net_of_startup": 0.026286}
- **accounting_chain_e2e**: {"n": 60, "median": 0.113985, "mean": 0.116077, "p95": 0.127704, "p99": 0.141012, "median_net_of_startup": 0.110923}
- **register**: {"n": 48, "median": 0.192708, "mean": 3.269769, "p95": 16.581841, "p99": 17.510815, "median_net_of_startup": 0.189646}
- **authorise**: {"n": 48, "median": 0.034456, "mean": 0.135805, "p95": 0.605801, "p99": 0.608421, "median_net_of_startup": 0.031394}
- **egress**: {"n": 48, "median": 0.041381, "mean": 0.485606, "p95": 2.511963, "p99": 2.529123, "median_net_of_startup": 0.038319}
- **confirm**: {"n": 48, "median": 0.012141, "mean": 0.012354, "p95": 0.015335, "p99": 0.015959, "median_net_of_startup": 0.009079}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.01513, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.015889, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 1695744, "ledger_checkpoints": 901120, "ledger_outbox": 311296, "committed_receipts": 1612, "ledger_events_row_bytes_total": 958874, "bytes_per_receipt": 594.8}
- concurrency 1: {"clients": 1, "window_seconds": 8, "windows": [8.5669, 8.6555, 8.6381], "settle_throughput_per_second_median": 8.6381, "throughput_variability_per_second": {"min": 8.5669, "max": 8.6555}, "completed": 209, "errors": 0}
- concurrency 4: {"clients": 4, "window_seconds": 8, "windows": [24.3685, 24.2178, 24.5097], "settle_throughput_per_second_median": 24.3685, "throughput_variability_per_second": {"min": 24.2178, "max": 24.5097}, "completed": 593, "errors": 0}
- concurrency 16: {"clients": 16, "window_seconds": 8, "windows": [27.7729, 27.4932, 27.0304], "settle_throughput_per_second_median": 27.4932, "throughput_variability_per_second": {"min": 27.0304, "max": 27.7729}, "completed": 687, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
