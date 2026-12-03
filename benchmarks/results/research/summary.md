# Aorva evaluation (research)

- commit `2452ab2942e8`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.003048, "p95": 0.003304, "p99": 0.003352, "min": 0.002605, "max": 0.003352, "mean": 0.003006}
- **cli_startup_baseline**: {"n": 12, "median": 0.003048, "p95": 0.003304, "p99": 0.003352, "mean": 0.003006}
- **reserve**: {"n": 571, "median": 0.017948, "p95": 0.030966, "p99": 0.061756, "mean": 0.019991}
- **bind**: {"n": 571, "median": 0.01809, "p95": 0.035225, "p99": 0.079913, "mean": 0.020988}
- **reconcile**: {"n": 571, "median": 0.030839, "p95": 0.179627, "p99": 0.649536, "mean": 0.080273}
- **receipt**: {"n": 571, "median": 0.02027, "p95": 0.031855, "p99": 0.056802, "mean": 0.0219}
- **ledger_commit**: {"n": 571, "median": 0.032151, "p95": 0.179082, "p99": 0.535554, "mean": 0.081557}
- **ledger_checkpoint**: {"n": 571, "median": 0.023839, "p95": 0.178876, "p99": 0.649551, "mean": 0.075851}
- **accounting_chain_e2e**: {"n": 60, "median": 0.118344, "p95": 0.127634, "p99": 0.132311, "mean": 0.118735}
- **register**: {"n": 47, "median": 0.185597, "p95": 16.957529, "p99": 17.272846, "mean": 3.367941}
- **authorise**: {"n": 47, "median": 0.036654, "p95": 0.630155, "p99": 0.63791, "mean": 0.143279}
- **egress**: {"n": 47, "median": 0.042866, "p95": 2.602005, "p99": 2.622459, "mean": 0.505702}
- **confirm**: {"n": 47, "median": 0.01253, "p95": 0.014485, "p99": 0.015282, "mean": 0.012588}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.015313, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.014109, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 647168, "ledger_checkpoints": 385024, "ledger_outbox": 172032, "committed_receipts": 586, "ledger_events_row_bytes_total": 344966, "bytes_per_receipt": 588.7}
- concurrency 1: {"clients": 1, "sustained_seconds": 8.014, "settle_throughput_per_second": 8.3606, "completed": 67, "errors": 0}
- concurrency 4: {"clients": 4, "sustained_seconds": 8.107, "settle_throughput_per_second": 24.4223, "completed": 198, "errors": 0}
- concurrency 16: {"clients": 16, "sustained_seconds": 8.306, "settle_throughput_per_second": 23.9598, "completed": 199, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
