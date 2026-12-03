# Aorva evaluation (smoke)

- commit `2452ab2942e8`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.003004, "p95": 0.003264, "p99": 0.003264, "min": 0.002518, "max": 0.003264, "mean": 0.003027}
- **cli_startup_baseline**: {"n": 12, "median": 0.003004, "p95": 0.003264, "p99": 0.003264, "mean": 0.003027}
- **reserve**: {"n": 51, "median": 0.014227, "p95": 0.016315, "p99": 0.017908, "mean": 0.014285}
- **bind**: {"n": 51, "median": 0.014082, "p95": 0.015904, "p99": 0.017467, "mean": 0.014053}
- **reconcile**: {"n": 51, "median": 0.020656, "p95": 0.023131, "p99": 0.023702, "mean": 0.020616}
- **receipt**: {"n": 51, "median": 0.015816, "p95": 0.01764, "p99": 0.019431, "mean": 0.015951}
- **ledger_commit**: {"n": 51, "median": 0.023464, "p95": 0.026981, "p99": 0.028301, "mean": 0.023674}
- **ledger_checkpoint**: {"n": 51, "median": 0.016214, "p95": 0.018147, "p99": 0.019104, "mean": 0.016073}
- **accounting_chain_e2e**: {"n": 8, "median": 0.121598, "p95": 0.127435, "p99": 0.127435, "mean": 0.121815}
- **register**: {"n": 9, "median": 0.175388, "p95": 0.194092, "p99": 0.194092, "mean": 0.125597}
- **authorise**: {"n": 9, "median": 0.029399, "p95": 0.038075, "p99": 0.038075, "mean": 0.03069}
- **egress**: {"n": 9, "median": 0.038911, "p95": 0.042116, "p99": 0.042116, "mean": 0.033549}
- **confirm**: {"n": 9, "median": 0.011901, "p95": 0.012812, "p99": 0.012812, "mean": 0.011868}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.015058, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.014388, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 114688, "ledger_checkpoints": 90112, "ledger_outbox": 32768, "committed_receipts": 54, "ledger_events_row_bytes_total": 31588, "bytes_per_receipt": 585.0}
- concurrency 1: {"clients": 1, "sustained_seconds": 4.036, "settle_throughput_per_second": 8.4245, "completed": 34, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
