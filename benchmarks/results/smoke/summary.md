# Aorva evaluation (smoke)

- commit `cc810fd1c833`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.004876, "p95": 0.006239, "p99": 0.006342, "min": 0.00343, "max": 0.006342, "mean": 0.004932}
- **cli_startup_baseline**: {"n": 12, "median": 0.004876, "p95": 0.006239, "p99": 0.006342, "mean": 0.004932}
- **reserve**: {"n": 16, "median": 0.023367, "p95": 0.02831, "p99": 0.030996, "mean": 0.023364}
- **bind**: {"n": 16, "median": 0.023218, "p95": 0.027764, "p99": 0.030593, "mean": 0.023405}
- **reconcile**: {"n": 16, "median": 0.035381, "p95": 0.042523, "p99": 0.045614, "mean": 0.035788}
- **receipt**: {"n": 16, "median": 0.026007, "p95": 0.030024, "p99": 0.030931, "mean": 0.026412}
- **ledger_commit**: {"n": 16, "median": 0.040088, "p95": 0.052831, "p99": 0.053072, "mean": 0.042222}
- **ledger_checkpoint**: {"n": 16, "median": 0.027732, "p95": 0.032897, "p99": 0.03541, "mean": 0.027648}
- **register**: {"n": 5, "median": 0.267577, "p95": 0.460696, "p99": 0.460696, "mean": 0.215047}
- **authorise**: {"n": 5, "median": 0.050115, "p95": 0.059388, "p99": 0.059388, "mean": 0.052119}
- **egress**: {"n": 5, "median": 0.054754, "p95": 0.076559, "p99": 0.076559, "mean": 0.05204}
- **confirm**: {"n": 5, "median": 0.021168, "p95": 0.025216, "p99": 0.025216, "mean": 0.020876}
- **accounting_chain_e2e**: {"n": 8, "median": 0.207314, "p95": 0.231288, "p99": 0.231288, "mean": 0.206483}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.022699, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "seconds": 0.007095, "reason_tail": "aorva_ledger_cli model-egress: aorva_ledger_cli error: AORVA_LEDGER_OPERATOR_SK_HEX not set: ledger operator key missing"}
- storage: {"ledger_events": 81920, "ledger_checkpoints": 65536, "ledger_outbox": 32768, "committed_receipts": 14, "ledger_events_row_bytes_total": 8008, "bytes_per_receipt": 572.0}
- concurrency 1: {"clients": 1, "wall_seconds": 0.195, "settle_throughput_per_second": 5.1355}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
