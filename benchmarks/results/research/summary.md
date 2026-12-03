# Aorva evaluation (research)

- commit `cc810fd1c833`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.005144, "p95": 0.006011, "p99": 0.006033, "min": 0.003686, "max": 0.006033, "mean": 0.004924}
- **cli_startup_baseline**: {"n": 12, "median": 0.005144, "p95": 0.006011, "p99": 0.006033, "mean": 0.004924}
- **reserve**: {"n": 107, "median": 0.021837, "p95": 0.060622, "p99": 0.095729, "mean": 0.026652}
- **bind**: {"n": 107, "median": 0.022215, "p95": 0.095337, "p99": 0.103108, "mean": 0.03026}
- **reconcile**: {"n": 107, "median": 0.033266, "p95": 0.11846, "p99": 0.136903, "mean": 0.046029}
- **receipt**: {"n": 107, "median": 0.024803, "p95": 0.032807, "p99": 0.036113, "mean": 0.025621}
- **ledger_commit**: {"n": 107, "median": 0.040067, "p95": 0.201029, "p99": 0.218349, "mean": 0.060869}
- **ledger_checkpoint**: {"n": 107, "median": 0.026052, "p95": 0.211915, "p99": 0.220428, "mean": 0.051516}
- **register**: {"n": 24, "median": 0.134601, "p95": 28.035309, "p99": 30.697477, "mean": 5.139221}
- **authorise**: {"n": 24, "median": 0.049689, "p95": 1.021159, "p99": 1.275107, "mean": 0.230698}
- **egress**: {"n": 24, "median": 0.054165, "p95": 4.08315, "p99": 4.340432, "mean": 0.776771}
- **confirm**: {"n": 24, "median": 0.019696, "p95": 0.026496, "p99": 0.026526, "mean": 0.019798}
- **accounting_chain_e2e**: {"n": 60, "median": 0.185129, "p95": 0.221695, "p99": 0.234707, "mean": 0.187837}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.025569, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "seconds": 0.005939, "reason_tail": "aorva_ledger_cli model-egress: aorva_ledger_cli error: AORVA_LEDGER_OPERATOR_SK_HEX not set: ledger operator key missing"}
- storage: {"ledger_events": 180224, "ledger_checkpoints": 114688, "ledger_outbox": 49152, "committed_receipts": 105, "ledger_events_row_bytes_total": 60244, "bytes_per_receipt": 573.8}
- concurrency 1: {"clients": 1, "wall_seconds": 0.169, "settle_throughput_per_second": 5.9333}
- concurrency 4: {"clients": 4, "wall_seconds": 0.249, "settle_throughput_per_second": 16.0452}
- concurrency 16: {"clients": 16, "wall_seconds": 0.801, "settle_throughput_per_second": 19.9874}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
