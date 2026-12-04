# Aorva evaluation (research)

- commit `c7ccfbf6330d`; rustc 1.100.1 (20ddd0171 2026-11-25); PostgreSQL 16.4
- startup baseline: {"n": 12, "median": 0.006365, "min": 0.005401, "max": 0.006905, "mean": 0.006188, "p95": 0.006633, "p95_note": "exploratory: a percentile from a small within-block sample", "p99": null, "tail_note": "p99 requires n >= 20 (n=12)"}
- **cli_startup_baseline**: {"n": 12, "median": 0.006365, "mean": 0.006188, "p95": 0.006633, "tail_note": "p99 requires n >= 20 (n=12)"}
- **reserve**: {"n": 1069, "median": 0.029877, "mean": 0.031546, "p95": 0.045505, "p99": 0.069859, "median_net_of_startup": 0.023512}
- **bind**: {"n": 1069, "median": 0.029933, "mean": 0.032251, "p95": 0.048528, "p99": 0.093398, "median_net_of_startup": 0.023568}
- **reconcile**: {"n": 1069, "median": 0.061863, "mean": 0.12267, "p95": 0.254489, "p99": 0.283105, "median_net_of_startup": 0.055498}
- **receipt**: {"n": 1069, "median": 0.033642, "mean": 0.033531, "p95": 0.040723, "p99": 0.045261, "median_net_of_startup": 0.027277}
- **ledger_commit**: {"n": 1069, "median": 0.064095, "mean": 0.131178, "p95": 0.26681, "p99": 0.290857, "median_net_of_startup": 0.05773}
- **ledger_checkpoint**: {"n": 1069, "median": 0.053918, "mean": 0.127293, "p95": 0.273337, "p99": 0.304541, "median_net_of_startup": 0.047553}
- **accounting_chain_e2e**: {"n": 60, "median": 0.203129, "mean": 0.205099, "p95": 0.2517, "p99": 0.253773, "median_net_of_startup": 0.196764}
- **register**: {"n": 48, "median": 0.446655, "mean": 6.310768, "p95": 33.035229, "p99": 34.91886, "median_net_of_startup": 0.44029}
- **authorise**: {"n": 48, "median": 0.074452, "mean": 0.295084, "p95": 1.340679, "p99": 1.41421, "median_net_of_startup": 0.068087}
- **egress**: {"n": 48, "median": 0.099789, "mean": 0.934009, "p95": 4.753578, "p99": 5.15213, "median_net_of_startup": 0.093424}
- **confirm**: {"n": 48, "median": 0.023136, "mean": 0.023182, "p95": 0.028234, "p99": 0.034247, "median_net_of_startup": 0.016771}
- control: {"case": "substituted artifact registration", "refused": true, "seconds": 0.027056, "reason_tail": "registration refused: the submitted bytes do NOT hash to the authoritative workload artifact digest (unbound artifact)\nCONTEXT:  PL/pgSQL function register_model_checkpoint(text,text) line 17 at RAISE", "asserted": true}
- control: {"case": "revoked receipt blocks egress", "refused": true, "asserted": true, "asserted_reason": "receipt CHANGED since the permit was issued", "seconds": 0.026095, "reason_tail": "aorva_ledger_cli error: Sql(\"error returned from database: disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued\")", "disclosure_records": 0, "permit_state": "consumed=false"}
- storage: {"ledger_events": 1155072, "ledger_checkpoints": 614400, "ledger_outbox": 212992, "committed_receipts": 1088, "ledger_events_row_bytes_total": 646040, "bytes_per_receipt": 593.8}
- concurrency 1: {"clients": 1, "window_seconds": 8, "windows": [4.5153, 4.4543, 4.5472], "settle_throughput_per_second_median": 4.5153, "throughput_variability_per_second": {"min": 4.4543, "max": 4.5472}, "completed": 110, "errors": 0}
- concurrency 4: {"clients": 4, "window_seconds": 8, "windows": [14.6973, 14.788, 14.7594], "settle_throughput_per_second_median": 14.7594, "throughput_variability_per_second": {"min": 14.6973, "max": 14.788}, "completed": 362, "errors": 0}
- concurrency 16: {"clients": 16, "window_seconds": 8, "windows": [19.5169, 18.8785, 18.9684], "settle_throughput_per_second_median": 18.9684, "throughput_variability_per_second": {"min": 18.8785, "max": 19.5169}, "completed": 493, "errors": 0}

All samples are measured wall-clock seconds of the real authenticated interfaces. No settled workload digest or protected artifact was touched with administrative SQL.
