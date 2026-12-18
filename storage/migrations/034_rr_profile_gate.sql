-- Issue #13: reserve the canonical RR v2 profile, but do not enable execution.
-- Both constraints validate existing rows: incompatible historical state fails
-- the upgrade atomically rather than silently relabelling or refunding a job.
-- Unknown digests retain legacy semantics; this is not a global allowlist.
ALTER TABLE public.workload
  ADD CONSTRAINT rr_v2_minimum_budget CHECK (
    config_digest <> 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
    OR (e >= 1098612289 AND d = 0)
  ),
  ADD CONSTRAINT rr_v2_execution_disabled CHECK (
    config_digest <> 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
    OR state IN ('reserved', 'cancelled')
  );
