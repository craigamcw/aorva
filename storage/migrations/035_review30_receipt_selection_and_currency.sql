-- 035: Review 30 — authoritative receipt selection and evidence maturity.
--
-- Policy: research/review29/REVOCATION_POLICY.md, S6 (written BEFORE this
-- protocol change). Forward-only; no earlier migration is edited.
--
-- Two corrections, both in the SQL boundary:
--
-- 1. (R30-H01) authoritative_receipt kept 034's epoch-pick but lost the
--    winning verdict CLASS when choosing the ROW: the final
--    `ORDER BY f.seq DESC LIMIT 1` selected the newest-sequence row of the
--    chosen epoch whatever its verdict, so a REVOKED receipt accepted at
--    seq 1 followed by a PASS accepted at seq 2 of the SAME epoch returned
--    PASS — contradicting O1/O3 (no cross-class tie ever promotes a pass).
--    The row choice is now class-aware at the chosen epoch: adverse class
--    first (O3), later sequence within an equal class (max(seq) analog).
--
-- 2. (R30-H02, policy S6 EVIDENCE MATURITY) release_check refuses release
--    while the governing authoritative receipt is STILL future-dated:
--    `l.verified_at <= clock_timestamp()`. A within-ceiling future-dated
--    PASS blocks release until its own date arrives (fail-closed);
--    legitimate revocations stamped before that date are refused by frame
--    monotonicity and re-issued with a date at-or-after it; legacy
--    pre-034 far-future frames become release-blocked without deleting
--    any accepted receipt or ledger obligation (documented recovery:
--    re-settle under a fresh evidence digest).

-- ---------- authoritative receipt: class-aware row choice ----------
CREATE OR REPLACE FUNCTION authoritative_receipt(p_job text)
RETURNS SETOF public.verification_receipt
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH frame AS (
    SELECT r.* FROM public.verification_receipt r
     WHERE r.job_id = p_job
       AND r.evidence_digest = (
         SELECT a.evidence_digest FROM public.accounting_event a
          WHERE a.job_id = p_job AND a.event = 'committed'
            AND a.evidence_digest IS NOT NULL
          ORDER BY a.seq DESC LIMIT 1)
  ), winners AS (
    SELECT 'adverse'::text AS class, max(verified_at) AS at_epoch
      FROM frame WHERE verdict IN ('fail', 'revoked')
    UNION ALL
    SELECT 'pass'::text, max(verified_at) FROM frame WHERE verdict = 'pass'
  ), pick AS (
    -- O1/O2 (unchanged from 034): a pass wins only with a STRICTLY newer
    -- evidence date than the winner-adverse (or when no adverse receipt
    -- exists); equal timestamps resolve adversely.
    SELECT CASE
      WHEN (SELECT at_epoch FROM winners WHERE class = 'pass') IS NOT NULL
        AND ((SELECT at_epoch FROM winners WHERE class = 'adverse') IS NULL
             OR (SELECT at_epoch FROM winners WHERE class = 'pass')
                  > (SELECT at_epoch FROM winners WHERE class = 'adverse'))
      THEN (SELECT at_epoch FROM winners WHERE class = 'pass')
      ELSE (SELECT at_epoch FROM winners WHERE class = 'adverse')
    END AS chosen_epoch
  )
  SELECT f.* FROM frame f
   JOIN pick ON TRUE
   WHERE f.verified_at = pick.chosen_epoch
   -- R30-H01: at the chosen epoch the verdict class outranks the sequence
   -- (O3: adverse precedence; equal timestamps never promote a pass), and
   -- within an equal class the LATER-ACCEPTED receipt (higher seq) is the
   -- pick (max(seq) analog). 034's `ORDER BY f.seq DESC` alone selected
   -- the newest row regardless of verdict - the defect this migration
   -- corrects.
   ORDER BY CASE WHEN f.verdict = 'pass' THEN 0 ELSE 1 END DESC,
            f.seq DESC
   LIMIT 1
$$;

REVOKE ALL ON FUNCTION authoritative_receipt(text) FROM PUBLIC;
ALTER FUNCTION authoritative_receipt(text) OWNER TO aorva_owner;
ALTER FUNCTION authoritative_receipt(text) SECURITY DEFINER;
ALTER FUNCTION authoritative_receipt(text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION authoritative_receipt(text)
  TO aorva_verify, aorva_authenticator, aorva_egress;

-- ---------- the release gate: same pick + evidence maturity ----------
DROP FUNCTION IF EXISTS release_check(text,text,text,text);
CREATE OR REPLACE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
 WITH committed AS (
   SELECT a.evidence_digest, a.reported_e, a.reported_d
     FROM public.accounting_event a
    WHERE a.job_id = release_check.job AND a.event='committed'
      AND a.evidence_digest IS NOT NULL
    ORDER BY a.seq DESC LIMIT 1
 ), latest AS (
   SELECT r.verdict, r.receipt_sig, r.verifier_vk, r.token_digest,
          r.epsilon_fixed, r.delta_fixed, r.verified_at, r.seq,
          r.receipt_canonical, r.protocol_version
     FROM public.authoritative_receipt(release_check.job) r
 )
 SELECT COALESCE((SELECT NOT d.frozen AND w.state='committed'
    AND w.artifact_digest=artifact AND w.config_digest=cfg
    AND w.policy=policy_version AND d.policy=policy_version
    AND w.auth_id IS NOT NULL AND w.token_digest IS NOT NULL
    AND (SELECT evidence_digest FROM committed) IS NOT NULL
    AND l.verdict = 'pass'
    AND l.receipt_sig IS NOT NULL AND l.verifier_vk IS NOT NULL
    AND l.receipt_canonical IS NOT NULL
    AND l.protocol_version = 1
    AND l.token_digest = w.token_digest
    AND l.epsilon_fixed <= w.e AND l.delta_fixed <= w.d
    AND l.epsilon_fixed = (SELECT reported_e FROM committed)
    AND l.delta_fixed = (SELECT reported_d FROM committed)
    -- R30-H02 (policy S6, EVIDENCE MATURITY): a receipt authorises a
    -- release only FROM its own verification date onward. A within-ceiling
    -- future-dated PASS blocks release until its date arrives (fail-closed;
    -- the R30-H02 skew window), and legacy pre-034 far-future frames remain
    -- release-blocked without any deletion.
    AND l.verified_at <= clock_timestamp()
    -- defence-in-depth: mirrors the shared definer's ordering (S3/O4). An
    -- adverse receipt at-or-after the pick's date can never coexist with a
    -- pass pick under the class-aware row choice; this clause keeps that
    -- invariant enforced at the gate even if the definer above is ever
    -- replaced with a weaker variant.
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_receipt r
       WHERE r.job_id = release_check.job
         AND r.evidence_digest = (SELECT evidence_digest FROM committed)
         AND r.verdict IN ('fail','revoked')
         AND r.verified_at >= l.verified_at
    )
   FROM public.workload w
   JOIN public.privacy_domain d ON d.id=w.domain_id
   CROSS JOIN latest l
   WHERE w.id=release_check.job), false)
$$;

REVOKE ALL ON FUNCTION release_check(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION release_check(text,text,text,text) OWNER TO aorva_owner;
ALTER FUNCTION release_check(text,text,text,text) SECURITY DEFINER;
ALTER FUNCTION release_check(text,text,text,text)
  SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION release_check(text,text,text,text) TO aorva_app, aorva_verify;
