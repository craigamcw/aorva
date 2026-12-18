-- Experimental PostgreSQL reference. Run only on disposable databases.
-- Single population, one immutable policy; trusted operator, no direct worker SQL.
-- READ-ONLY MIRROR: the authoritative install path is storage/migrations
-- (versioned, applied by Store::install_schema). This file mirrors the latest
-- schema state for review; do not execute it directly on an existing install.
CREATE TABLE privacy_domain (
 id text PRIMARY KEY CHECK (id = 'population-v1'), policy text NOT NULL,
 cap_e numeric(20,0) NOT NULL CHECK (cap_e BETWEEN 0 AND 18446744073709551615),
 cap_d numeric(20,0) NOT NULL CHECK (cap_d >= 0 AND cap_d < 1000000000000000000),
 spent_e numeric(20,0) NOT NULL DEFAULT 0 CHECK (spent_e >= 0), spent_d numeric(20,0) NOT NULL DEFAULT 0 CHECK (spent_d >= 0),
 held_e numeric(20,0) NOT NULL DEFAULT 0 CHECK (held_e >= 0), held_d numeric(20,0) NOT NULL DEFAULT 0 CHECK (held_d >= 0),
 frozen boolean NOT NULL DEFAULT false,
 CHECK (spent_e + held_e <= cap_e AND spent_d + held_d <= cap_d)
);
CREATE TABLE workload (
 id text PRIMARY KEY CHECK (length(id)>0), domain_id text NOT NULL REFERENCES privacy_domain(id),
 config_digest text NOT NULL CHECK (config_digest ~ '^[0-9a-f]{64}$'), policy text NOT NULL,
 e numeric(20,0) NOT NULL CHECK (e >= 0), d numeric(20,0) NOT NULL CHECK (d >= 0),
 state text NOT NULL CHECK (state IN ('reserved','running','cancelled','uncertain','committed','charged_uncertain')),
 auth_id text, token_digest text CHECK (token_digest IS NULL OR token_digest ~ '^[0-9a-f]{64}$'),
 artifact_digest text CHECK (artifact_digest ~ '^[0-9a-f]{64}$'),
 CHECK ((state='committed') = (artifact_digest IS NOT NULL))
);
CREATE TABLE accounting_event (seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, job_id text NOT NULL REFERENCES workload(id), event text NOT NULL, evidence_digest text, happened_at timestamptz NOT NULL DEFAULT now());
-- Every writer must lock the single domain row BEFORE reading the workload.
CREATE FUNCTION reserve_job(job text, cfg text, e0 numeric, d0 numeric) RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
 IF e0 IS NULL OR d0 IS NULL OR e0 < 0 OR d0 < 0 OR e0 <> trunc(e0) OR d0 <> trunc(d0) OR e0 > 18446744073709551615 OR d0 >= 1000000000000000000 THEN RAISE EXCEPTION 'invalid budget'; END IF;
 SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO w FROM workload WHERE id=job;
 IF FOUND THEN
  IF w.config_digest IS DISTINCT FROM cfg OR w.e<>e0 OR w.d<>d0 THEN RAISE EXCEPTION 'conflicting retry'; END IF;
  RETURN w.state;
 END IF;
 IF dom.frozen OR dom.spent_e+dom.held_e+e0>dom.cap_e OR dom.spent_d+dom.held_d+d0>dom.cap_d THEN RAISE EXCEPTION 'reservation denied'; END IF;
 INSERT INTO workload VALUES(job,dom.id,cfg,dom.policy,e0,d0,'reserved',NULL);
 UPDATE privacy_domain SET held_e=held_e+e0,held_d=held_d+d0 WHERE id=dom.id;
 INSERT INTO accounting_event(job_id,event) VALUES(job,'reserved'); RETURN 'reserved';
END $$;
CREATE FUNCTION bind_execution(job text, p_auth_id text, p_token_digest text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE;
BEGIN
  IF p_auth_id IS NULL OR length(p_auth_id)=0 OR p_token_digest IS NULL
     OR p_token_digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid execution authorisation';
  END IF;
  SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
  SELECT * INTO STRICT w FROM workload WHERE id=job;
  IF w.state <> 'reserved' THEN
    RAISE EXCEPTION 'authorisation binding requires reserved state';
  END IF;
  IF w.auth_id IS NOT NULL THEN
    RAISE EXCEPTION 'execution authorisation already bound';
  END IF;
  IF dom.frozen THEN
    RAISE EXCEPTION 'domain frozen';
  END IF;
  IF EXISTS (SELECT 1 FROM workload w2 WHERE w2.auth_id = p_auth_id) THEN
    RAISE EXCEPTION 'authorisation id already consumed';
  END IF;
  UPDATE workload SET auth_id=p_auth_id, token_digest=p_token_digest, state='running'
   WHERE id=job;
  INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,'started',p_token_digest);
  RETURN 'running';
END $$;

CREATE FUNCTION transition_job(
  job text, action text, reported_e numeric DEFAULT NULL, reported_d numeric DEFAULT NULL,
  artifact text DEFAULT NULL, evidence_digest text DEFAULT NULL,
  p_auth_id text DEFAULT NULL, p_token_digest text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE dom privacy_domain%ROWTYPE; w workload%ROWTYPE; next_state text;
BEGIN
 SELECT * INTO STRICT dom FROM privacy_domain WHERE id='population-v1' FOR UPDATE;
 SELECT * INTO STRICT w FROM workload WHERE id=job;
 IF action='cancel' AND w.state='reserved' THEN
  next_state:='cancelled'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d WHERE id=dom.id;
 ELSIF action='uncertain' AND w.state='running' THEN next_state:='uncertain';
 ELSIF action='charge_uncertain' AND w.state='uncertain' THEN
  next_state:='charged_uncertain'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id;
 ELSIF action='reconcile' AND w.state='running' THEN
  IF p_auth_id IS NULL OR p_auth_id <> w.auth_id OR p_token_digest IS NULL OR p_token_digest <> w.token_digest
     OR evidence_digest IS NULL OR evidence_digest = '' OR reported_e IS NULL OR reported_d IS NULL
     OR reported_e<0 OR reported_d<0 OR reported_e<>trunc(reported_e) OR reported_d<>trunc(reported_d)
     OR reported_e>w.e OR reported_d>w.d OR artifact IS NULL OR artifact !~ '^[0-9a-f]{64}$' THEN
   next_state:='uncertain'; UPDATE privacy_domain SET frozen=true WHERE id=dom.id;
  ELSE next_state:='committed'; UPDATE privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id; END IF;
 ELSE RAISE EXCEPTION 'transition denied';
 END IF;
 UPDATE workload SET state=next_state,artifact_digest=CASE WHEN next_state='committed' THEN artifact ELSE NULL END WHERE id=job;
 INSERT INTO accounting_event(job_id,event,evidence_digest) VALUES(job,next_state,evidence_digest); RETURN next_state;
END $$;
-- Decision only: actual publication must be mediated by controlled artifact storage.
-- Reconciliation values are trusted operator inputs, not independently validated DP evidence.
-- [superseded in-tree mirror removed: the release_check definition above
-- this point was the pre-030 form; the consolidated, corrected mirror is
-- defined once below (029/030 + 035 maturity + 036 journal clauses).]

-- Verification receipts (consolidated through migration 016): an
-- append-only, authenticated history of verification decisions. The receipt
-- scope sequence is VERIFIER-AGNOSTIC and unique per (job, evidence digest);
-- the store records the EXACT canonical signed payload and its protocol
-- version so historical receipts verify byte-for-byte without
-- reconstruction. PostgreSQL does NOT verify Ed25519 signatures: the Rust
-- store boundary verifies the envelope against its configured verifier key
-- before calling this definer, and the ingestion function trusts those
-- assertions (documented residual trust assumption).
CREATE TABLE verification_receipt (
  job_id text NOT NULL REFERENCES workload(id),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  epsilon_fixed numeric(20,0) NOT NULL CHECK (epsilon_fixed >= 0),
  delta_fixed numeric(20,0) NOT NULL CHECK (delta_fixed >= 0),
  accountant text NOT NULL,
  verifier text NOT NULL,
  verdict text NOT NULL CHECK (verdict IN ('pass','fail','revoked')),
  verified_at timestamptz NOT NULL DEFAULT now(),
  verifier_vk text,
  receipt_sig text,
  token_digest text,
  receipt_hash text,
  seq bigint,
  receipt_canonical text,
  protocol_version bigint,
  CONSTRAINT verification_receipt_scope_seq UNIQUE (job_id, evidence_digest, seq),
  CONSTRAINT verification_receipt_hash_unique UNIQUE (receipt_hash)
);
CREATE INDEX verification_receipt_job_digest
  ON verification_receipt(job_id, evidence_digest);

-- The receipt-ingestion definer (historical, internal-only since migration
-- 039 review 36): its restricted-role EXECUTE is revoked; the supported
-- path is admit_signed_receipt (038).
-- The authoritative receipt ingestion path: SECURITY DEFINER, hardened
-- search path (pg_temp explicitly last), locked per receipt scope so
-- monotonicity validation and sequence allocation happen atomically with the
-- INSERT. The unsigned record_receipt path is removed.
CREATE FUNCTION store_authenticated_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text, p_receipt_hash text,
  p_receipt_canonical text, p_protocol_version bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE w workload%ROWTYPE; v_max timestamptz; next_seq bigint;
BEGIN
  -- The shared per-job publication boundary (030 semantics, preserved).
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));

  IF p_verdict NOT IN ('pass','fail','revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
     OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$'
     OR p_receipt_sig IS NULL OR p_receipt_sig !~ '^[0-9a-f]{128}$'
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_auth_id IS NULL OR length(p_auth_id) = 0
     OR p_accountant IS NULL OR length(p_accountant) = 0
     OR p_verifier IS NULL OR length(p_verifier) = 0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0
     OR p_verified_at IS NULL OR p_verified_at <= 0
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0
     OR p_protocol_version IS NULL OR p_protocol_version <= 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  SELECT * INTO STRICT w FROM public.workload WHERE id=job;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
  END IF;
  SELECT COALESCE(MAX(seq), 0) + 1 INTO next_seq FROM public.verification_receipt
    WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, next_seq,
          p_receipt_canonical, p_protocol_version);
  RETURN true;
END $$;

-- Release eligibility (consolidated through migration 017): the LATEST
-- receipt row decides; it must be a pass carrying the exact canonical signed
-- bytes and a supported protocol version; ANY failure or revocation whose
-- verification time is equal to or newer than the latest pass dominates, so
-- reinstatement requires a strictly newer verification time.
CREATE FUNCTION release_check(job text, artifact text, cfg text, policy_version text)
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
    -- Review 30 (035, policy S6 EVIDENCE MATURITY): a receipt authorises a
    -- release only FROM its own verification date onward (fail-closed
    -- while the governing receipt is future-dated).
    AND l.verified_at <= clock_timestamp()
    -- Review 32 (036, policy S7): an UNSUPERSEDED retained adverse refusal
    -- by an ESTABLISHED frame verifier blocks release until the verifier's
    -- own later-accepted receipt (same key, higher frame sequence) answers
    -- it. Journal rows are never deleted.
    AND NOT EXISTS (
      SELECT 1 FROM public.verification_adverse_journal j
       WHERE j.job_id = release_check.job
         AND j.evidence_digest = (SELECT evidence_digest FROM committed)
         AND j.verdict IN ('fail', 'revoked')
         AND j.verifier_vk IN (
           SELECT DISTINCT r2.verifier_vk
             FROM public.verification_receipt r2
            WHERE r2.job_id = release_check.job
              AND r2.evidence_digest = (SELECT evidence_digest FROM committed))
         AND NOT EXISTS (
           SELECT 1 FROM public.verification_receipt r3
            WHERE r3.job_id = j.job_id
              AND r3.evidence_digest = j.evidence_digest
              AND r3.verifier_vk = j.verifier_vk
              AND r3.seq > j.frame_max_seq_at_retention))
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

-- authoritative_receipt (035): the EFFECTIVE receipt per the shared
-- conservative ordering (research/review29/REVOCATION_POLICY.md S3).
CREATE FUNCTION authoritative_receipt(p_job text)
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
   -- Review 30 (035, R30-H01): at the chosen epoch the verdict class
   -- outranks the sequence (adverse first); within an equal class the
   -- later-accepted receipt (higher seq) is the pick.
   ORDER BY CASE WHEN f.verdict = 'pass' THEN 0 ELSE 1 END DESC,
            f.seq DESC
   LIMIT 1
$$;

-- The store's reconcile implementation reads authoritative state (read-only)

-- Review 32 (036, policy S7): the journal of signature-verified adverse
-- receipts the frame's monotonicity REFUSED. Append-only; written ONLY by
-- the Rust admission boundary after its signature verification (third
-- parties cannot poison it); retention keyed by receipt hash (replay
-- resistant); supersession is a later-accepted same-frame receipt by the
-- SAME verifier key with a sequence beyond the frame's maximum at
-- retention.
CREATE TABLE verification_adverse_journal (
  receipt_hash text PRIMARY KEY CHECK (receipt_hash ~ '^[0-9a-f]{64}$'),
  job_id text NOT NULL,
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  verifier_vk text NOT NULL CHECK (verifier_vk ~ '^[0-9a-f]{64}$'),
  verdict text NOT NULL CHECK (verdict IN ('fail', 'revoked')),
  receipt_canonical text NOT NULL,
  receipt_sig text NOT NULL CHECK (receipt_sig ~ '^[0-9a-f]{128}$'),
  verified_at timestamptz NOT NULL,
  frame_max_seq_at_retention bigint NOT NULL,
  retained_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON verification_adverse_journal FROM PUBLIC;
GRANT SELECT ON verification_adverse_journal TO aorva_verify;
ALTER TABLE verification_adverse_journal OWNER TO aorva_owner;
CREATE FUNCTION retain_refused_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_verdict NOT IN ('fail', 'revoked') THEN
    RAISE EXCEPTION 'only adverse receipts are retained';
  END IF;
  -- Review 33 (037): the SHARED publication lock first, then the frame
  -- lock (the acceptance path's order), and AUTHORITATIVE validation of
  -- the committed frame before any INSERT.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_publication:' || job, 0));
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));
  DECLARE
    committed_digest text;
    w workload%ROWTYPE;
  BEGIN
    SELECT a.evidence_digest INTO committed_digest
      FROM public.accounting_event a
     WHERE a.job_id = job AND a.event = 'committed'
       AND a.evidence_digest IS NOT NULL
     ORDER BY a.seq DESC LIMIT 1;
    IF committed_digest IS NULL OR committed_digest <> p_digest THEN
      RAISE EXCEPTION 'journal admission refused: not an authoritative frame';
    END IF;
    SELECT * INTO w FROM public.workload WHERE id = job;
    IF NOT FOUND
       OR w.auth_id IS DISTINCT FROM p_auth_id
       OR w.token_digest IS DISTINCT FROM p_token_digest
       OR p_eps IS NULL OR p_delta IS NULL
       OR p_eps > w.e OR p_delta > w.d THEN
      RAISE EXCEPTION 'journal admission refused: the receipt does not bind the workload';
    END IF;
  END;
  INSERT INTO verification_adverse_journal (
    receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
    receipt_canonical, receipt_sig, verified_at,
    frame_max_seq_at_retention)
  VALUES (
    p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
    p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
    COALESCE((SELECT MAX(seq) FROM public.verification_receipt
      WHERE job_id = job AND evidence_digest = p_digest), 0))
  ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN true;
END;
$$;

-- Review 35 (038, R34-H01/R34-H02): ONE authoritative admission decision -
-- publication lock then frame lock BEFORE any check, held to COMMIT; the
-- complete validation chain; admission, structured replay identity, or the
-- policy-S7 retention as one decision under one lock span. The journal-
-- insertion definer above is INTERNAL-ONLY from 038 (no independent EXECUTE).
CREATE OR REPLACE FUNCTION admit_signed_receipt(
  job text, p_auth_id text, p_digest text, p_eps numeric, p_delta numeric,
  p_accountant text, p_verifier text, p_verdict text, p_verified_at bigint,
  p_token_digest text, p_verifier_vk text, p_receipt_sig text,
  p_receipt_hash text, p_receipt_canonical text, p_protocol_version bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  dom privacy_domain%ROWTYPE;
  w workload%ROWTYPE;
  v_max timestamptz;
  v_committed text;
  v_next_seq bigint;
  v_frame_max_seq bigint;
  v_retained boolean;
BEGIN
  -- The SHARED publication lock FIRST (review-15 order; the same key the
  -- publication authorisation and disclosure definers hold), then the
  -- frame lock: both before ANY check, held to COMMIT.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_publication:' || job, 0));
  PERFORM pg_advisory_xact_lock(
    hashtextextended('aorva_receipt:' || job || ':' || p_digest, 0));

  -- Verdict + retention-eligibility classes.
  IF p_verdict NOT IN ('pass', 'fail', 'revoked') THEN
    RAISE EXCEPTION 'invalid verdict';
  END IF;
  -- Supported protocol version.
  IF p_protocol_version IS NULL OR p_protocol_version <> 1 THEN
    RAISE EXCEPTION 'unsupported receipt protocol version';
  END IF;
  -- Authoritative-field shape guards (non-negative exposure included).
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
     OR p_token_digest IS NULL OR p_token_digest !~ '^[0-9a-f]{64}$'
     OR p_verifier_vk IS NULL OR p_verifier_vk !~ '^[0-9a-f]{64}$'
     OR p_receipt_sig IS NULL OR p_receipt_sig !~ '^[0-9a-f]{128}$'
     OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[0-9a-f]{64}$'
     OR p_auth_id IS NULL OR length(p_auth_id) = 0
     OR p_accountant IS NULL OR length(p_accountant) = 0
     OR p_verifier IS NULL OR length(p_verifier) = 0
     OR p_eps IS NULL OR p_delta IS NULL OR p_eps < 0 OR p_delta < 0
     OR p_verified_at IS NULL OR p_verified_at <= 0
     OR p_receipt_canonical IS NULL OR length(p_receipt_canonical) = 0 THEN
    RAISE EXCEPTION 'invalid authenticated receipt';
  END IF;
  -- Valid timestamps: the acceptance ceiling (clock + the documented
  -- 300 s tolerance; 034's exact reason class).
  IF to_timestamp(p_verified_at) > clock_timestamp() + interval '300 seconds' THEN
    RAISE EXCEPTION 'receipt dated beyond the acceptance ceiling';
  END IF;

  -- The authoritative workload and its bindings.
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id = 'population-v1';
  SELECT * INTO STRICT w FROM public.workload WHERE id = job;
  IF w.auth_id IS NULL OR w.auth_id <> p_auth_id
     OR w.token_digest IS NULL OR w.token_digest <> p_token_digest THEN
    RAISE EXCEPTION 'receipt does not match the authoritative workload';
  END IF;
  IF p_eps > w.e OR p_delta > w.d THEN
    RAISE EXCEPTION 'receipt bound outside the reservation';
  END IF;
  -- ACTIVE authoritative frame binding: the committed accounting event.
  SELECT a.evidence_digest INTO v_committed
    FROM public.accounting_event a
   WHERE a.job_id = job AND a.event = 'committed'
     AND a.evidence_digest IS NOT NULL
   ORDER BY a.seq DESC LIMIT 1;
  IF v_committed IS NULL OR v_committed <> p_digest THEN
    RAISE EXCEPTION 'admission refused: not an authoritative frame';
  END IF;

  -- Replay identity FIRST (structured duplicate outcomes, no insert).
  IF EXISTS (SELECT 1 FROM public.verification_receipt
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'accepted_replay';
  END IF;
  IF EXISTS (SELECT 1 FROM public.verification_adverse_journal
             WHERE job_id = job AND receipt_hash = p_receipt_hash) THEN
    RETURN 'retained_duplicate';
  END IF;

  -- The frame's accepted maximum, under the locks.
  SELECT MAX(verified_at) INTO v_max FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;

  IF v_max IS NOT NULL AND to_timestamp(p_verified_at) < v_max THEN
    -- STALE: a verified ADVERSE receipt is RETAINED here, under the same
    -- locks and in the same transaction (R34-H01: no savepoint, no lock
    -- release). A stale PASS is refused unchanged (034 semantics) - only
    -- adverse verdicts are retention candidates.
    IF p_verdict = 'pass' THEN
      RAISE EXCEPTION 'stale receipt rejected: monotonic verification time required';
    END IF;
    SELECT COALESCE(MAX(seq), 0) INTO v_frame_max_seq
      FROM public.verification_receipt
     WHERE job_id = job AND evidence_digest = p_digest;
    INSERT INTO verification_adverse_journal (
      receipt_hash, job_id, evidence_digest, verifier_vk, verdict,
      receipt_canonical, receipt_sig, verified_at,
      frame_max_seq_at_retention)
    VALUES (
      p_receipt_hash, job, p_digest, p_verifier_vk, p_verdict,
      p_receipt_canonical, p_receipt_sig, to_timestamp(p_verified_at),
      v_frame_max_seq)
    ON CONFLICT (receipt_hash) DO NOTHING;
    RETURN 'retained_new';
  END IF;

  -- ADMISSION: the accepted-receipt obligation, atomically with the
  -- retained-journal alternative above (same locks, same transaction).
  SELECT COALESCE(MAX(seq), 0) + 1 INTO v_next_seq
    FROM public.verification_receipt
   WHERE job_id = job AND evidence_digest = p_digest;
  INSERT INTO public.verification_receipt(
    job_id, evidence_digest, epsilon_fixed, delta_fixed, accountant, verifier,
    verdict, verified_at, verifier_vk, receipt_sig, token_digest, receipt_hash,
    seq, receipt_canonical, protocol_version)
  VALUES (job, p_digest, p_eps, p_delta, p_accountant, p_verifier,
          p_verdict, to_timestamp(p_verified_at), p_verifier_vk, p_receipt_sig,
          p_token_digest, p_receipt_hash, v_next_seq,
          p_receipt_canonical, p_protocol_version);
  -- The durable completeness obligation: delivered by the ledger's
  -- authoritative append (append_receipt_ledger_event), which consumes the
  -- row in the same transaction that inserts the event.
  INSERT INTO public.ledger_outbox(receipt_hash)
    VALUES (p_receipt_hash)
    ON CONFLICT (receipt_hash) DO NOTHING;
  RETURN 'accepted';
END;
$$;

