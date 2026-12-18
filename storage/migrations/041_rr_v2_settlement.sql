-- Issue #13: versioned RR settlement foundation. The production execution
-- gate from migration 034 stays in force. Receipt admission and release
-- remain explicitly RR-disabled, even for a committed RR test frame.
-- No historical event, receipt, or checkpoint is rewritten.

CREATE TABLE public.rr_v2_settlement_evidence (
  job_id text PRIMARY KEY REFERENCES public.workload(id),
  event_seq bigint NOT NULL UNIQUE REFERENCES public.accounting_event(seq),
  protocol_version bigint NOT NULL CHECK (protocol_version = 2),
  token_payload bytea NOT NULL,
  token_signature bytea NOT NULL CHECK (octet_length(token_signature) = 64),
  token_digest text NOT NULL CHECK (token_digest = encode(sha256(token_payload), 'hex')),
  operator_vk text NOT NULL CHECK (operator_vk ~ '^[0-9a-f]{64}$'),
  evidence_payload bytea NOT NULL,
  evidence_signature bytea NOT NULL CHECK (octet_length(evidence_signature) = 64),
  evidence_digest text NOT NULL CHECK (evidence_digest = encode(sha256(evidence_payload), 'hex'))
);
ALTER TABLE public.rr_v2_settlement_evidence OWNER TO aorva_owner;
REVOKE ALL ON public.rr_v2_settlement_evidence FROM PUBLIC, aorva_app, aorva_verify,
  aorva_publish, aorva_authenticator, aorva_egress;
GRANT SELECT ON public.rr_v2_settlement_evidence TO aorva_verify;

-- Keep the 033 mutation body intact in an owner-only core. Replace the
-- existing supported legacy function IN PLACE (same signature and identity),
-- so even a prepared legacy call reaches its profile guard. Both entry
-- points lock and classify before invoking the single charge implementation.
CREATE FUNCTION public.transition_job_core(
  job text, action text,
  reported_e numeric DEFAULT NULL::numeric, reported_d numeric DEFAULT NULL::numeric,
  artifact text DEFAULT NULL::text, evidence_digest text DEFAULT NULL::text,
  p_auth_id text DEFAULT NULL::text, p_token_digest text DEFAULT NULL::text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp' AS $function$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE; next_state text;
BEGIN
 -- Review 18: the freeze path follows the SAME global order - LEDGER_
 -- MAINTENANCE first, then the domain lock, then the per-job lock.
 PERFORM pg_advisory_xact_lock(618970019642690137);
 SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
 PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
 PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
 IF action='reconcile' AND NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
   RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
 END IF;
 SELECT * INTO STRICT w FROM public.workload WHERE id=job;
 IF action='cancel' AND w.state='reserved' THEN
  next_state:='cancelled'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d WHERE id=dom.id;
 ELSIF action='uncertain' AND w.state='running' THEN next_state:='uncertain';
 ELSIF action='charge_uncertain' AND w.state='uncertain' THEN
  next_state:='charged_uncertain'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id;
 ELSIF action='reconcile' AND w.state='running' THEN
  IF p_auth_id IS NULL OR p_auth_id <> w.auth_id OR p_token_digest IS NULL OR p_token_digest <> w.token_digest
     OR evidence_digest IS NULL OR evidence_digest = '' OR reported_e IS NULL OR reported_d IS NULL
     OR reported_e<0 OR reported_d<0 OR reported_e<>trunc(reported_e) OR reported_d<>trunc(reported_d)
     OR reported_e>w.e OR reported_d>w.d OR artifact IS NULL OR artifact !~ '^[0-9a-f]{64}$' THEN
   next_state:='uncertain'; UPDATE public.privacy_domain SET frozen=true WHERE id=dom.id;
  ELSE next_state:='committed'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d,spent_e=spent_e+w.e,spent_d=spent_d+w.d WHERE id=dom.id; END IF;
 ELSE RAISE EXCEPTION 'transition denied';
 END IF;
 UPDATE public.workload SET state=next_state,artifact_digest=CASE WHEN next_state='committed' THEN artifact ELSE NULL END WHERE id=job;
 INSERT INTO public.accounting_event(job_id,event,evidence_digest,reported_e,reported_d)
 VALUES(job,next_state,evidence_digest,reported_e,reported_d);
 RETURN next_state;
END $function$;

ALTER FUNCTION public.transition_job_core(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.transition_job_core(text,text,numeric,numeric,text,text,text,text)
  FROM PUBLIC, aorva_app, aorva_verify, aorva_publish, aorva_authenticator, aorva_egress;

CREATE OR REPLACE FUNCTION public.transition_job(
  job text, action text, reported_e numeric DEFAULT NULL, reported_d numeric DEFAULT NULL,
  artifact text DEFAULT NULL, evidence_digest text DEFAULT NULL,
  p_auth_id text DEFAULT NULL, p_token_digest text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE;
BEGIN
  -- Non-reconcile actions, including incident charging, are unchanged.
  IF action = 'reconcile' THEN
    PERFORM pg_advisory_xact_lock(618970019642690137);
    SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
    PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || job, 0));
    IF NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
      RAISE EXCEPTION 'reconcile is restricted to the trusted verification boundary';
    END IF;
    SELECT * INTO STRICT w FROM public.workload WHERE id=job;
    IF w.config_digest = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a' THEN
      RAISE EXCEPTION 'RR v2 requires versioned settlement';
    END IF;
  END IF;
  RETURN public.transition_job_core(job, action, reported_e, reported_d, artifact,
    evidence_digest, p_auth_id, p_token_digest);
END $$;
ALTER FUNCTION public.transition_job(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.transition_job(text,text,numeric,numeric,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.transition_job(text,text,numeric,numeric,text,text,text,text)
  TO aorva_app, aorva_verify;

-- Authentication (strict signatures and byte-exact canonicalisation) is
-- enforced by the trusted Rust verification service, NOT by PostgreSQL.
-- SQL independently derives digests and checks all workload bindings and
-- profile-specific claims under the authoritative transaction locks.
CREATE FUNCTION public.settle_rr_v2(
  p_job text, p_token bytea, p_token_sig bytea, p_operator_vk text,
  p_evidence bytea, p_evidence_sig bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  dom public.privacy_domain%ROWTYPE;
  w public.workload%ROWTYPE;
  t jsonb;
  ev jsonb;
  td text;
  ed text;
  art text;
  worker_vk text;
  ce numeric;
  iat numeric;
  exp numeric;
  epoch_now numeric;
  event_seq bigint;
  result text;
  rr_profile CONSTANT text := 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a';
  rr_e CONSTANT numeric := 1098612289;
BEGIN
  PERFORM pg_advisory_xact_lock(618970019642690137);
  SELECT * INTO STRICT dom FROM public.privacy_domain WHERE id='population-v1' FOR UPDATE;
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_domain:' || dom.id, 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('aorva_publication:' || p_job, 0));
  IF NOT pg_has_role(session_user, 'aorva_verify', 'member') THEN
    RAISE EXCEPTION 'RR settlement restricted to the trusted verification boundary';
  END IF;
  SELECT * INTO STRICT w FROM public.workload WHERE id=p_job;
  IF w.config_digest <> rr_profile THEN
    RAISE EXCEPTION 'RR settlement requires pinned profile';
  END IF;
  IF w.state <> 'running' THEN
    RAISE EXCEPTION 'RR settlement requires running state';
  END IF;
  IF w.e < rr_e OR w.d <> 0 THEN
    RAISE EXCEPTION 'RR reservation outside pinned budget';
  END IF;
  IF p_token IS NULL OR p_evidence IS NULL
     OR p_token_sig IS NULL OR octet_length(p_token_sig) <> 64
     OR p_evidence_sig IS NULL OR octet_length(p_evidence_sig) <> 64
     OR p_operator_vk IS NULL OR p_operator_vk !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid RR evidence envelope';
  END IF;

  td := encode(sha256(p_token), 'hex');
  ed := encode(sha256(p_evidence), 'hex');
  IF w.auth_id IS NULL OR length(w.auth_id) = 0 OR w.token_digest IS DISTINCT FROM td THEN
    RAISE EXCEPTION 'RR token differs from bound authorisation';
  END IF;
  -- Parse the exact signed bytes rather than trusting a separate set of
  -- caller-provided numeric and identity claims. JSONB is not the canonical
  -- byte verifier; Rust rejects duplicate fields and alternate renderings.
  t := convert_from(p_token, 'UTF8')::jsonb;
  ev := convert_from(p_evidence, 'UTF8')::jsonb;
  IF jsonb_typeof(t->'cap_e') IS DISTINCT FROM 'number'
     OR jsonb_typeof(t->'iat') IS DISTINCT FROM 'number'
     OR jsonb_typeof(t->'exp') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'invalid RR token claims';
  END IF;
  ce := (t->>'cap_e')::numeric;
  iat := (t->>'iat')::numeric;
  exp := (t->>'exp')::numeric;
  worker_vk := t->>'worker_key';
  IF ce <> trunc(ce) OR ce < w.e OR ce > 9223372036854775807
     OR iat <> trunc(iat) OR exp <> trunc(exp) OR iat < 0 OR exp > 18446744073709551615
     OR worker_vk IS NULL OR worker_vk !~ '^[0-9a-f]{64}$'
     OR t IS DISTINCT FROM jsonb_build_object(
       'job', w.id, 'auth_id', w.auth_id, 'config_digest', rr_profile,
       'policy', w.policy, 'cap_e', ce, 'cap_d', 0, 'iat', iat, 'exp', exp,
       'worker_key', worker_vk) THEN
    RAISE EXCEPTION 'invalid RR token claims';
  END IF;
  epoch_now := floor(extract(epoch FROM clock_timestamp()));
  IF exp <= iat OR epoch_now >= exp OR iat > epoch_now + 300 THEN
    RAISE EXCEPTION 'RR token outside verification window';
  END IF;
  art := ev->>'artifact_digest';
  IF art IS NULL OR art !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid RR artifact digest';
  END IF;
  IF ev IS DISTINCT FROM jsonb_build_object(
       'version', 2, 'mechanism', 'aorva-rr-001', 'config_digest', rr_profile,
       'epsilon_fixed', rr_e, 'delta_fixed', 0, 'job', w.id, 'policy', w.policy,
       'auth_id', w.auth_id, 'token_digest', td, 'artifact_digest', art) THEN
    RAISE EXCEPTION 'RR evidence claims differ from pinned settlement';
  END IF;

  -- 033's full-cap held-to-spent conversion and committed event are reused,
  -- not duplicated. The same locks are reentrant in this transaction.
  result := public.transition_job_core(p_job, 'reconcile', rr_e, 0, art,
    ed, w.auth_id, td);
  IF result <> 'committed' THEN
    RAISE EXCEPTION 'RR settlement did not commit';
  END IF;
  SELECT a.seq INTO STRICT event_seq FROM public.accounting_event a
    WHERE a.job_id=p_job AND a.event='committed' AND a.evidence_digest=ed;
  INSERT INTO public.rr_v2_settlement_evidence (
    job_id, event_seq, protocol_version, token_payload, token_signature, token_digest,
    operator_vk, evidence_payload, evidence_signature, evidence_digest)
  VALUES (p_job, event_seq, 2, p_token, p_token_sig, td, p_operator_vk, p_evidence,
    p_evidence_sig, ed);
  RETURN result;
END $$;
ALTER FUNCTION public.settle_rr_v2(text,bytea,bytea,text,bytea,bytea) OWNER TO aorva_owner;
REVOKE ALL ON FUNCTION public.settle_rr_v2(text,bytea,bytea,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.settle_rr_v2(text,bytea,bytea,text,bytea,bytea) TO aorva_verify;

-- RR does not yet have a reviewed receipt/ledger/publication contract.
-- Extend 039's single admission decision with a profile guard INSIDE the
-- continuous publication/frame locks, before any accepted/journal mutation.
CREATE OR REPLACE FUNCTION public.admit_signed_receipt(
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
  IF w.config_digest = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a' THEN
    RAISE EXCEPTION 'RR receipt admission disabled';
  END IF;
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

REVOKE ALL ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM PUBLIC;
ALTER FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION
  admit_signed_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
TO aorva_verify;

-- Defence in depth: even a historical or owner-inserted receipt cannot make
-- an RR artifact eligible under the legacy release gate.
CREATE OR REPLACE FUNCTION public.release_check(job text, artifact text, cfg text, policy_version text)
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
    AND w.config_digest <> 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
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
    -- Evidence maturity (035, policy S6): a receipt authorises a release
    -- only FROM its own verification date onward.
    AND l.verified_at <= clock_timestamp()
    -- R31-H01 (036, policy S7): an UNSUPERSEDED retained adverse refusal
    -- by an ESTABLISHED frame verifier blocks release. Supersession is a
    -- LATER-ACCEPTED receipt of the same frame by the SAME verifier key
    -- with a sequence beyond the frame's maximum at retention. Journal
    -- rows are never deleted.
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
    -- defence-in-depth: mirrors the shared definer's ordering (S3/O4).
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
