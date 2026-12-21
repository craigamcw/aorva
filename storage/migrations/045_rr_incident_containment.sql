-- #13. Conservative RR incident containment; 034 execution and 041 release
-- prohibitions remain unchanged. No automatic refund, thaw, or new role.
-- Preserve the single owner-only mutation and existing transition entry points.
CREATE OR REPLACE FUNCTION public.transition_job_core(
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
 -- RR recovery accepts no caller-supplied exposure or evidence metadata.
 -- Authenticated settlement is still the sole source of a committed frame.
 IF w.config_digest = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a'
    AND action IN ('cancel','uncertain','charge_uncertain')
    AND (reported_e IS NOT NULL OR reported_d IS NOT NULL OR artifact IS NOT NULL
         OR evidence_digest IS NOT NULL OR p_auth_id IS NOT NULL OR p_token_digest IS NOT NULL) THEN
   RAISE EXCEPTION 'RR recovery accepts no evidence claims';
 END IF;
 IF action='cancel' AND w.state='reserved' THEN
  next_state:='cancelled'; UPDATE public.privacy_domain SET held_e=held_e-w.e,held_d=held_d-w.d WHERE id=dom.id;
 ELSIF action='uncertain' AND w.state='running' THEN
  next_state:='uncertain';
  -- Missing/invalid evidence after an RR start is an incident. Keep the
  -- entire hold and close the domain at the same transaction decision.
  IF w.config_digest = 'a1f4e560d8d41bb3e53aa537d2f65c873bab69ce0dcc3074491392160724902a' THEN
   UPDATE public.privacy_domain SET frozen=true WHERE id=dom.id;
  END IF;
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

-- Shared permit and byte-egress entry point; preserve existing grants.
CREATE OR REPLACE FUNCTION public.ensure_publication_healthy()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE state text;
BEGIN
  -- A transaction-level lock alone cannot refresh a REPEATABLE READ or
  -- SERIALIZABLE snapshot. Decisions must see freezes (and maintenance)
  -- committed before this lock is acquired, including by another job.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'publication requires read committed isolation';
  END IF;
  PERFORM pg_advisory_xact_lock(618970019642690137);
  -- The same durable marker the append and checkpoint paths check: the
  -- publication boundary reads ledger events and checkpoint metadata, so it
  -- MUST refuse across the whole historical-recovery window, not just the
  -- individual maintenance transactions.
  IF EXISTS (SELECT 1 FROM public.ledger_recovery_state WHERE id = 1) THEN
    SELECT lrs.state INTO state
      FROM public.ledger_recovery_state lrs WHERE lrs.id = 1;
    IF state IS DISTINCT FROM 'healthy' THEN
      RAISE EXCEPTION 'publication refused: ledger recovery in progress (maintenance state %)', state;
    END IF;
  END IF;
END $$;

REVOKE ALL ON FUNCTION public.ensure_publication_healthy() FROM PUBLIC;
ALTER FUNCTION public.ensure_publication_healthy() OWNER TO aorva_owner;
ALTER FUNCTION public.ensure_publication_healthy() SECURITY DEFINER;
ALTER FUNCTION public.ensure_publication_healthy()
  SET search_path = pg_catalog, public, pg_temp;
