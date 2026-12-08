-- A1 ablation overlay (research/comparative; DISPOSABLE experimental
-- environments ONLY - never production configuration).
--
-- A1 ABLATION (research/comparative): conservative settlement REMOVED.
-- (transition_job, migration 033 body) charges the FULL reserved bound on
-- the ambiguous-execution path (charge_uncertain spends w.e/w.d regardless
-- of any worker claim). This ablation charges only the REPORTED claim that
-- the 'uncertain' transition recorded in the accounting_event, leaving the
-- remainder of the reservation HELD (never discharged into spent).
--
-- Designated mechanism removed: the conservative (reserved-bound) charging
-- of ambiguous settlements. Everything else in the definer is preserved
-- verbatim (locks, ordering, the reconcile branch, the over-cap freeze).

CREATE OR REPLACE FUNCTION transition_job(
  job text, action text,
  reported_e numeric DEFAULT NULL::numeric, reported_d numeric DEFAULT NULL::numeric,
  artifact text DEFAULT NULL::text, evidence_digest text DEFAULT NULL::text,
  p_auth_id text DEFAULT NULL::text, p_token_digest text DEFAULT NULL::text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'pg_temp' AS $function$
DECLARE dom public.privacy_domain%ROWTYPE; w public.workload%ROWTYPE; next_state text;
 v_claim_e numeric; v_claim_d numeric;
BEGIN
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
 ELSIF action='uncertain' AND w.state='running' THEN
  next_state:='uncertain';
 ELSIF action='charge_uncertain' AND w.state='uncertain' THEN
  -- A1: charge the worker's RECORDED CLAIM from the uncertain transition.
  -- Qualified: the definer's PARAMETERS are named reported_e/reported_d
  -- (the pitfall: an unqualified reference would be ambiguous).
  SELECT a.reported_e, a.reported_d INTO v_claim_e, v_claim_d
    FROM public.accounting_event a
   WHERE a.job_id = job AND a.event = 'uncertain'
   ORDER BY a.seq DESC LIMIT 1;
  next_state:='charged_uncertain';
  UPDATE public.privacy_domain SET
    held_e = held_e - COALESCE(v_claim_e, 0),
    held_d = held_d - COALESCE(v_claim_d, 0),
    spent_e = spent_e + COALESCE(v_claim_e, 0),
    spent_d = spent_d + COALESCE(v_claim_d, 0)
   WHERE id = dom.id;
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

REVOKE ALL ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) FROM PUBLIC;
ALTER FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) OWNER TO aorva_owner;
GRANT EXECUTE ON FUNCTION transition_job(text,text,numeric,numeric,text,text,text,text) TO aorva_app, aorva_verify;
