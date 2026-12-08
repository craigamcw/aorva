-- 039: Review 36 (final admission-boundary closure) — close the legacy
-- admission entry point.
--
-- R35-M01 (reviewer, live-confirmed): after migration 038 the Rust wrapper
-- no longer calls store_authenticated_receipt, but 034's EXECUTE grant to
-- aorva_verify REMAINED, leaving a legacy receipt-admission path with the
-- OLD semantics (stale-adverse REJECTION WITHOUT retention, no journal).
-- The supported interface is admit_signed_receipt (038); the legacy
-- definer becomes internal/historical-only: EXECUTE revoked from
-- aorva_verify. No independently callable receipt-admission path with
-- pre-038 semantics remains accessible to the restricted boundary.
--
-- The definer itself is NOT dropped: published migration history keeps
-- upgrade paths (e.g. the pre-033 populated-state repair) resolvable, and
-- the review-36 regression pins the restricted role OFF both entry points
-- that could bypass retained-adverse handling.

REVOKE EXECUTE ON FUNCTION
  store_authenticated_receipt(text,text,text,numeric,numeric,text,text,text,bigint,text,text,text,text,text,bigint)
FROM aorva_verify;
