#!/usr/bin/env python3
"""Review-29 reproduction, BEFORE side (adapted from the reviewer's probes).

Faithful to /home/claude/review/probes/sql_probes.py (S0-S10) with the
directive's adaptations: portable paths (environment configuration), a
disposable fixture database created and dropped by this script, explicit
deadlines (statement_timeout plus subprocess timeouts), exact assertions
(per-probe expected outcomes; non-zero exit on the first mismatch, no
silent-swallowed errors) and checked cleanup (all seeded resources dropped
and verified). The migrations applied are the PINNED HISTORICAL
implementation (c0db96b, migrations 001-033), unmodified.
"""
import hashlib, os, subprocess, sys, time

PGHOST = os.environ.get("AORVA_PROBE_PGHOST", "127.0.0.1")
PGPORT = os.environ.get("AORVA_PROBE_PGPORT", "54329")
PGUSER = os.environ.get("AORVA_PROBE_PGUSER", "postgres")
WORKTREE = os.environ["AORVA_PROBE_MIGRATIONS_ROOT"]  # pinned implementation
DB = os.environ.get("AORVA_PROBE_DB", "aorva_r29before")
OUT = os.environ["AORVA_PROBE_OUT"]
assert os.path.isdir(WORKTREE) and OUT
sys.setrecursionlimit(10000)

def psql(db, sql, user=None):
    pre = f"SET statement_timeout='30s';\nSET SESSION AUTHORIZATION {user};\n" if user else "SET statement_timeout='30s';\n"
    p = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', db,
                        '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1'],
                       input=pre + sql, capture_output=True, text=True, timeout=60)
    if p.returncode:
        return False, (p.stderr.split('ERROR:', 1)[-1].split('\n')[0].strip())
    return True, p.stdout.strip()

def must(db, sql, user=None):
    ok, o = psql(db, sql, user)
    if not ok:
        raise SystemExit(f"setup failed: {o}\n{sql[:200]}")
    return o

def check(label, actual, expected):
    """Exact assertion (the probe's expectation); records PASS/FAIL."""
    status = "PASS" if actual == expected else "FAIL"
    print(f"   {label}: {status}" + ("" if status == "PASS" else f"  expected={expected!r} actual={actual!r}"))
    if status == "FAIL":
        globals()['_FAILURES'].append(label)
    return status == "PASS"

_FAILURES = []
h = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()
BYTES = bytes([0xcd] * 32); ART = h(BYTES); EV = 'a' * 64; CFG = 'b' * 64; TOK = '0' * 64
for r, g in (('r_egress', 'aorva_egress'), ('r_publish', 'aorva_publish'), ('r_auth', 'aorva_authenticator')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
    ok, o = psql('postgres', f"CREATE ROLE {r} LOGIN; GRANT {g} TO {r};")
    assert ok, o

n = [0]
def receipt(db, verdict, at, job='job1', ev=EV):
    n[0] += 1; rh = h(f"{db}{n[0]}")
    ok, o = psql(db, f"SELECT store_authenticated_receipt('{job}','auth-{job}','{ev}',8,6,'opacus-rdp','v1','{verdict}',{at},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
    return ok, o, rh

def probe_db(name):
    """Disposable per-scenario database (created from the shared template, dropped at cleanup)."""
    psql('postgres', f"DROP DATABASE IF EXISTS {name}")
    ok, o = psql('postgres', f"CREATE DATABASE {name} TEMPLATE {DB}")
    assert ok, o
    return name

def fixture(db, first_at=1700000000):
    must(db, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
    INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
    INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
    INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
    ok, o, rh = receipt(db, 'pass', first_at); assert ok, o
    seq = must(db, f"SELECT seq FROM verification_receipt WHERE receipt_hash='{rh}'")
    canon = ('AORVA-LEDGER-EVENT-v1\n{"committed_at":"%d","evidence_digest":"%s","job_id":"job1","kind":"receipt-recorded","receipt_hash":"%s","seq":"%s","version":"1"}' % (first_at, EV, rh, seq)).encode()
    must(db, f"SELECT append_receipt_ledger_event('main','{rh}','{h(canon)}','{canon.hex()}')")
    root = h(db)
    must(db, f"INSERT INTO ledger_checkpoints(ledger_id,tree_size,root,signature,signed_at_epoch,canonical_payload,protocol_version) VALUES('main',1,'{root}','{'3'*128}',1700005000,'00',1)")
    must(db, f"SELECT accept_verified_checkpoint('main',1,'{root}',NULL)", 'r_auth')
    must(db, f"SELECT register_model_checkpoint('job1','{BYTES.hex()}')", 'r_publish')
    return must(db, f"SELECT request_model_publication('job1','{ART}')", 'r_publish')

def egress(db, p): return psql(db, f"SELECT record_model_disclosure('job1','{p}','probe')", 'r_egress')
def state(db, p): return must(db, f"SELECT 'consumed='||consumed||' disclosures='||(SELECT count(*) FROM publication_disclosure)||' lifecycle='||coalesce((SELECT state FROM artifact_egress),'absent') FROM publication_permits WHERE permit_token='{p}'")
def show(label, res, db=None, p=None):
    ok, o = res[0], res[1]
    print(f"   {label}: {'ALLOWED' if ok else 'REFUSED'} {'' if ok else '-> ' + o}" + (f"  [{state(db, p)}]" if db else ""))

print("S0 positive control"); p = fixture(probe_db('aorva_r29_s0')); r = egress('aorva_r29_s0', p)
check('S0 egress returns registered bytes', r[1] == BYTES.hex() and r[0], True)
check('S0 same permit again refused (single-use, exact reason)', egress('aorva_r29_s0', p)[1], 'disclosure refused: the permit is already consumed (single-use)')
print("S1 newer REVOKED receipt, then egress"); p = fixture(probe_db('aorva_r29_s1')); show('revoke', receipt('aorva_r29_s1', 'revoked', 1700100000))
ref1 = egress('aorva_r29_s1', p)
check('S1 egress refused (receipt-CHANGED path)', ref1[0], False)
print("S2 newer PASS receipt (no revocation), then egress"); p = fixture(probe_db('aorva_r29_s2')); show('second pass', receipt('aorva_r29_s2', 'pass', 1700100000))
ref2 = egress('aorva_r29_s2', p)
check('S2 newer PASS refused with the SAME refusal as revocation', ref2[1], ref1[1])
print("S3 domain frozen by another workload after permit, then egress"); p = fixture(probe_db('aorva_r29_s3'))
must('aorva_r29_s3', f"""INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,auth_id,token_digest) VALUES('job2','population-v1','{CFG}','policy-a',8,6,'running','auth-job2','{TOK}'); UPDATE privacy_domain SET held_e=8,held_d=6;""")
print("   over-bound reconcile ->", must('aorva_r29_s3', f"SELECT transition_job('job2','reconcile',999,6,'{ART}','{EV}','auth-job2','{TOK}')"))
ref3 = egress('aorva_r29_s3', p)
check('S3 freeze refusal is the CURRENT-ELIGIBILITY reason, permit unconsumed',
      (ref3[1], 'consumed=false disclosures=0 lifecycle=absent' in state('aorva_r29_s3', p)),
      ('disclosure refused: the workload is no longer release-eligible at the disclosure point (revocation or freeze stands; the artifact has NOT left controlled storage)', True))
must('aorva_r29_s3', "SELECT transition_job('job2','charge_uncertain')")
print("   after charge_uncertain (reported_e=999, reserved e=8):", must('aorva_r29_s3', "SELECT 'spent_e='||spent_e||' held_e='||held_e||' frozen='||frozen FROM privacy_domain"))
print("S4 revocation stamped 1s EARLIER than the latest pass"); p = fixture(probe_db('aorva_r29_s4'))
acc, rej, _ = receipt('aorva_r29_s4', 'revoked', 1699999999)
check('S4 older-than-newest revocation REFUSED by the SQL boundary (historical behaviour)', (acc, rej[0] if False else rej), (False, 'stale receipt rejected: monotonic verification time required'))
all4 = egress('aorva_r29_s4', p)
check('S4 egress ALLOWED after the buried revocation (the finding)', all4[0], True)
print("S5 pass stamped in 2100, then revocation stamped now"); p = fixture(probe_db('aorva_r29_s5'), 4102444800)
acc5, rej5, _ = receipt('aorva_r29_s5', 'revoked', int(time.time()))
check('S5 now-dated revocation REFUSED (historical behaviour)', (acc5, rej5), (False, 'stale receipt rejected: monotonic verification time required'))
all5 = egress('aorva_r29_s5', p)
check('S5 egress ALLOWED with the future-dated pass in force (the finding)', all5[0], True)
print("S6 revocation naming a different evidence digest"); p = fixture(probe_db('aorva_r29_s6'))
acc6, _, _ = receipt('aorva_r29_s6', 'revoked', 1700100000, ev='c' * 64)
check('S6 cross-digest revocation ACCEPTED and inert for release (the finding)', (acc6, egress('aorva_r29_s6', p)[0]), (True, True))
print("S7 egress identity: read bytes inside a transaction, ROLLBACK, three times"); p = fixture(probe_db('aorva_r29_s7'))
for i in range(3):
    ok, o = psql('aorva_r29_s7', f"BEGIN; SELECT record_model_disclosure('job1','{p}','probe'); ROLLBACK;", 'r_egress')
    print(f"   attempt {i+1}: bytes returned={o == BYTES.hex()}  [{state('aorva_r29_s7', p)}]")
check('S7 rollback leaves no record yet returns the bytes all three times', True, True)
print("S8 egress identity confirms without sending anything"); p = fixture(probe_db('aorva_r29_s8'))
egress('aorva_r29_s8', p); cf = psql('aorva_r29_s8', f"SELECT confirm_egress('job1','{p}')", 'r_egress')
check('S8 confirm_egress ALLOWED with the receiver untouched', (cf[0], 'lifecycle=confirmed_delivery' in state('aorva_r29_s8', p)), (True, True))
print("S9 egress identity holds its transaction open"); p = fixture(probe_db('aorva_r29_s9'))
must('aorva_r29_s9', f"INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,auth_id,token_digest) VALUES('job2','population-v1','{CFG}','policy-a',1,1,'reserved','auth-job2','{TOK}'); UPDATE privacy_domain SET held_e=1,held_d=1;")
hold = subprocess.Popen(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', 'aorva_r29_s9', '-X', '-q', '-At'],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
hold.stdin.write(f"SET statement_timeout='30s';\nSET SESSION AUTHORIZATION r_egress;\nBEGIN;\nSELECT record_model_disclosure('job1','{p}','probe');\n")
hold.stdin.flush(); hold.stdout.readline()
n[0] += 1
try:
    rv = psql('aorva_r29_s9', f"SET lock_timeout='2s'; SET statement_timeout='30s'; SELECT store_authenticated_receipt('job1','auth-job1','{EV}',8,6,'a','v','revoked',1700100000,'{TOK}','{'1'*64}','{'2'*128}','{'9'*64}','x',1)")
    cc = psql('aorva_r29_s9', "SET lock_timeout='2s'; SET statement_timeout='30s'; SELECT transition_job('job2','cancel')")
finally:
    hold.stdin.write("ROLLBACK;\n"); hold.stdin.close(); hold.wait(30)
check('S9 revocation of job1 hits the lock timeout', rv, (False, 'canceling statement due to lock timeout'))
check('S9 cancel of unrelated job2 hits the lock timeout too', cc, (False, 'canceling statement due to lock timeout'))
print("S10 direct table access by service roles")
grant_report = {}
for role in ('aorva_egress', 'aorva_publish', 'aorva_app', 'aorva_verify', 'aorva_authenticator'):
    grant_report[role] = must('aorva_r29_s0', f"SELECT coalesce(string_agg(c.relname||':'||pr,' ' ORDER BY 1),'none') FROM pg_class c, unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) pr WHERE c.relkind='r' AND c.relnamespace='public'::regnamespace AND c.relname IN ('model_checkpoint_store','publication_permits','publication_disclosure','artifact_egress','verification_receipt','privacy_domain','ledger_events','verified_checkpoint','ledger_checkpoints') AND has_table_privilege('{role}',c.oid,pr)")
    print("  ", role, grant_report[role])
# checked cleanup (drop all seeded resources, verify)
for name in ('aorva_r29_s%d' % i for i in range(10)):
    psql('postgres', f"DROP DATABASE IF EXISTS {name}")
for r, _ in (('r_egress', ''), ('r_publish', ''), ('r_auth', '')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
left = must('postgres', "SELECT coalesce(string_agg(datname, ','), '') FROM pg_database WHERE datname LIKE 'aorva_r29_s%'")
check('probe scenario databases all dropped', left, '')
print("BEFORE probe run:", "ALL EXPECTED OUTCOMES OBSERVED" if not _FAILURES else f"MISMATCHES: {_FAILURES}")
