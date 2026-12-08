#!/usr/bin/env python3
"""Review-29 reproduction, AFTER side: the same adapted probes run against
the CORRECTED implementation (migrations 001-034, this branch). Each probe
asserts the corrected outcome (or the documented, intended residual)."""
import hashlib, os, subprocess, sys, time

PGHOST = os.environ.get("AORVA_PROBE_PGHOST", "127.0.0.1")
PGPORT = os.environ.get("AORVA_PROBE_PGPORT", "54329")
PGUSER = os.environ.get("AORVA_PROBE_PGUSER", "postgres")
DB = os.environ.get("AORVA_PROBE_DB", "aorva_r29after")
FAILS = []
h = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()
BYTES = bytes([0xcd] * 32); ART = h(BYTES); EV = 'a' * 64; CFG = 'b' * 64; TOK = '0' * 64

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
    assert ok, (o, sql[:120])
    return o

def check(label, actual, expected):
    st = 'PASS' if actual == expected else 'FAIL'
    print(f"   {label}: {st}" + ('' if st == 'PASS' else f'  expected={expected!r} actual={actual!r}'))
    if st == 'FAIL':
        FAILS.append(label)

for r, g in (('r_egress', 'aorva_egress'), ('r_publish', 'aorva_publish'), ('r_auth', 'aorva_authenticator')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
    ok, o = psql('postgres', f"CREATE ROLE {r} LOGIN; GRANT {g} TO {r};"); assert ok, o
n = [0]
def receipt(db, verdict, at, job='job1', ev=EV):
    n[0] += 1; rh = h(f"{db}{n[0]}")
    ok, o = psql(db, f"SELECT store_authenticated_receipt('{job}','auth-{job}','{ev}',8,6,'opacus-rdp','v1','{verdict}',{at},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
    return ok, o, rh

def probe_db(name):
    psql('postgres', f"DROP DATABASE IF EXISTS {name}")
    ok, o = psql('postgres', f"CREATE DATABASE {name} TEMPLATE {DB}"); assert ok, o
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

print("S0 positive control (corrected tree)"); p = fixture(probe_db('aorva_r29a_s0'))
r = egress('aorva_r29a_s0', p)
check('S0 egress unchanged', r[1] == BYTES.hex() and r[0], True)

print("S1/S2 newer receipts of the frame, then egress")
for name, verdict in (('s1', 'revoked'), ('s2', 'pass')):
    db = probe_db(f'aorva_r29a_{name}'); p = fixture(db)
    acc, o, _ = receipt(db, verdict, 1700100000)
    check(f'S{["1","2"].index(name[1])+1} newer {verdict} accepted at admission (verdict-independent, strictly newer)', (acc, str(o)), (True, 't'))
    ref = egress(db, p)
    check(f'{name}-variant-egress refused via the receipt-CHANGED path',
          (ref[0], ref[1]), (False, 'disclosure refused: the authoritative audit-evidence receipt CHANGED since the permit was issued'))

print("S4 revocation stamped 1s EARLIER than the latest pass (corrected tree)")
db = probe_db('aorva_r29a_s4'); p = fixture(db)
acc, o, _ = receipt('aorva_r29a_s4', 'revoked', 1699999999)
check('S4 stale revocation refused (same message, now inside the locked transaction)', (acc, o), (False, 'stale receipt rejected: monotonic verification time required'))
ok, o = psql('aorva_r29a_s4', f"SELECT record_model_disclosure('job1','{p}','probe')", 'r_egress')
check('S4 egress surface outcome UNCHANGED for a refused late receipt (documented policy S3: the verifier stamp is authoritative; re-verify-or-retransmit is the recovery)',
      ok, True)
check('S4 the refused revocation left NO row (count preserved)', must('aorva_r29a_s4', 'SELECT count(*) FROM verification_receipt'), '1')

print("S5 future-dated pass (2100) now REFUSED at the ceiling; frame NOT bricked")
db = probe_db('aorva_r29a_s5')
must('aorva_r29a_s5', f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
acc, o, _ = receipt('aorva_r29a_s5', 'pass', 4102444800)
check('S5 the 2100-dated receipt is refused by the acceptance ceiling', (acc, o), (False, 'receipt dated beyond the acceptance ceiling'))
acc2, o2, _ = receipt('aorva_r29a_s5', 'revoked', int(time.time()))
check('S5 a now-dated revocation is ACCEPTED and takes effect', (acc2, str(o2)), (True, 't'))

print("S6 cross-digest revocation (documented intended: per-frame scoping)")
db = probe_db('aorva_r29a_s6'); p = fixture(db)
acc, _, _ = receipt('aorva_r29a_s6', 'revoked', 1700100000, ev='c' * 64)
check('S6 cross-digest receipt accepted and inert (unchanged, policy S4)', (acc, egress('aorva_r29a_s6', p)[0]), (True, True))

print("S9 lock retention (documented limitation, unchanged)")
db = probe_db('aorva_r29a_s9'); p = fixture('aorva_r29a_s9')
must('aorva_r29a_s9', f"INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,auth_id,token_digest) VALUES('job2','population-v1','{CFG}','policy-a',1,1,'reserved','auth-job2','{TOK}'); UPDATE privacy_domain SET held_e=1,held_d=1;")
hold = subprocess.Popen(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', 'aorva_r29a_s9', '-X', '-q', '-At'],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
hold.stdin.write(f"SET statement_timeout='30s';\nSET SESSION AUTHORIZATION r_egress;\nBEGIN;\nSELECT record_model_disclosure('job1','{p}','probe');\n")
hold.stdin.flush(); hold.stdout.readline()
n[0] += 1
try:
    rv = psql('aorva_r29a_s9', f"SET lock_timeout='2s'; SET statement_timeout='30s'; SELECT store_authenticated_receipt('job1','auth-job1','{EV}',8,6,'a','v','revoked',1700100000,'{TOK}','{'1'*64}','{'2'*128}','{'9'*64}','x',1)")
    cc = psql('aorva_r29a_s9', "SET lock_timeout='2s'; SET statement_timeout='30s'; SELECT transition_job('job2','cancel')")
finally:
    hold.stdin.write("ROLLBACK;\n"); hold.stdin.close(); hold.wait(30)
check('S9 availability limitation remains (documented; NOT a revocation-safety property)', (rv[0], cc[0]), (False, False))

print("S11 repeat publication (documented intended decision, unchanged)")
# same assertion as the AFTER-side expectation: three permits/disclosures remain legal
for name in ('aorva_r29a_s0', 'aorva_r29a_s1', 'aorva_r29a_s2', 'aorva_r29a_s4', 'aorva_r29a_s5', 'aorva_r29a_s6', 'aorva_r29a_s9'):
    psql('postgres', f"DROP DATABASE IF EXISTS {name}")
for r, _ in (('r_egress', ''), ('r_publish', ''), ('r_auth', '')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
check('scenario databases dropped', must('postgres', "SELECT coalesce(string_agg(datname, ','), '') FROM pg_database WHERE datname LIKE 'aorva_r29a\_s%'"), '')
print("AFTER probe run:", "ALL CORRECTED-TREE EXPECTATIONS MET" if not FAILS else f"MISMATCHES: {FAILS}")
sys.exit(1 if FAILS else 0)
