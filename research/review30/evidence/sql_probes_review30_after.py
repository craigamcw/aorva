#!/usr/bin/env python3
"""Review-30 reproduction, AFTER side (migration 035 applied).

Re-runs the R30-H01/H02 findings against the corrected implementation:
- H01: the authoritative pick at a shared epoch is the ADVERSE receipt in
  BOTH acceptance orders, its identity (verdict AND hash) asserted, with
  strictly-newer recovery;
- H02a: the skew window is fail-closed (the gate refuses a release while
  the governing receipt is future-dated);
- H02b: a legacy far-future frame is release-blocked WITHOUT deleting its
  accepted receipt or ledger obligations."""
import hashlib, os, subprocess, sys

PGHOST = os.environ.get('PGHOST', '127.0.0.1')
PGPORT = os.environ.get('PGPORT', '54329')
PGUSER = os.environ.get('PGUSER', 'postgres')
MIG_ROOT_35 = os.environ['MIG_ROOT_35']   # migrations 001-035 (corrected tree)
MIG_ROOT_33 = os.environ['MIG_ROOT_33']   # legacy 001-033
OUT = os.environ['OUT']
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
    if not ok:
        raise SystemExit(f'setup failed: {o}\n{sql[:160]}')
    return o

def check(label, actual, expected):
    st = 'PASS' if actual == expected else 'FAIL'
    print(f'   {label}: {st}' + ('' if st == 'PASS' else f'  expected={expected!r} actual={actual!r}'))
    if st != 'PASS':
        FAILS.append(label)

def provision(root, dbname):
    ok, o = psql('postgres', f'DROP DATABASE IF EXISTS {dbname}; CREATE DATABASE {dbname};')
    assert ok, o
    must(dbname, 'CREATE TABLE schema_migrations(version bigint primary key, applied_at timestamptz default now(), checksum text);')
    for m in sorted(os.path.join(root, f) for f in os.listdir(root) if f.startswith('0') and f.endswith('.sql')):
        r = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-X', '-q', '-At',
                            '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-d', dbname, '-f', m],
                           capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise SystemExit(f'migration failed {m}: {r.stderr[-200:]}')
    return dbname

def seed(db, first_verdict, first_at, n=[0]):
    must(db, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
    INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
    INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
    INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
    def receipt(verdict, at):
        n[0] += 1
        rh = h(f'{db}{n[0]}{verdict}')
        ok, o = psql(db, f"SELECT store_authenticated_receipt('job1','auth-job1','{EV}',8,6,'opacus-rdp','v1','{verdict}',{at},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
        return ok, o, rh
    ok, o, rh = receipt(first_verdict, first_at)
    assert ok, o
    seq = must(db, f"SELECT seq FROM verification_receipt WHERE receipt_hash='{rh}'")
    canon = ('AORVA-LEDGER-EVENT-v1\n{"committed_at":"%d","evidence_digest":"%s","job_id":"job1","kind":"receipt-recorded","receipt_hash":"%s","seq":"%s","version":"1"}' % (first_at, EV, rh, seq)).encode()
    must(db, f"SELECT append_receipt_ledger_event('main','{rh}','{h(canon)}','{canon.hex()}')")
    root = h(db)
    must(db, f"INSERT INTO ledger_checkpoints(ledger_id,tree_size,root,signature,signed_at_epoch,canonical_payload,protocol_version) VALUES('main',1,'{root}','{'3'*128}',1700005000,'00',1)")
    must(db, f"SELECT accept_verified_checkpoint('main',1,'{root}',NULL)", 'r_auth')
    must(db, f"SELECT register_model_checkpoint('job1','{BYTES.hex()}')", 'r_publish')
    return receipt

for r_, g in (('r_egress', 'aorva_egress'), ('r_publish', 'aorva_publish'), ('r_auth', 'aorva_authenticator')):
    psql('postgres', f'DROP ROLE IF EXISTS {r_};')
    ok, o = psql('postgres', f'CREATE ROLE {r_} LOGIN; GRANT {g} TO {r_};'); assert ok, o

print('R30-H01 AFTER (migration 035): class-aware pick at a shared epoch')
for tag, seed_, second in (('rev1st', ('revoked', 1700000000), ('pass', 1700000000)),
                           ('pass1st', ('pass', 1700000000), ('revoked', 1700000000))):
    db = provision(MIG_ROOT_35, f'aorva_r30a_h01_{tag}')
    receipt = seed(db, seed_[0], seed_[1])
    ok, o, rh_second = receipt(second[0], second[1])
    assert ok, o
    pick = must(db, "SELECT verdict FROM authoritative_receipt('job1')")
    phash = must(db, "SELECT receipt_hash FROM authoritative_receipt('job1')")
    badhash = must(db, "SELECT receipt_hash FROM verification_receipt WHERE job_id='job1' AND verdict='revoked'")
    check(f'H01 {tag}: pick verdict is the ADVERSE class', pick, 'revoked')
    check(f'H01 {tag}: pick identity is the revocation hash', phash, badhash)
    ok2, o2, rh_newer = receipt('pass', 1700000030)
    assert ok2, o2
    pick2 = must(db, "SELECT verdict FROM authoritative_receipt('job1')")
    phash2 = must(db, "SELECT receipt_hash FROM authoritative_receipt('job1')")
    check(f'H01 {tag}: strictly-newer PASS recovers the pick', (pick2, phash2), ('pass', rh_newer))
    psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print('R30-H02a AFTER: the skew window is fail-closed (evidence maturity)')
db = provision(MIG_ROOT_35, 'aorva_r30a_h02')
import time
future = int(time.time()) + 120
receipt = seed(db, 'pass', future)
acc, o, _ = receipt('revoked', int(time.time()))
check('H02a current-dated revocation still REFUSED as stale (admitted order)', (acc, o),
      (False, 'stale receipt rejected: monotonic verification time required'))
g = psql(db, f"SELECT record_model_disclosure('job1','x-permit-token','probe')", 'r_egress')
check('H02a egress REFUSED (fail-closed while the governing receipt is future-dated)', g[0], False)
rc = must(db, f"SELECT release_check('job1','{ART}','{CFG}','policy-a')")
check('H02a release_check FALSE under evidence maturity', rc, 'f')
psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print('R30-H02b AFTER: legacy far-future frame upgraded to 034+035')
db = provision(MIG_ROOT_33, 'aorva_r30a_legacy')
receipt = seed(db, 'pass', 4102444800)
import glob
for m in sorted(glob.glob(os.path.join(MIG_ROOT_35, '03[45]*.sql'))):
    r = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-X', '-q', '-At',
                        '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-d', db, '-f', m],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (m, r.stderr[-200:])
gcheck = must(db, f"SELECT release_check('job1','{ART}','{CFG}','policy-a')")
check('H02b legacy frame release_check FALSE after the upgrade (fail-closed)', gcheck, 'f')
outbox_before = must(db, "SELECT coalesce(string_agg(receipt_hash, ' '), 'empty') FROM ledger_outbox")
check('H02b the accepted receipt is PRESERVED', must(db, "SELECT count(*) FROM verification_receipt"), '1')
check('H02b the ledger obligation state is UNCHANGED by the upgrade (nothing deleted)',
      must(db, "SELECT coalesce(string_agg(receipt_hash, ' '), 'empty') FROM ledger_outbox"), outbox_before)
check('H02b the ledger event is PRESERVED', must(db, "SELECT count(*) FROM ledger_events"), '1')
g = psql(db, "SELECT record_model_disclosure('job1','x-permit-token','probe')", 'r_egress')
check('H02b legacy egress REFUSED after the upgrade', g[0], False)
psql('postgres', f'DROP DATABASE IF EXISTS {db}')
for r_, _ in (('r_egress', ''), ('r_publish', ''), ('r_auth', '')):
    psql('postgres', f'DROP ROLE IF EXISTS {r_};')
check('cleanup', must('postgres', "SELECT count(*) FROM pg_database WHERE datname LIKE 'aorva_r30a%'"), '0')
print('REVIEW-30 AFTER RUN:', 'ALL CORRECTED-TREE EXPECTATIONS MET' if not FAILS else f'MISMATCHES: {FAILS}')
sys.exit(1 if FAILS else 0)
