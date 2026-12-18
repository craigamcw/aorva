#!/usr/bin/env python3
"""Review-30 reproductions against the reviewed tree (6f85ced: migration 034
applied).

R30-H01: authoritative_receipt's row selection loses the verdict class at
the winning epoch (REVOKED@T seq1 then PASS@T seq2 -> PASS).
R30-H02: stale adverse evidence within the accepted skew window (PASS at
now+120, legitimate REVOKED at now, attempted egress) and the legacy
migration-033 upgrade case (far-future PASS remains effective).

Adapted from the review-29 evidence discipline: disposable per-scenario
databases, statement timeouts, exact assertions, checked cleanup."""
import hashlib, os, subprocess, sys, time

PGHOST = os.environ.get('PGHOST', '127.0.0.1')
PGPORT = os.environ.get('PGPORT', '54329')
PGUSER = os.environ.get('PGUSER', 'postgres')
MIG_ROOT_34 = os.environ['MIG_ROOT_34']   # current branch migrations (001-034)
MIG_ROOT_33 = os.environ['MIG_ROOT_33']   # pinned pre-034 migrations (001-033)
OUT = os.environ['OUT']
assert os.path.isdir(MIG_ROOT_34) and os.path.isdir(MIG_ROOT_33)
FAILS = []
h = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()
BYTES = bytes([0xcd] * 32); ART = h(BYTES); EV = 'a' * 64; CFG = 'b' * 64; TOK = '0' * 64

def psql(db, sql, user=None, timeout=60):
    pre = f"SET statement_timeout='30s';\nSET SESSION AUTHORIZATION {user};\n" if user else "SET statement_timeout='30s';\n"
    p = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', db,
                        '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1'],
                       input=pre + sql, capture_output=True, text=True, timeout=timeout)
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
    """Disposable fixture database from a migration set."""
    ok, o = psql('postgres', f"DROP DATABASE IF EXISTS {dbname}; CREATE DATABASE {dbname};")
    assert ok, o
    must(dbname, 'CREATE TABLE schema_migrations(version bigint primary key, applied_at timestamptz default now(), checksum text);')
    for m in sorted(os.path.join(root, f) for f in os.listdir(root) if f.startswith('0') and f.endswith('.sql')):
        r = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-X', '-q', '-At',
                            '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-d', dbname, '-f', m],
                           capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise SystemExit(f"migration failed {m}: {r.stderr[-200:]}")
    return dbname

def fixture(db, first_at=1700000000, first_verdict='pass', with_permit=True):
    must(db, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
    INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
    INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
    INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
    n = [0]
    def receipt(verdict, at, ev=EV, job='job1'):
        n[0] += 1
        rh = h(f"{db}{n[0]}{verdict}")
        ok, o = psql(db, f"SELECT store_authenticated_receipt('{job}','auth-{job}','{ev}',8,6,'opacus-rdp','v1','{verdict}',{at},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
        return ok, o, rh
    ok, o, rh = receipt(first_verdict, first_at); assert ok, o
    seq = must(db, f"SELECT seq FROM verification_receipt WHERE receipt_hash='{rh}'")
    canon = ('AORVA-LEDGER-EVENT-v1\n{"committed_at":"%d","evidence_digest":"%s","job_id":"job1","kind":"receipt-recorded","receipt_hash":"%s","seq":"%s","version":"1"}' % (first_at, EV, rh, seq)).encode()
    must(db, f"SELECT append_receipt_ledger_event('main','{rh}','{h(canon)}','{canon.hex()}')")
    root = h(db)
    must(db, f"INSERT INTO ledger_checkpoints(ledger_id,tree_size,root,signature,signed_at_epoch,canonical_payload,protocol_version) VALUES('main',1,'{root}','{'3'*128}',1700005000,'00',1)")
    must(db, f"SELECT accept_verified_checkpoint('main',1,'{root}',NULL)", 'r_auth')
    if not with_permit:
        # permit-less seeding: the PICK test does not need the publication
        # state (and at 034 the equal-timestamp pick itself is under test
        # precisely because the gate cannot be trusted to mirror it)
        return None, receipt
    must(db, f"SELECT register_model_checkpoint('job1','{BYTES.hex()}')", 'r_publish')
    p = must(db, f"SELECT request_model_publication('job1','{ART}')", 'r_publish')
    return p, receipt

for r, g in (('r_egress', 'aorva_egress'), ('r_publish', 'aorva_publish'), ('r_auth', 'aorva_authenticator')):
    psql('postgres', f'DROP ROLE IF EXISTS {r};')
    ok, o = psql('postgres', f'CREATE ROLE {r} LOGIN; GRANT {g} TO {r};'); assert ok, o

T = 1700000000
print('R30-H01: equal-timestamp adverse precedence in authoritative_receipt')
# Two acceptance orders at the SAME timestamp T; the reviewer's exact
# counterexample is rev1st: REVOKED accepted at seq 1, then PASS at seq 2.
for tag, seed, second in (('rev1st', ('revoked', T), ('pass', T)),
                          ('pass1st', ('pass', T), ('revoked', T))):
    db = provision(MIG_ROOT_34, f'aorva_r30_h01_{tag}')
    p, receipt = fixture(db, first_verdict=seed[0], first_at=seed[1], with_permit=False)
    ok, o, rh_second = receipt(second[0], second[1])
    assert ok, o
    pick = must(db, "SELECT verdict FROM authoritative_receipt('job1')")
    phash = must(db, "SELECT receipt_hash FROM authoritative_receipt('job1')")
    check(f'H01 {tag}: pick verdict is the ADVERSE class', pick, 'revoked')
    check(f'H01 {tag}: pick identity is the revocation hash', phash, rh_second)
    # strictly-newer recovery: pass at T+30 wins by timestamp
    ok, o, rh_p30 = receipt('pass', T + 30)
    assert ok, o
    pick2 = must(db, "SELECT verdict FROM authoritative_receipt('job1')")
    phash2 = must(db, "SELECT receipt_hash FROM authoritative_receipt('job1')")
    check(f'H01 {tag}: strictly-newer PASS recovers the pick', (pick2, phash2), ('pass', rh_p30))
    psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print('R30-H02a: PASS at now+120, legitimate REVOKED at now, attempted egress')
db = provision(MIG_ROOT_34, 'aorva_r30_h02')
future = int(time.time()) + 120
p, receipt = fixture(db, first_verdict='pass', first_at=future)
acc, o, _ = receipt('revoked', int(time.time()))
check('H02a same-time (now) revocation REFUSED as stale (reproduced at 034)', (acc, o), (False, 'stale receipt rejected: monotonic verification time required'))
g = psql(db, f"SELECT record_model_disclosure('job1','{p}','probe')", 'r_egress')
check('H02a egress ALLOWED while the stale-adverse window stands (reproduced at 034)', g[0], True)
psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print('R30-H02b: legacy migration-033 database with a far-future PASS, upgraded')
db = provision(MIG_ROOT_33, 'aorva_r30_legacy')
p, receipt = fixture(db, first_verdict='pass', first_at=4102444800)
# upgrade: apply the newer migrations (034, and 035 when present) on top
import glob
m034 = [m for m in sorted(glob.glob(os.path.join(MIG_ROOT_34, '034*.sql')))]
for m in m034:
    r = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-X', '-q', '-At',
                        '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-d', db, '-f', m],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-200:]
g = psql(db, f"SELECT record_model_disclosure('job1','{p}','probe')", 'r_egress')
check('H02b legacy far-future PASS still authorises egress after the upgrade (reproduced)', g[0], True)
gcheck = must(db, "SELECT release_check('job1','" + ART + "','" + CFG + "','policy-a')")
check('H02b legacy release_check still TRUE (reproduced)', gcheck, 't')
psql('postgres', f'DROP DATABASE IF EXISTS {db}')
for r_, _ in (('r_egress', ''), ('r_publish', ''), ('r_auth', '')):
    psql('postgres', f'DROP ROLE IF EXISTS {r_};')
check('probe cleanup', must('postgres', "SELECT count(*) FROM pg_database WHERE datname LIKE 'aorva_r30%'"), '0')
print('REPRODUCTION RUN:', 'ALL FINDINGS REPRODUCED' if not FAILS else f'MISMATCHES: {FAILS}')
sys.exit(1 if FAILS else 0)
