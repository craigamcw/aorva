#!/usr/bin/env python3
"""Review-32 reproductions (BEFORE side, at d19b55d with migration 035).

R31-H01 seq A: PASS at db_now+3 (within the ceiling) -> adverse at db_now-5
refused stale -> after maturity, release/egress become ELIGIBLE though the
verifier's adverse intent was discarded.
R31-H01 seq B: an already-mature PASS, then a legitimately issued but
older-dated adverse receipt -> stale refusal; with the pass already mature
the refusal is the only obstacle to immediate release.
The adverse receipts here are SQL-boundary shape-valid (the SQL cannot
verify signatures; the Rust-side reproduction in the store suite carries
real signatures)."""
import hashlib, os, subprocess, sys, time

PGHOST, PGPORT, PGUSER = '127.0.0.1', '54329', 'postgres'
MIG_ROOT = '/home/craigamcw/Projects/aorva/storage/migrations'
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
        raise SystemExit(f'setup failed: {o}\n{sql[:150]}')
    return o

def provision(name):
    ok, o = psql('postgres', f'DROP DATABASE IF EXISTS {name}; CREATE DATABASE {name};')
    assert ok, o
    must(name, 'CREATE TABLE schema_migrations(version bigint primary key, applied_at timestamptz default now(), checksum text);')
    for m in sorted(os.path.join(MIG_ROOT, f) for f in os.listdir(MIG_ROOT) if f.startswith('0') and f.endswith('.sql')):
        r = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-X', '-q', '-At',
                            '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-d', name, '-f', m],
                           capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise SystemExit(f'migration failed {m}: {r.stderr[-200:]}')
    return name

def check(label, actual, expected):
    st = 'PASS' if actual == expected else 'FAIL'
    print(f'   {label}: {st}' + ('' if st == 'PASS' else f'  expected={expected!r} actual={actual!r}'))
    if st != 'PASS':
        FAILS.append(label)

def seed(db, first):
    must(db, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
    INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
    INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
    INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
    n = [0]
    def receipt(verdict, at):
        n[0] += 1
        rh = h(f'{db}{n[0]}{verdict}')
        ok, o = psql(db, f"SELECT store_authenticated_receipt('job1','auth-job1','{EV}',8,6,'opacus-rdp','v1','{verdict}',{at},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
        return ok, o, rh
    ok, o, rh = receipt(*first)
    assert ok, o
    return receipt

print('R31-H01 seq A (BEFORE, 035 tree): future pass + stale adverse + maturity')
db = provision('aorva_r32_a')
db_now = int(must(db, "SELECT extract(epoch from clock_timestamp())::bigint"))
receipt = seed(db, ('pass', db_now + 3))
acc, o, _ = receipt('revoked', db_now - 5)
check('A: adverse at now-5 REFUSED stale (exact reason)', (acc, o),
      (False, 'stale receipt rejected: monotonic verification time required'))
time.sleep(5)
rc = must(db, f"SELECT release_check('job1','{ART}','{CFG}','policy-a')")
check('A: the frame becomes release-ELIGIBLE after maturity (the gap, reproduced)', rc, 't')
psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print('R31-H01 seq B (BEFORE): mature pass + older-dated legitimately issued adverse')
db = provision('aorva_r32_b')
db_now = int(must(db, "SELECT extract(epoch from clock_timestamp())::bigint"))
receipt = seed(db, ('pass', db_now - 10))
acc, o, _ = receipt('revoked', db_now - 20)
check('B: the older-dated revocation REFUSED stale', (acc, o),
      (False, 'stale receipt rejected: monotonic verification time required'))
rc = must(db, f"SELECT release_check('job1','{ART}','{CFG}','policy-a')")
check('B: release already ELIGIBLE (the refusal is discarded, reproduced)', rc, 't')
psql('postgres', f'DROP DATABASE IF EXISTS {db}')
print('BEFORE RUN:', 'THE GAP REPRODUCED' if not [f for f in FAILS] else f'MISMATCHES: {FAILS}')
sys.exit(1 if FAILS else 0)
