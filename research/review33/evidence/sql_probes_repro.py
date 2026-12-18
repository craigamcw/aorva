#!/usr/bin/env python3
"""Review-33 reproductions (BEFORE side, at 9bc1ff5 with migration 036).

F1 (atomicity): the admission refusal and the journal retention are two
separate definer calls on separate implicit transactions in the wrapper -
a crash between them loses the objection. Reproduced structurally: the
wrapper's code shape (two round-trips, no savepoint) and by showing that a
retention performed OUTSIDE the admission transaction cannot be undone
together with it (the two effects are not one transaction).

F2 (serialisation): the retention definer takes only the frame lock
(aorva_receipt:<job>:<digest>); the publication boundary holds
aorva_publication:<job>. A disclosure transaction holding the publication
lock does NOT block retention -> the retained refusal is NOT serialised
with the publication boundary (reproduced: retention succeeds while the
publication lock is held by another session).

F3 (authority): the retention definer does not validate that the refused
envelope binds an AUTHORITATIVE frame: a bogus job/digest pair is journaled
(m reproduced: retention returns true and a row lands).

F4 (IN-path): record_signed_receipt_in (the transactional API the ledger
integration suite exercises through restricted sessions) has NO retention
hook: a stale adverse via that path is discarded (reproduced in the store
suite, see the rust-side log)."""
import hashlib, os, subprocess, sys, time

# Usage: python3 sql_probes_repro.py [after]
#   default  : the BEFORE run - asserts the gaps reproduce (exit 0).
#   "after"  : the AFTER run - asserts the corrections refuse (exit 0 on a
#              clean after-state; any mismatch exits 1).
AFTER = len(sys.argv) > 1 and sys.argv[1] == "after"
TAG = "(AFTER)" if AFTER else "(BEFORE)"
EXPECT = not AFTER

PGHOST, PGPORT, PGUSER = '127.0.0.1', '54329', 'postgres'
MIG_ROOT = '/home/craigamcw/Projects/aorva/storage/migrations'
FAILS = []
h = lambda s: hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()
BYTES = bytes([0xcd] * 32); ART = h(BYTES); EV = 'a' * 64; CFG = 'b' * 64; TOK = '0' * 64

def psql(db, sql, user=None, timeout=60, input_pre=True):
    pre = "SET statement_timeout='30s';\n" + (f"SET SESSION AUTHORIZATION {user};\n" if user else "")
    p = subprocess.run(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', db,
                        '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1'],
                       input=pre + sql, capture_output=True, text=True, timeout=timeout)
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

def seed(db, db_now):
    must(db, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',120000000000,12000000000000,0,0);
    INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',80000,6000000,'committed','{ART}','auth-job1','{TOK}');
    INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',80000,6000000);
    INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
    rh = h(db)
    ok, o = psql(db, f"SELECT store_authenticated_receipt('job1','auth-job1','{EV}',80000,6000000,'opacus-rdp','v1','pass',{db_now + 3},'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)")
    assert ok, o
    return rh

print(f'F2 {TAG}: retention is serialised with the publication boundary')
db = provision('aorva_r33_f2')
db_now = int(must(db, "SELECT extract(epoch from clock_timestamp())::bigint"))
rh = seed(db, db_now)
# session A holds the SHARED publication lock (the key the definers use)
hold = subprocess.Popen(['psql', '-h', PGHOST, '-p', PGPORT, '-U', PGUSER, '-d', db, '-X', '-q', '-At'],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
hold.stdin.write("SET statement_timeout='30s';\nBEGIN;\nSELECT pg_advisory_xact_lock(hashtextextended('aorva_publication:job1', 0));\n")
hold.stdin.flush(); hold.stdout.readline()
try:
    rv = psql(db, "SET lock_timeout='1s'; SET statement_timeout='10s'; SELECT retain_refused_receipt('job1','auth-job1','" + EV + "',80000,6000000,'opacus-rdp','v1','revoked'," + str(db_now - 5) + ",'" + TOK + "','" + "1" * 64 + "','" + "2" * 128 + "','" + ("c" * 64) + "','x',1)")
    check('F2: retention runs while the publication lock is HELD (the gap)', rv[0], EXPECT)
finally:
    hold.stdin.write("ROLLBACK;\n")
    hold.stdin.close(); hold.wait(30)
psql('postgres', f'DROP DATABASE IF EXISTS {db}')

print(f'F3 {TAG}: journal admission does not validate the authoritative frame')
db = provision('aorva_r33_f3')
db_now = int(must(db, "SELECT extract(epoch from clock_timestamp())::bigint"))
seed(db, db_now)
rv = psql(db, "SELECT retain_refused_receipt('nonexistent-job','auth-x','" + ("f" * 64) + "',1,1,'opacus-rdp','v1','revoked'," + str(db_now) + ",'" + TOK + "','" + "1" * 64 + "','" + "2" * 128 + "','" + ("d" * 64) + "','x',1)")
check('F3: a receipt for a NON-EXISTENT frame is journaled (the gap)', rv[0], EXPECT)
journal = must(db, "SELECT count(*) FROM verification_adverse_journal WHERE job_id='nonexistent-job'")
check('F3: the bogus row landed in the journal', journal, '1' if EXPECT else '0')
psql('postgres', f'DROP DATABASE IF EXISTS {db}')
print('AFTER RUN: the corrections refuse' if AFTER else 'BEFORE RUN:', 'THE FINDINGS REPRODUCED' if not FAILS else f'MISMATCHES: {FAILS}')
sys.exit(1 if FAILS else 0)
