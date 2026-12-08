#!/usr/bin/env python3
"""S11 (reviewer sql_probes2.py) reproduced BEFORE-side against the pinned
historical implementation, with the adaptation set: a disposable per-run
database, statement timeouts, exact assertions (permit issue counts, the
exact constraint definition) and checked cleanup."""
import hashlib, os, subprocess

PGHOST = os.environ.get("AORVA_PROBE_PGHOST", "127.0.0.1")
PGPORT = os.environ.get("AORVA_PROBE_PGPORT", "54329")
PGUSER = os.environ.get("AORVA_PROBE_PGUSER", "postgres")
DB = os.environ.get("AORVA_PROBE_DB", "aorva_r29before")
NAME = 'aorva_r29_s11'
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
    assert ok, o
    return o

def check(label, actual, expected):
    st = 'PASS' if actual == expected else 'FAIL'
    print(f"   {label}: {st}" + ('' if st == 'PASS' else f'  expected={expected!r} actual={actual!r}'))
    if st == 'FAIL':
        FAILS.append(label)

for r, g in (('r_egress', 'aorva_egress'), ('r_publish', 'aorva_publish'), ('r_auth', 'aorva_authenticator')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
    ok, o = psql('postgres', f"CREATE ROLE {r} LOGIN; GRANT {g} TO {r};"); assert ok, o
psql('postgres', f"DROP DATABASE IF EXISTS {NAME}")
ok, o = psql('postgres', f"CREATE DATABASE {NAME} TEMPLATE {DB}"); assert ok, o

must(NAME, f"""INSERT INTO privacy_domain(id,policy,cap_e,cap_d,spent_e,spent_d) VALUES('population-v1','policy-a',1000,1000,8,6);
INSERT INTO workload(id,domain_id,config_digest,policy,e,d,state,artifact_digest,auth_id,token_digest) VALUES('job1','population-v1','{CFG}','policy-a',8,6,'committed','{ART}','auth-job1','{TOK}');
INSERT INTO accounting_event(job_id,event,evidence_digest,reported_e,reported_d) VALUES('job1','committed','{EV}',8,6);
INSERT INTO ledger_designation(id,ledger_id) VALUES(1,'main') ON CONFLICT(id) DO UPDATE SET ledger_id='main';""")
n = [1]; rh = h('s11')
ok, o = psql(NAME, f"SELECT store_authenticated_receipt('job1','auth-job1','{EV}',8,6,'opacus-rdp','v1','pass',1700000000,'{TOK}','{'1'*64}','{'2'*128}','{rh}','x',1)"); assert ok, o
seq = must(NAME, f"SELECT seq FROM verification_receipt WHERE receipt_hash='{rh}'")
canon = ('AORVA-LEDGER-EVENT-v1\n{"committed_at":"%d","evidence_digest":"%s","job_id":"job1","kind":"receipt-recorded","receipt_hash":"%s","seq":"%s","version":"1"}' % (1700000000, EV, rh, seq)).encode()
must(NAME, f"SELECT append_receipt_ledger_event('main','{rh}','{h(canon)}','{canon.hex()}')")
root = h(NAME)
must(NAME, f"INSERT INTO ledger_checkpoints(ledger_id,tree_size,root,signature,signed_at_epoch,canonical_payload,protocol_version) VALUES('main',1,'{root}','{'3'*128}',1700005000,'00',1)")
must(NAME, f"SELECT accept_verified_checkpoint('main',1,'{root}',NULL)", 'r_auth')
must(NAME, f"SELECT register_model_checkpoint('job1','{BYTES.hex()}')", 'r_publish')
p = must(NAME, f"SELECT request_model_publication('job1','{ART}')", 'r_publish')

print("S11 two permits for the same job and artifact, after one disclosure (BEFORE)")
a = psql(NAME, f"SELECT record_model_disclosure('job1','{p}','probe')", 'r_egress')
check('first disclosure allowed', a[0], True)
for i in (2, 3):
    ok, p2 = psql(NAME, f"SELECT request_model_publication('job1','{ART}')", 'r_publish')
    print(f"   permit {i} issued={ok} {'' if ok else p2}")
    if ok:
        r2 = psql(NAME, f"SELECT record_model_disclosure('job1','{p2}','probe')", 'r_egress')
        check(f'disclosure {i} allowed (repeat publication, the finding)', r2[0], True)
check('permits=3 disclosures=3', must(NAME, "SELECT 'permits='||(SELECT count(*) FROM publication_permits)||' disclosures='||(SELECT count(*) FROM publication_disclosure)"), 'permits=3 disclosures=3')
check('permit table has only the token primary key', must(NAME, "SELECT string_agg(pg_get_constraintdef(oid),' | ') FROM pg_constraint WHERE conrelid='publication_permits'::regclass AND contype IN ('p','u')"), 'PRIMARY KEY (permit_token)')
psql('postgres', f"DROP DATABASE IF EXISTS {NAME}")
for r, _ in (('r_egress', ''), ('r_publish', ''), ('r_auth', '')):
    psql('postgres', f"DROP ROLE IF EXISTS {r};")
check('scenario database dropped', must('postgres', f"SELECT count(*) FROM pg_database WHERE datname='{NAME}'"), '0')
print("S11 BEFORE:", 'ALL EXPECTED OUTCOMES OBSERVED' if not FAILS else f'MISMATCHES: {FAILS}')
