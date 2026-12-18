from dataclasses import asdict
from io import BytesIO
import json
import pytest
from flchain_fl.compute import SQLiteControlPlane
from flchain_fl.compute_api import ComputeAPI,Principal,Quote,IdempotencyJournal,namespaced_id,chain_unit_id
from flchain_fl.compute_chain import Submission
from flchain_fl.compute_protocol import ComputeReceipt,reservation_id
from test_compute_control import spec
from test_compute_protocol import vector

class Settlement:
    def is_customer(self,ledger): return True
    def __init__(self): self.calls=[]
    def snapshot(self,job,units=()):
        return {'finalized':True,'block_hash':'0xfinal','ledger':{'available':3}}
    def create_job(self,*args):
        self.calls.append(('create',args)); return Submission('0xfunding')
    def reserve(self,*args):
        self.calls.append(('reserve',args)); return Submission('0xoffer')
    def cancel(self,*args):
        self.calls.append(('cancel',args)); return Submission('0xcancel')
    def submit_receipt(self,*args):
        self.calls.append(('receipt',args)); return Submission('0xreceipt')

@pytest.fixture
def setup(tmp_path):
    control=SQLiteControlPlane(tmp_path/'control.db',clock=lambda:100,authorization_reader=lambda _:None)
    journal=IdempotencyJournal(tmp_path/'api.db'); chain=Settlement()
    principals={'a':Principal('tenant','alice',frozenset({'compute:read','compute:write'})),'b':Principal('other','bob',frozenset({'compute:read','compute:write'})),'reader':Principal('tenant','reader',frozenset({'compute:read'}))}
    api=ComputeAPI(control=control,authenticate=lambda h:principals.get(h.get('authorization')),settlement_for=lambda _:chain,quote_reader=lambda tenant,key:Quote(tenant,'job','unit',{'generation':1,'quote_hash':'0x'+'12'*32,'price':10,'input_manifest_hash':'0x'+'34'*32}),journal=journal)
    yield api,control,chain,journal,tmp_path
    control.close(); journal.close()

def submit(api,tenant='tenant',token='a',request='create'):
    return api.handle('POST','/v1/jobs',{'authorization':token},{'spec':asdict(spec(tenant_id=tenant)),'client_request_id':request})

def test_jobs_idempotent_namespaces_and_authorization(setup):
    api,control,chain,*_=setup
    a=submit(api); assert a[0]==202
    assert submit(api)==a
    assert submit(api,'other','b')[0]==202
    assert len(control.db.execute('SELECT * FROM jobs').fetchall())==2
    assert a[1]['chain_job_id'] != namespaced_id('other','job','job')
    assert api.handle('GET','/v1/jobs/job',{})[0]==401
    assert submit(api,token='reader')[0]==403
    assert submit(api,'other','a')[0]==403
    assert api.handle('GET','/v1/jobs/missing',{'authorization':'b'})[0]==404
    changed={'spec':asdict(spec(budget_raw=11)),'client_request_id':'create'}
    assert api.handle('POST','/v1/jobs',{'authorization':'a'},changed)[0]==409

def test_finality_observation_separate_from_execution_and_cancel(setup):
    api,control,chain,*_=setup; submit(api)
    status,result=api.handle('GET','/v1/jobs/job',{'authorization':'a'})
    assert status==200 and result['settlement']['finalized'] is True
    assert result['units'][0]['verification']=='pending'
    body={'client_request_id':'cancel'}
    status,result=api.handle('POST','/v1/jobs/job/cancel',{'authorization':'a'},body)
    assert status==200 and result['state']=='draining'
    assert result['submission']['finalized'] is False
    assert result['refundable_raw']==3
    assert api.handle('POST','/v1/jobs/job/cancel',{'authorization':'a'},body)[1]==result
    assert len(chain.calls)==2

def test_quote_trusted_version_and_pending_status(setup):
    api,control,chain,*_=setup; submit(api)
    body={'job_id':'job','quote_id':'stored-v3','client_request_id':'q'}
    status,result=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)
    assert status==202 and result['provider_acceptance_required'] is True
    assert result['submission']['finalized'] is False
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[1]==result
    assert len(chain.calls)==2
    assert chain.calls[1][1][0]==namespaced_id('tenant','job','job')
    api.quote_reader=lambda *_:Quote('other','job','unit',{})
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},{**body,'client_request_id':'q2'})[0]==409

def signed_body():
    data=vector()['receipt']; data['usage_counter']=0; data['generation']=1; data['job_id']=namespaced_id('tenant','job','job'); data['unit_id']=namespaced_id('tenant','unit','unit')
    data['reservation_id']='0x'+reservation_id(data['job_id'],data['unit_id'],data['generation']).hex()
    return {'job_id':'job','receipt':data,'provider_signature':'0x'+'11'*64}

def register_receipt(api,body):
    r=body['receipt']
    api.journal.register_contract(Quote('tenant','job','unit',{'generation':r['generation'],'quote_hash':r['quote_hash']}),'manual-receipt')


def test_receipt_stable_retries_and_tenant_isolation(setup):
    api,control,chain,*_=setup; submit(api); body=signed_body(); register_receipt(api,body)
    status,result=api.handle('POST','/v1/receipts',{'authorization':'a'},body)
    assert status==202 and result['receipt_id']==ComputeReceipt.from_dict(body['receipt']).receipt_id
    assert api.handle('POST','/v1/receipts',{'authorization':'a'},body)[1]==result
    assert len(chain.calls)==2
    submit(api,'other','b')
    assert api.handle('POST','/v1/receipts',{'authorization':'b'},body)[0]==403

def test_ambiguous_submission_blocks_rebroadcast_after_restart(setup):
    api,control,chain,journal,path=setup; submit(api); calls=[]
    def lost(*args): calls.append(args); raise TimeoutError('lost response')
    chain.reserve=lost; body={'job_id':'job','quote_id':'v1','client_request_id':'retry'}
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==503
    other=IdempotencyJournal(path/'api.db'); api.journal=other
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==409
    assert len(calls)==1
    other.close()

def test_wsgi_json_transport_and_limits(setup):
    api,*_=setup; payload=json.dumps({'spec':asdict(spec()),'client_request_id':'create'}).encode()
    env={'REQUEST_METHOD':'POST','PATH_INFO':'/v1/jobs','HTTP_AUTHORIZATION':'a','CONTENT_LENGTH':str(len(payload)),'wsgi.input':BytesIO(payload)}
    status=[]; result=api(env,lambda s,h:status.append(s))
    assert status==['202 Accepted'] and json.loads(b''.join(result))['job_id']=='job'
    env['CONTENT_LENGTH']='1048577'; api(env,lambda s,h:status.append(s))
    assert status[-1]=='400 Bad Request'


def test_real_https_requires_client_certificate_and_discards_forged_headers(tmp_path):
    import datetime,hashlib,http.client,ssl,threading
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    from flchain_fl.compute_api import serve_mtls
    now=datetime.datetime.now(datetime.timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'testCA')])
    ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(1).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False).sign(ca_key,hashes.SHA256())
    ca_path=tmp_path/'ca.pem'; ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    def cert(name,serial,usage):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])).issuer_name(ca_name).public_key(key.public_key()).serial_number(serial).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False).add_extension(x509.ExtendedKeyUsage([usage]),critical=False).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False).sign(ca_key,hashes.SHA256())
        cert_path=tmp_path/(name+'.pem'); key_path=tmp_path/(name+'.key')
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM)); key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return cert_path,key_path,cert
    sc,sk,_=cert('server',2,ExtendedKeyUsageOID.SERVER_AUTH); cc,ck,client=cert('client',3,ExtendedKeyUsageOID.CLIENT_AUTH)
    expected=hashlib.sha256(client.public_bytes(serialization.Encoding.DER)).hexdigest()
    seen=[]
    class API:
        def authorize_peer(self,fingerprint):
            return fingerprint==expected
        def handle(self,method,path,headers,body):
            seen.append(headers); return 200,{'ok':True}
    try:
        server=serve_mtls(API(),host='127.0.0.1',port=0,cert_file=sc,key_file=sk,ca_file=ca_path)
    except PermissionError:
        pytest.skip('sandbox blocks loopback sockets; run HTTPS test outside that restriction')
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        context=ssl.create_default_context(cafile=str(ca_path));context.load_cert_chain(cc,ck)
        connection=http.client.HTTPSConnection('localhost',server.server_port,context=context,timeout=3)
        connection.request('GET','/v1/jobs/job',headers={'tls-peer-sha256':'forged','X-Tenant':'victim'})
        response=connection.getresponse(); assert response.status==200;response.read();connection.close()
        assert seen==[{'tls-peer-sha256':expected}]
        unauth=http.client.HTTPSConnection('localhost',server.server_port,context=ssl.create_default_context(cafile=str(ca_path)),timeout=3)
        with pytest.raises((ssl.SSLError,ConnectionError)):
            unauth.request('GET','/v1/jobs/job'); unauth.getresponse()
        unauth.close(); assert len(seen)==1
    finally:
        server.shutdown();server.server_close();thread.join(3)


def test_configured_startup_builds_actual_ports_and_pins_identity(tmp_path,monkeypatch):
    substrateinterface=pytest.importorskip('flchain_fl._substrate')
    from flchain_fl.chain_client import SubstrateRPCClient
    from flchain_fl.compute_api import configured_api
    from flchain_fl.compute_chain import FinalizedAuthorizationReader
    genesis='0x'+'01'*32
    class RPC:
        def get_block_hash(self,number): assert number==0; return genesis
        def get_chain_finalised_head(self): return '0xfinal'
        def get_block_runtime_version(self,block): return {'specVersion':SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION}
    monkeypatch.setattr(substrateinterface,'SubstrateInterface',lambda **_:RPC())
    key=tmp_path/'key';key.write_text('//Alice');key.chmod(0o600)
    quotes=tmp_path/'quotes.json';quotes.write_text('[]')
    config={'rpc_url':'ws://test','genesis_hash':genesis,'quotes_file':str(quotes),'state_db':str(tmp_path/'control'),'journal_db':str(tmp_path/'journal'),'identities':[{'certificate_sha256':'ab'*32,'tenant_id':'tenant','subject':'alice','permissions':['compute:read'],'key_uri_file':str(key)}]}
    api=configured_api(config)
    try:
        assert api.authenticate({'authorization':'ab'*32}) is None
        principal=api.authenticate({'tls-peer-sha256':'ab'*32})
        assert principal.tenant_id=='tenant'
        assert api.settlement_for(principal).signer.public_key==substrateinterface.Keypair.create_from_uri('//Alice').public_key
        assert isinstance(api.control.authorization_reader,FinalizedAuthorizationReader)
    finally: api.control.close();api.journal.close()
    key.chmod(0o644)
    with pytest.raises(ValueError,match='owner-only'): configured_api(config)
    key.chmod(0o600)
    linked=tmp_path/'link';linked.symlink_to(key);config['identities'][0]['key_uri_file']=str(linked)
    with pytest.raises(OSError): configured_api(config)


def test_quote_metadata_retained_immutably_across_restart(tmp_path):
    from flchain_fl.compute.control import Conflict
    path=tmp_path/'journal'
    journal=IdempotencyJournal(path)
    quote={'tenant_id':'tenant','quote_id':'hash','terms':{'price':10},'submit_until':200}
    journal.retain_quote(quote);journal.retain_quote(quote);journal.close()
    journal=IdempotencyJournal(path)
    assert journal.retained_quotes()==[quote]
    with pytest.raises(Conflict): journal.retain_quote({**quote,'submit_until':300})
    journal.close()


def test_lost_success_reconciles_exact_finalized_create_without_rebroadcast(setup):
    api,control,chain,journal,path=setup
    captured=[]
    def committed(job,spec_hash,budget):
        captured.append((job,spec_hash,budget))
        raise TimeoutError('response lost after chain committed')
    chain.create_job=committed
    assert submit(api)[0]==503
    job,spec_hash,budget=captured[0]
    chain.snapshot=lambda *args:{'finalized':True,'block_hash':'0xfinal','ledger':{'customer':'caller','spec_hash':spec_hash,'deposited':budget}}
    other=IdempotencyJournal(path/'api.db');api.journal=other
    status,result=submit(api)
    assert status==202 and result['finalized'] is True
    assert result['funding_submission']['reconciled'] is True
    assert len(captured)==1
    original=other.request_for_reconciliation('tenant','/v1/jobs','create')
    assert original['spec']['budget_raw']==10
    original['spec']['budget_raw']=11
    assert api.handle('POST','/v1/jobs',{'authorization':'a'},original)[0]==409
    other.close()


def test_lost_receipt_and_cancel_success_reconcile_from_exact_finalized_state(setup):
    api,control,chain,journal,path=setup;submit(api)
    receipt_body=signed_body();register_receipt(api,receipt_body);receipt=ComputeReceipt.from_dict(receipt_body['receipt'])
    calls=[]
    def lost(*args): calls.append(args); raise TimeoutError('lost committed result')
    chain.submit_receipt=lost
    assert api.handle('POST','/v1/receipts',{'authorization':'a'},receipt_body)[0]==503
    unit='0x'+receipt.unit_id.hex()
    chain.snapshot=lambda *args:{'finalized':False,'block_hash':'0xhead','ledger':{'available':3},'units':{unit:{'receipt_hash':receipt.receipt_id}}}
    assert api.handle('POST','/v1/receipts',{'authorization':'a'},receipt_body)[0]==409
    chain.snapshot=lambda *args:{'finalized':True,'block_hash':'0xfinal','ledger':{'available':3},'units':{unit:{'receipt_hash':receipt.receipt_id}}}
    status,result=api.handle('POST','/v1/receipts',{'authorization':'a'},receipt_body)
    assert status==202 and result['submission']['finalized'] is True
    assert len(calls)==1
    chain.cancel=lost
    body={'client_request_id':'cancel-lost'}
    assert api.handle('POST','/v1/jobs/job/cancel',{'authorization':'a'},body)[0]==503
    chain.snapshot=lambda *args:{'finalized':True,'block_hash':'0xfinal','ledger':{'available':3,'cancelled':True}}
    status,result=api.handle('POST','/v1/jobs/job/cancel',{'authorization':'a'},body)
    assert status==200 and result['submission']['reconciled'] is True
    assert len(calls)==2


def test_lost_quote_adoption_reconciles_only_exact_terms(setup):
    api,control,chain,journal,path=setup;submit(api)
    terms=vector()['quote_example']['terms']
    api.quote_reader=lambda tenant,key:Quote(tenant,'job','unit',terms)
    calls=[]
    def lost(*args): calls.append(args); raise TimeoutError('lost committed reserve')
    chain.reserve=lost;body={'job_id':'job','quote_id':terms['quote_hash'],'client_request_id':'quote-lost'}
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==503
    unit=chain_unit_id('tenant','job','unit',terms['generation'])
    observed={'finalized':True,'block_hash':'0xfinal','ledger':{'available':0},'units':{unit:{'state':'Reserved','terms':{**terms,'price':terms['price']+1}}}}
    chain.snapshot=lambda *args:observed
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==409
    observed['units'][unit]['terms']=terms
    status,result=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)
    assert status==202 and result['submission']['reconciled'] is True
    assert result['provider_acceptance_required'] is False
    assert len(calls)==1


def test_fixed_output_blocks_new_generation_before_reserve_but_cached_history_is_exact(setup):
    api,control,chain,*_=setup;submit(api)
    first={'job_id':'job','quote_id':'q1','client_request_id':'first'}
    original=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},first)
    assert original[0]==202
    control.db.execute('UPDATE units SET output=?',('sha256:'+'ab'*32,))
    api.quote_reader=lambda *_:Quote('tenant','job','unit',{'generation':2,'quote_hash':'0x'+'34'*32,'price':10,'input_manifest_hash':'0x'+'34'*32})
    before=len(chain.calls)
    later=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},{'job_id':'job','quote_id':'q2','client_request_id':'second'})
    assert later[0]==409 and 'fixed-price output' in later[1]['error']
    assert len(chain.calls)==before
    assert len(api.journal.contracts('tenant','job'))==1
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},first)==original
    assert len(chain.calls)==before


def test_admission_outbox_survives_delivery_failure_and_cached_replay(setup):
    api,control,chain,journal,_=setup
    submit(api)
    received=[]
    def unavailable(event_id,payload):
        received.append(event_id)
        raise ConnectionError('control unavailable after chain send')
    control.receive_admission=unavailable
    body={'job_id':'job','quote_id':'q','client_request_id':'accept'}
    original=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)
    assert original[0]==202
    pending=journal.pending_admissions()
    assert len(pending)==1 and pending[0]['payload']['generation']==1
    assert pending[0]['payload']['island_id'] is None
    count=len(chain.calls)
    control.receive_admission=lambda event_id,payload:received.append(event_id)
    api.quote_reader=lambda *_:(_ for _ in ()).throw(AssertionError('mutable reader consulted'))
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)==original
    assert len(chain.calls)==count and journal.pending_admissions()==[]
    assert received==[pending[0]['event_id']]*2


def test_completed_pre_outbox_request_backfill_uses_retained_quote(setup):
    api,control,chain,journal,_=setup
    submit(api)
    body={'job_id':'job','quote_id':'q','client_request_id':'accept'}
    original=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)
    row=journal.db.execute('SELECT event_id,payload FROM api_admissions').fetchone()
    event={'event_id':row[0],'payload':json.loads(row[1])}
    journal.db.execute('DELETE FROM api_admissions')
    received=[]
    control.receive_admission=lambda event_id,payload:received.append((event_id,payload))
    api.quote_reader=lambda *_:(_ for _ in ()).throw(AssertionError('mutable reader consulted'))
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)==original
    assert received==[(event['event_id'],event['payload'])]
    assert journal.pending_admissions()==[]


def test_admission_delivery_is_bounded_fair_and_failure_isolated(setup):
    api,control,_,journal,_=setup
    for n in range(130):
        journal.db.execute('INSERT INTO api_admissions(event_id,payload,ready) VALUES(?,?,1)',(str(n),json.dumps({'n':n})))
    seen=[]
    def receive(event_id,payload):
        seen.append(payload['n'])
        if payload['n']<128:raise ValueError('quarantined old event')
    control.receive_admission=receive
    api.flush_admissions()
    assert seen==list(range(128))
    api.flush_admissions()
    assert seen[128:130]==[128,129]
    assert len(journal.pending_admissions())==128


def test_admission_registration_failure_rolls_back_contract_request_and_event(setup):
    api,control,chain,journal,_=setup
    submit(api)
    journal.db.execute("CREATE TRIGGER fail_admission BEFORE INSERT ON api_admissions BEGIN SELECT RAISE(ABORT,'injected commit failure'); END")
    body={'job_id':'job','quote_id':'q','client_request_id':'accept'}
    before=len(chain.calls)
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==503
    assert len(chain.calls)==before
    assert journal.contracts('tenant','job')==[]
    assert journal.db.execute("SELECT COUNT(*) FROM api_requests WHERE route='/v1/quotes/accept'").fetchone()[0]==0
    assert journal.db.execute('SELECT COUNT(*) FROM api_admissions').fetchone()[0]==0
    assert journal.retained_quotes()==[]
    journal.db.execute('DROP TRIGGER fail_admission')
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==202
    assert len(chain.calls)==before+1


def test_legacy_pending_accept_without_registry_never_broadcasts(setup):
    api,control,chain,journal,_=setup
    submit(api)
    body={'job_id':'job','quote_id':'q','client_request_id':'legacy-pending'}
    payload=json.dumps(body,sort_keys=True,separators=(',',':'))
    import hashlib
    journal.db.execute('INSERT INTO api_requests VALUES(?,?,?,?,NULL,?)',('tenant','/v1/quotes/accept','legacy-pending',hashlib.sha256(payload.encode()).hexdigest(),payload))
    before=len(chain.calls)
    assert api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)[0]==409
    assert len(chain.calls)==before


@pytest.mark.parametrize("same_payload",[False,True])
def test_registration_rechecks_global_payload_and_releases_only_owned_claim(setup,same_payload):
    api,control,chain,journal,_=setup
    submit(api)
    body={'job_id':'job','quote_id':'q','client_request_id':'global'}
    original_job=api._job
    lookups=[]
    winner={'chain_unit_id':'existing-winner'}
    import hashlib
    fingerprint=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest() if same_payload else 'another-fingerprint'
    def interleaved_job(*args):
        result=original_job(*args)
        lookups.append(True)
        if len(lookups)==2:
            journal.db.execute('INSERT INTO api_requests VALUES(?,?,?,?,?,?)',('tenant','/v1/quotes/accept','global',fingerprint,json.dumps(winner),'{}'))
        return result
    api._job=interleaved_job
    before=len(chain.calls)
    response=api.handle('POST','/v1/quotes/accept',{'authorization':'a'},body)
    assert response[0]==(202 if same_payload else 409)
    if same_payload:assert response[1]==winner
    assert len(chain.calls)==before
    assert journal.contracts('tenant','job')==[]
    assert journal.db.execute('SELECT phase FROM api_admission_claims').fetchone()==('rejected',)
    assert json.loads(journal.db.execute("SELECT response FROM api_requests WHERE key='global'").fetchone()[0])==winner
