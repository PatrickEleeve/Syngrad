import threading
import pytest
from flchain_fl.compute_remote import RemoteTaskQueue,RemoteAPI,RemoteClient,RemoteTransportError,execution_identity,validate_task
from flchain_fl.compute.control import Conflict
from flchain_fl.compute_api import serve_mtls
from flchain_fl.compute_cluster_pki import create_cluster_pki

H='0x'+'ab'*32
D='sha256:'+'ab'*32

def task():
    return dict(version=1,job_id='job',unit_id='unit',coordinator_epoch=3,attempt=1,generation=7,reservation_id=H,lease_until=200,spec_hash=D,quote_hash=H,image_digest=D,input_manifest_hash=D,workload={'id':'cpu-batch-v1','version':1,'digest':D,'params':{'seed':7},'manifest_hash':D},resources={'architecture':'amd64','cpus':1,'ram_mib':64,'gpu_count':0,'gpu_memory_mib':0,'gpu_model':'','device_uuids':[]},input_artifacts=[],output_capability={},finalized={'block_hash':H,'height':2**40})

def result():
    return dict(status='COMPLETED',output_manifest_hash=D,evidence_hash=D,receipt=None,provider_signature=None,detail='')

@pytest.fixture
def queue(tmp_path):
    now=[100];fence=[True]
    queue=RemoteTaskQueue(tmp_path/'queue.db',clock=lambda:now[0],fence_check=lambda _:fence[0])
    yield queue,now,fence,tmp_path/'queue.db'
    queue.close()


def test_durable_claim_identity_idempotency_and_atomic_result_outbox(queue):
    q,now,fence,path=queue
    execution=q.publish(task(),'worker-a')
    assert q.publish(task(),'worker-a')==execution
    assert q.lease('other','no-task') is None
    lease=q.lease('worker-a','claim-1');identity=execution_identity(lease['task'])
    assert q.lease('worker-a','claim-1')==lease
    assert q.lease('worker-a','claim-2') is None
    assert q.heartbeat('worker-a',lease['lease_id'],identity)['expires_at']==200
    with pytest.raises(PermissionError):q.submit_result('other',lease['lease_id'],identity,result(),'r')
    with pytest.raises(PermissionError):q.submit_result('worker-a',lease['lease_id'],{**identity,'attempt':2},result(),'r')
    ack=q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')
    assert ack['verification']=='pending' and ack['payment_authorized'] is False
    other=RemoteTaskQueue(path,clock=lambda:now[0],fence_check=lambda _:True)
    assert other.submit_result('worker-a',lease['lease_id'],identity,result(),'r')==ack
    assert other.result(execution)==result()
    assert len(other.pending_events())==1
    other.acknowledge_event(execution);assert q.pending_events()==[]
    with pytest.raises(Conflict):other.submit_result('worker-a',lease['lease_id'],identity,{**result(),'detail':'changed'},'r')
    with pytest.raises(Conflict):other.submit_result('worker-a',lease['lease_id'],identity,{**result(),'detail':'changed'},'new-r')
    other.close()


def test_fencing_expiry_cancel_and_no_silent_reassignment(queue):
    q,now,fence,path=queue
    execution=q.publish(task(),'worker-a');lease=q.lease('worker-a','claim');identity=execution_identity(task())
    fence[0]=False
    with pytest.raises(PermissionError):q.heartbeat('worker-a',lease['lease_id'],identity)
    with pytest.raises(PermissionError):q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')
    fence[0]=True;now[0]=200
    with pytest.raises(PermissionError):q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')
    assert q.lease('worker-b','new-claim') is None
    now[0]=100;q.cancel(execution)
    with pytest.raises(PermissionError):q.heartbeat('worker-a',lease['lease_id'],identity)
    assert q.result(execution) is None
    with pytest.raises(Conflict):q.publish({**task(),'workload':{**task()['workload'],'params':{'seed':8}}},'worker-a')


@pytest.mark.parametrize('mutate',[
 lambda t:t.update(version=True),lambda t:t.update(extra='unknown'),lambda t:t.update(generation=True),lambda t:t.update(lease_until=-1),lambda t:t['resources'].update(gpu_count=1),lambda t:t['resources'].update(cpus=1.0),lambda t:t['workload'].update(params={'bad':float('nan')}),lambda t:t['workload'].update(manifest_hash='unbound'),lambda t:t.update(input_artifacts=[{'artifact_url':'https://x'}])])
def test_strict_task_validation(mutate):
    t=task();mutate(t)
    with pytest.raises((ValueError,TypeError)):validate_task(t)


def test_actual_https_pull_heartbeat_result_replay_and_identity_pinning(queue,tmp_path):
    q,now,fence,path=queue
    pki=tmp_path/'pki';manifest=create_cluster_pki(pki,server_hosts=['localhost'],workers=['worker-a','worker-b'])
    workers={x['certificate_sha256']:x['worker_id'] for x in manifest['workers']}
    grants=[]
    def grant(assignment,output_manifest):
        grants.append((assignment,output_manifest));return {'artifact_url':'https://localhost:9000','token':'scoped'}
    input_grants=[]
    def grant_input(assignment,artifact_id):
        if artifact_id!=D: raise PermissionError('not reachable from funded index')
        input_grants.append((assignment,artifact_id))
        return {'artifact_url':'https://localhost:9000','token':'scoped-input'}
    api=RemoteAPI(q,workers=workers,grant_output=grant,grant_input=grant_input)
    server=serve_mtls(api,host='127.0.0.1',port=0,cert_file=pki/'coordinator/cert.pem',key_file=pki/'coordinator/key.pem',ca_file=pki/'coordinator/ca.pem')
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def client(worker):
        root=pki/'workers'/worker
        return RemoteClient(f'https://localhost:{server.server_port}',cert_file=root/'cert.pem',key_file=root/'key.pem',ca_file=root/'ca.pem')
    try:
        a,b=client('worker-a'),client('worker-b')
        execution=q.publish(task(),'worker-a')
        lease=a.lease('claim');assert lease==a.lease('claim')
        identity=execution_identity(lease['task'])
        assert a.heartbeat(lease['lease_id'],identity)['expires_at']==200
        with pytest.raises(RemoteTransportError) as error:b.heartbeat(lease['lease_id'],identity)
        assert error.value.status==403
        chunk_capability=a.input_grant(lease['lease_id'],identity,D,'chunk-grant-1')
        assert a.input_grant(lease['lease_id'],identity,D,'chunk-grant-1')==chunk_capability
        assert len(input_grants)==1 and input_grants[0][0]['worker_tls_sha256'] in workers
        with pytest.raises(RemoteTransportError) as error:a.input_grant(lease['lease_id'],identity,'sha256:'+'ff'*32,'forbidden-chunk')
        assert error.value.status==403
        # Checkpoint index proposals alone may exceed the ordinary 100KiB
        # envelope. The callback remains responsible for funded-index policy.
        large={'checkpoint':{'shards':[{'number':n,'digest':D} for n in range(24000)]}}
        assert len(__import__('json').dumps(large))>1048576
        from flchain_fl.compute_remote import canonical
        with pytest.raises(ValueError): canonical(large)
        large_cap=a.output_grant(lease['lease_id'],identity,large,'large-checkpoint-grant')
        assert a.output_grant(lease['lease_id'],identity,large,'large-checkpoint-grant')==large_cap
        assert len(grants)==1
        grants.clear()
        capability=a.output_grant(lease['lease_id'],identity,{'hash':D},'grant-1')
        assert a.output_grant(lease['lease_id'],identity,{'hash':D},'grant-1')==capability
        assert len(grants)==1 and grants[0][0]['worker_id']=='worker-a'
        assert grants[0][0]['worker_tls_sha256'] in workers
        ack=a.submit_result(lease['lease_id'],identity,result(),'result-1')
        assert a.submit_result(lease['lease_id'],identity,result(),'result-1')==ack
        assert q.result(execution)==result() and ack['verification']=='pending'
        with pytest.raises(RemoteTransportError) as error:a.submit_result(lease['lease_id'],identity,{**result(),'detail':'changed'},'result-1')
        assert error.value.status==409
        # Real wire round-trip of funded model parameters with finite floats.
        from flchain_fl.compute_workloads import builtin_registry,WorkloadManifest
        from flchain_fl.compute_artifacts import ArtifactManifest,digest
        registry=builtin_registry('registry.local/compute@sha256:'+'ab'*32)
        descriptor=registry.resolve('byte-lm-train-v1')
        params={'workload':'byte-lm-train-v1','device':'cpu','dataset':{'name':'text.txt','sha256':'ab'*32},'model':{'context':8,'width':16,'heads':2,'layers':1,'seed':7},'training':{'steps':1,'batch_size':1,'learning_rate':0.01,'max_grad_norm':1.0}}
        descriptor.validate_params(params)
        manifest=WorkloadManifest({'id':descriptor.workload_id,'version':descriptor.version,'digest':descriptor.digest,'params':params},{'text.txt':{'manifest_hash':'ab'*32,'sha256':'ab'*32}})
        raw=manifest.canonical_bytes()
        artifact=ArtifactManifest(digest(raw),len(raw),(digest(raw),),1048576,'workload',D,'sha256:'+digest(raw),'tenant',('worker-a',),200,7)
        lm=task();lm['unit_id']='lm-unit';lm['workload']={**manifest.workload,'manifest_hash':'sha256:'+artifact.manifest_hash};lm['input_manifest_hash']=lm['workload']['manifest_hash']
        q.publish(lm,'worker-a')
        dispatched=a.lease('lm-float-claim')['task']
        assert dispatched==lm
        assert type(dispatched['workload']['params']['training']['learning_rate']) is float
        assert dispatched['workload']['params']['training']['learning_rate']==0.01
        assert dispatched['workload']['params']['training']['max_grad_norm']==1.0
    finally:
        server.shutdown();server.server_close();thread.join(3)


def test_result_transaction_rolls_back_if_outbox_commit_fails(queue):
    q,now,fence,path=queue
    execution=q.publish(task(),'worker-a');lease=q.lease('worker-a','claim');identity=execution_identity(task())
    q.db.execute('INSERT INTO remote_outbox VALUES(?,?,?,0)',(execution,execution,'{}'))
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')
    assert q.result(execution) is None
    assert q.db.execute("SELECT COUNT(*) FROM remote_requests WHERE route='result'").fetchone()[0]==0
    q.db.execute('DELETE FROM remote_outbox')
    ack=q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')
    now[0]=300
    assert q.submit_result('worker-a',lease['lease_id'],identity,result(),'r')==ack
    with pytest.raises(PermissionError):q.lease('worker-a','claim')


def test_result_cannot_include_preacceptance_signature(queue):
    from flchain_fl.compute_remote import validate_result
    with pytest.raises(ValueError,match='cannot sign'):
        validate_result({**result(),'receipt':{},'provider_signature':'0x'+'00'*64})


def test_api_rejects_unpinned_identity_and_oversized_or_wrong_version(queue):
    q,*_=queue;api=RemoteAPI(q,workers={'ab'*32:'worker-a'})
    assert api.handle('POST','/v1/remote/lease',{'authorization':'ab'*32},{'version':1,'request_id':'claim'})[0]==401
    assert api.handle('POST','/v1/remote/lease',{'tls-peer-sha256':'ab'*32},{'version':True,'request_id':'claim'})[0]==400
    assert api.handle('POST','/v1/remote/lease',{'tls-peer-sha256':'ab'*32},{'version':1,'request_id':'claim','extra':'x'*100001})[0]==400


def test_actual_mtls_truncated_success_is_transport_failure(tmp_path):
    import http.client
    import http.server
    import ssl

    pki = tmp_path / 'truncated-pki'
    create_cluster_pki(pki, server_hosts=['localhost'], workers=['worker-a'])

    class Truncated(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            self.send_response(200)
            self.send_header('Content-Length', '100')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(b'{')
            self.wfile.flush()
            self.close_connection = True

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(('127.0.0.1', 0), Truncated)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pki / 'coordinator/cert.pem', pki / 'coordinator/key.pem')
    context.load_verify_locations(pki / 'coordinator/ca.pem')
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    root = pki / 'workers/worker-a'
    client = RemoteClient(f'https://localhost:{server.server_port}',
                          cert_file=root / 'cert.pem', key_file=root / 'key.pem',
                          ca_file=root / 'ca.pem')
    try:
        with pytest.raises(http.client.IncompleteRead) as error:
            client.lease('same-durable-request')
        assert error.value.expected == 99
        assert error.value.partial == b''
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_cached_grant_replay_rejected_after_lease_revoked_or_expired(queue):
    q, now, fence, _ = queue
    execution = q.publish(task(), 'worker-a')
    lease = q.lease('worker-a', 'claim')
    identity = execution_identity(task())
    api = RemoteAPI(
        q,
        workers={'ab' * 32: 'worker-a'},
        grant_input=lambda a, aid: {'token': 'in-secret', 'artifact_id': aid},
        grant_output=lambda a, m: {'token': 'out-secret', 'manifest': m},
    )
    headers = {'tls-peer-sha256': 'ab' * 32}
    in_body = {
        'version': 1,
        'lease_id': lease['lease_id'],
        'identity': identity,
        'artifact_id': D,
        'request_id': 'in-req-1',
    }
    out_body = {
        'version': 1,
        'lease_id': lease['lease_id'],
        'identity': identity,
        'manifest': {'hash': D},
        'request_id': 'out-req-1',
    }
    assert api.handle('POST', '/v1/remote/input-grant', headers, in_body)[0] == 200
    assert api.handle('POST', '/v1/remote/input-grant', headers, in_body)[0] == 200
    assert api.handle('POST', '/v1/remote/output-grant', headers, out_body)[0] == 200
    assert api.handle('POST', '/v1/remote/output-grant', headers, out_body)[0] == 200
    # Once lease expires or is cancelled, cached bearer token replays must fail.
    now[0] = 200
    assert api.handle('POST', '/v1/remote/input-grant', headers, in_body)[0] == 403
    assert api.handle('POST', '/v1/remote/output-grant', headers, out_body)[0] == 403
    now[0] = 100
    q.cancel(execution)
    assert api.handle('POST', '/v1/remote/input-grant', headers, in_body)[0] == 403
    assert api.handle('POST', '/v1/remote/output-grant', headers, out_body)[0] == 403
