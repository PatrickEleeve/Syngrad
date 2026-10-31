#!/usr/bin/env python3
"""Real localhost mTLS/artifact/Docker worker smoke; CHAIN AUTH IS A FIXTURE.

Never connects to a user device, submits chain transactions or claims a reward.
Requires an already installed digest-pinned image containing compute_workloads.
The socket is deliberately closed after a committed result to test restart
recovery. Both HTTPS services and the actual OCI workload run on this host.
"""
from __future__ import annotations
import argparse
import base64
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import tempfile
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'fl'))


def run_smoke(*,image:str,root:Path):
    from flchain_fl.compute import JobSpec,LogicalTask,ResourceProfile,FinalizedAuthorization
    from flchain_fl.compute_artifacts import LocalArtifactStore,ArtifactManifest,digest
    from flchain_fl.compute_artifact_transport import GrantAuthority,HTTPSArtifactClient,make_artifact_server,manifest_from_dict
    from flchain_fl.compute_chain import AuthorizationBinding
    from flchain_fl.compute_cluster_pki import create_cluster_pki
    from flchain_fl.compute_executor import DockerCapabilities,DockerOCIBackend
    from flchain_fl.compute_remote import RemoteTaskQueue,RemoteAPI,RemoteClient,canonical
    from flchain_fl.compute_remote_worker import RemoteWorker,WorkerAuthorization,artifact_scope
    from flchain_fl.compute_workloads import builtin_registry,WorkloadManifest,verify_builtin_output
    root=Path(root).resolve();root.mkdir(parents=True,exist_ok=False,mode=0o700)
    report={'version':1,'status':'RUNNING','image':image,'chain_authorization':'MOCKED_LOCAL_FIXTURE_NOT_CHAIN_ACCEPTANCE','topology':'same host; actual HTTPS mTLS services and Docker OCI','chain_transactions':0,'payment_authorized':False,'limitations':['no real chain authorization or settlement','same host; no cross-host performance or GPU acceptance','worker and coordinator queue objects reopened in the same Python process; no OS-process crash injected']}
    report_path=root/'result.json'
    def save():report_path.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    save();servers=[];threads=[];queue=None;worker=None;store=None;backend=None
    try:
        registry=builtin_registry(image,architecture='amd64');descriptor=registry.resolve('cpu-batch-v1')
        image_digest=image.split('@',1)[1]
        capabilities=DockerCapabilities.probe(admitted_provider=True);capabilities.require_supported()
        report['docker_capabilities']=asdict(capabilities)
        pki=root/'pki';identities=create_cluster_pki(pki,server_hosts=['localhost'],workers=['worker-a'])
        fingerprint=identities['workers'][0]['certificate_sha256'];worker_id='worker-a';tenant='remote-smoke'
        def server_context():
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(pki/'coordinator/cert.pem',pki/'coordinator/key.pem');context.load_verify_locations(pki/'coordinator/ca.pem');context.verify_mode=ssl.CERT_REQUIRED
            return context
        def client_context():
            context=ssl.create_default_context(cafile=str(pki/'workers/worker-a/ca.pem'))
            context.load_cert_chain(pki/'workers/worker-a/cert.pem',pki/'workers/worker-a/key.pem');return context
        def start(server):
            servers.append(server);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();threads.append(thread)
        authority=GrantAuthority(secrets.token_bytes(32))
        artifact_root=root/'artifacts'
        artifact_server=make_artifact_server(('127.0.0.1',0),artifact_root,authority,server_context());start(artifact_server)
        artifact_url=f'https://localhost:{artifact_server.server_port}'
        store=LocalArtifactStore(artifact_root)
        now=int(time.time());deadline=now+300;retain_until=deadline+3600
        values=[3,-2,99,14,0,7];source=json.dumps(values,separators=(',',':')).encode()
        common=dict(tenant=tenant,readers=(worker_id,'verifier'),obligations=('remote-smoke',),retain_until=retain_until,safety_period=7,environment_digest=image_digest)
        dataset=store.publish(source,**common)
        params={'workload':'cpu-batch-v1','dataset':{'name':'numbers.json','sha256':digest(source)},'device':'cpu'}
        workload=WorkloadManifest({'id':'cpu-batch-v1','version':descriptor.version,'digest':descriptor.digest,'params':params},{'numbers.json':{'manifest_hash':dataset.manifest_hash,'sha256':dataset.content_sha256}})
        workload_artifact=store.publish(workload.canonical_bytes(),format='application/vnd.flchain.workload+json',**common)
        job_id='0x'+digest(('job-'+uuid.uuid4().hex).encode());unit_id='unit';chain_unit='0x'+digest(b'remote-smoke-unit');quote_hash='0x'+digest(b'fixture-quote-not-chain-authorization')
        spec=JobSpec(job_id,tenant,(LogicalTask(unit_id),),'fixture-cpu-full-reexecution',image_digest,('sha256:'+workload_artifact.manifest_hash,),'builtin-result-v1',ResourceProfile(1,128),('fixture-island',),'identified-local-fixture',1,'drain','bounded')
        binding=AuthorizationBinding(spec,unit_id,chain_unit,1,quote_hash,'0x'+workload_artifact.manifest_hash,'fixture-island','0x'+digest(b'island'),deadline)
        fixture_auth=FinalizedAuthorization(binding.reservation_id,1,worker_id,'fixture-island',quote_hash,1,deadline,'0x'+digest(b'fixture-finalized-head'),now,True,job_id,unit_id,spec.spec_hash,1000,900)
        task=dict(version=1,job_id=job_id,unit_id=unit_id,coordinator_epoch=1,attempt=1,generation=1,reservation_id=binding.reservation_id,lease_until=deadline,spec_hash=spec.spec_hash,quote_hash=quote_hash,image_digest=image_digest,input_manifest_hash='sha256:'+workload_artifact.manifest_hash,workload={**workload.workload,'manifest_hash':'sha256:'+workload_artifact.manifest_hash},resources={'architecture':'amd64','cpus':1,'ram_mib':128,'gpu_count':0,'gpu_memory_mib':0,'gpu_model':'','device_uuids':[]},input_artifacts=[],output_capability={'artifact_url':artifact_url,'readers':sorted([worker_id,'verifier']),'retain_until':retain_until,'safety_period':7,'format':'application/vnd.flchain.output-bundle+json','max_bytes':8*1024*1024},finalized={'block_hash':fixture_auth.finalized_block_hash,'height':fixture_auth.finalized_head})
        scope=artifact_scope(task,tenant=tenant,principal=worker_id,tls_sha256=fingerprint)
        for manifest in (dataset,workload_artifact):
            token=authority.issue(scope,'download',manifest,expires_at=deadline,max_bytes=manifest.size,obligations=('remote-smoke',))
            task['input_artifacts'].append({'artifact_url':artifact_url,'token':token,'manifest':asdict(manifest),'scope':asdict(scope)})
        # The fixture checker is deliberately explicit: this smoke cannot prove
        # actual finalized chain rights or control-plane leader election.
        expected_identity={k:task[k] for k in ('job_id','unit_id','coordinator_epoch','attempt','generation','reservation_id')}
        fence=lambda identity:identity==expected_identity and time.time()<deadline
        queue_path=root/'remote-tasks.sqlite';queue=RemoteTaskQueue(queue_path,clock=time.time,fence_check=fence)
        execution_id=queue.publish(task,worker_id)
        grants=[]
        def output_grant(envelope,proposed):
            if envelope['task']!=json.loads(canonical(task)) or envelope['worker_tls_sha256']!=fingerprint:raise PermissionError('unexpected fixture identity')
            policy=task['output_capability'];candidate=manifest_from_dict(proposed)
            authoritative=ArtifactManifest(candidate.content_sha256,candidate.size,candidate.chunks,1024*1024,policy['format'],image_digest,'sha256:'+candidate.content_sha256,tenant,tuple(policy['readers']),retain_until,7)
            if candidate!=authoritative or candidate.size>policy['max_bytes']:raise PermissionError('output policy cannot be changed by worker')
            expected_scope=artifact_scope(envelope['task'],tenant=tenant,principal=worker_id,tls_sha256=fingerprint)
            token=authority.issue(expected_scope,'upload',authoritative,expires_at=min(envelope['expires_at'],deadline),max_bytes=policy['max_bytes'],obligations=('remote-smoke',))
            grants.append(authoritative.manifest_hash)
            return {'artifact_url':artifact_url,'token':token,'manifest':asdict(authoritative),'scope':asdict(expected_scope)}
        api=RemoteAPI(queue,workers={fingerprint:worker_id},grant_output=output_grant)
        from flchain_fl.compute_api import serve_mtls
        connections={};fault={'dropped':False}
        class DropResultReply:
            def handle(self,*args,**kwargs):
                response=api.handle(*args,**kwargs)
                if args[1]=='/v1/remote/result' and response[0]==200 and not fault['dropped']:
                    fault['dropped']=True
                    connections['socket'].shutdown(socket.SHUT_RDWR)
                return response
        remote=serve_mtls(DropResultReply(),host='127.0.0.1',port=0,cert_file=pki/'coordinator/cert.pem',key_file=pki/'coordinator/key.pem',ca_file=pki/'coordinator/ca.pem')
        original_get=remote.get_request
        def get_request():
            sock,address=original_get();connections['socket']=sock;return sock,address
        remote.get_request=get_request;remote.handle_error=lambda *_:None
        start(remote);coordinator_url=f'https://localhost:{remote.server_port}'
        worker_root=root/'worker';worker_root.mkdir(mode=0o700)
        runs=[]
        def docker_runner(command,**kwargs):
            if command and command[0]=='docker' and 'run' in command:
                runs.append(list(command))
                # Private bounded diagnostics for this known fixture workload.
                # Production backend defaults still discard application logs.
                with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as error:
                    kwargs['stdout'],kwargs['stderr']=output,error
                    observed=subprocess.run(command,**kwargs)
                    report['docker_returncode']=observed.returncode
                    for name,source in (('docker_stdout',output),('docker_stderr',error)):
                        source.seek(max(0,source.tell()-4096));report[name]=source.read(4096).decode(errors='replace')
                    return observed
            return subprocess.run(command,**kwargs)
        backend=DockerOCIBackend(capabilities,workspace_root=worker_root,runner=docker_runner)
        actual_run=backend.run
        def observed_run(*args,**kwargs):
            observed=actual_run(*args,**kwargs);report['oci_execution']=asdict(observed);return observed
        backend.run=observed_run
        def transport():return RemoteClient(coordinator_url,cert_file=pki/'workers/worker-a/cert.pem',key_file=pki/'workers/worker-a/key.pem',ca_file=pki/'workers/worker-a/ca.pem')
        def new_worker():return RemoteWorker(transport=transport(),authorizer=lambda _:WorkerAuthorization(fixture_auth,binding),registry=registry,backend=backend,workspace_root=worker_root,principal=worker_id,tls_sha256=fingerprint,artifact_clients={artifact_url:HTTPSArtifactClient(artifact_url,client_context())},worker_id=worker_id,clock=time.time,heartbeat_seconds=.1)
        worker=new_worker();worker.run_once()
        row=worker.db.execute('SELECT state,result,last_error FROM assignments WHERE execution_id=?',(execution_id,)).fetchone()
        if row is None:raise AssertionError('worker did not durably accept assignment')
        report['first_worker_state']=row['state'];report['first_error']=row['last_error']
        delivered=queue.result(execution_id)
        if not delivered or delivered['status']!='COMPLETED':raise AssertionError('real OCI worker did not complete: '+str(dict(row)))
        if not fault['dropped'] or row['state']!='uploaded':raise AssertionError('result socket failure did not preserve durable uploaded state')
        worker.close();worker=None
        queue.close();queue=RemoteTaskQueue(queue_path,clock=time.time,fence_check=fence);api.queue=queue
        worker=new_worker();worker.run_once()
        restored=worker.db.execute('SELECT state,result FROM assignments WHERE execution_id=?',(execution_id,)).fetchone()
        if restored['state']!='acknowledged' or len(runs)!=1 or len(queue.pending_events())!=1:raise AssertionError('restart replay duplicated work or failed acknowledgement')
        output_id=delivered['output_manifest_hash'].removeprefix('sha256:')
        raw=store.read(output_id,tenant=tenant,principal='verifier');bundle=json.loads(raw)
        verify_inputs=root/'verify-inputs';verify_outputs=root/'verify-outputs';verify_inputs.mkdir();verify_outputs.mkdir()
        (verify_inputs/'numbers.json').write_bytes(source)
        for name,obj in bundle['files'].items():
            if name not in ('result.json','execution.json'):raise AssertionError('unexpected CPU fixture output file')
            content=base64.b64decode(obj['data_base64'],validate=True)
            if digest(content)!=obj['sha256']:raise AssertionError('output bundle content hash mismatch')
            (verify_outputs/name).write_bytes(content)
        verification=verify_builtin_output(params,verify_inputs,verify_outputs)
        if verification['status']!='PASS':raise AssertionError('independent bounded fixture reexecution failed')
        actual=json.loads((verify_outputs/'result.json').read_text())
        report.update(status='PASS',execution_id=execution_id,workload_manifest_hash=workload_artifact.manifest_hash,output_manifest_hash=output_id,container_runs=len(runs),result_reply_dropped=fault['dropped'],worker_reopened=True,coordinator_queue_reopened=True,final_worker_state=restored['state'],transport_result_digest='sha256:'+hashlib.sha256(canonical(delivered).encode()).hexdigest(),independent_fixture_verification=verification,output=actual,output_grants=len(grants),outbox_events=len(queue.pending_events()))
        return report
    except Exception as exc:
        report.update(status='FAIL',error=type(exc).__name__+': '+str(exc));raise
    finally:
        if worker is not None:worker.close()
        for server in servers:server.shutdown();server.server_close()
        for thread in threads:thread.join(5)
        if queue is not None:queue.close()
        if store is not None:store.db.close()
        if backend is not None:backend.journal.close()
        save()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True,help='Already installed reviewed image@sha256:digest (never pulled)')
    parser.add_argument('--root',type=Path,required=True,help='New private directory for this smoke report and journals')
    args=parser.parse_args();report=run_smoke(image=args.image,root=args.root)
    print(json.dumps({'status':report['status'],'report':str(args.root/'result.json'),'container_runs':report['container_runs']},sort_keys=True))


if __name__=='__main__':main()
