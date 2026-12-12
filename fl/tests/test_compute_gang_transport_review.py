"""Independent transport regressions; chain/placement authorizers are fixtures."""
from dataclasses import replace
import json
from pathlib import Path
import time
import pytest

from flchain_fl.compute_gang_transport import GangHTTPSClient,GangRankTask
from test_compute_gang_transport import cluster as cluster


def captured_task(c):
    transport=c['transport']
    transport.bind_session('2'*32,1,c['policy'],c['config'])
    class Capture:
        def post(self,route,body):
            self.task=GangRankTask.parse(json.loads(json.dumps(body['task'])))
            return {'version':2,'task_id':self.task.task_id,'runtime':'native-development','state':'intent','exit_code':None,'stopped':False,'verification':'UNVERIFIED'}
    capture=Capture();node=c['policy'].node_ids[0]
    transport.clients[node]=capture
    transport.start(node,[],{},Path('not-sent'))
    return capture.task


def test_review_accepted_quote_input_cannot_escape_funded_jobspec(cluster):
    c=cluster;task=captured_task(c);approval=c['approval']
    # Keep every job/spec/authorization hash consistent while changing only
    # whether the accepted input appears in the funded immutable JobSpec.
    spec=replace(approval.binding.spec,inputs=('sha256:'+'1'*64,))
    forged=replace(approval,binding=replace(approval.binding,spec=spec),authorization=replace(approval.authorization,job_spec_hash=spec.spec_hash))
    changed=replace(task,spec_hash=spec.spec_hash)
    with pytest.raises(PermissionError,match='JobSpec inputs'):
        forged.validate(changed,int(time.time()))


def test_review_actual_https_rejects_unpinned_controller_and_wrong_server_pin(cluster,tmp_path):
    c=cluster;server=c['servers'][0][0];pki=tmp_path/'pki-0'
    approved_client=c['transport'].clients[c['policy'].node_ids[0]]
    intruder=GangHTTPSClient(f'https://127.0.0.1:{server.server_port}',cert_file=pki/'workers/intruder/cert.pem',key_file=pki/'workers/intruder/key.pem',ca_file=pki/'ca.pem',server_sha256=approved_client.server_sha256,allowed_cidrs=('127.0.0.0/8',))
    with pytest.raises(PermissionError):
        intruder.post('/v2/gang/status',{'version':2,'task_id':'sha256:'+'1'*64})
    wrong=GangHTTPSClient(f'https://127.0.0.1:{server.server_port}',cert_file=pki/'workers/controller/cert.pem',key_file=pki/'workers/controller/key.pem',ca_file=pki/'ca.pem',server_sha256='0'*64,allowed_cidrs=('127.0.0.0/8',))
    with pytest.raises(PermissionError,match='certificate binding'):
        wrong.post('/v2/gang/status',{'version':2,'task_id':'sha256:'+'1'*64})
    assert all(api.db.execute('SELECT COUNT(*) FROM ranks').fetchone()[0]==0 for api in c['apis'])


def test_review_configuration_pins_finalized_runtime_during_best_head_upgrade(monkeypatch):
    substrate=pytest.importorskip('flchain_fl._substrate')
    from flchain_fl import compute_gang_transport as gang
    from flchain_fl.chain_client import SubstrateRPCClient
    seen=[];version=SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
    class RPC:
        def init_runtime(self):pass
        def get_block_hash(self,height):assert height==0;return '0x'+'a'*64
        def get_chain_finalised_head(self):return '0xfinalized'
        def rpc_request(self,name,params):
            assert name=='state_getRuntimeVersion';seen.append(params)
            return {'result':{'specVersion':version if params==['0xfinalized'] else version+1}}
    monkeypatch.setattr(substrate,'SubstrateInterface',lambda **_:RPC())
    class ReachedFundedPolicy(Exception):pass
    def stop_after_version(_):raise ReachedFundedPolicy
    monkeypatch.setattr(gang.IslandTrainingPolicy,'parse',staticmethod(stop_after_version))
    with pytest.raises(ReachedFundedPolicy):
        gang._configured_common({'version':2,'rpc_url':'fixture','expected_genesis_hash':'0x'+'a'*64,'expected_spec_version':version,'policy':{}})
    assert seen==[['0xfinalized']]


def test_review_response_wire_version_must_be_exact_integer():
    from flchain_fl.compute_gang_transport import _status_response
    task='sha256:'+'1'*64
    base={'version':2,'task_id':task,'state':'running','exit_code':None,'stopped':False,'verification':'UNVERIFIED','runtime':'oci'}
    assert _status_response(base,task)==base
    with pytest.raises((ValueError,PermissionError)):
        _status_response({**base,'version':2.0},task)
