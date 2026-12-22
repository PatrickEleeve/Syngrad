"""Versioned private mTLS worker pull transport and durable fenced delivery.

A transport result is execution evidence, never verification PASS or payment
permission. The coordinator must independently validate artifacts, workload
manifest, finalized authorization and receipt. Expired attempts are never
silently reassigned or extended: a new coordinator-issued attempt is required.
"""
from contextlib import contextmanager
import hashlib
import http.client
import json
import math
import re
import sqlite3
import ssl
import threading
import uuid
from urllib.parse import urlsplit

from .compute.control import Conflict
from .compute_api import serve_mtls

MAX_MESSAGE = 100_000
MAX_CHECKPOINT_PROPOSAL = 8 * 1024 * 1024 + 16 * 1024
IDENTITY_FIELDS = {'job_id','unit_id','coordinator_epoch','attempt','generation','reservation_id'}
TASK_FIELDS = IDENTITY_FIELDS | {'version','lease_until','spec_hash','quote_hash','image_digest','input_manifest_hash','workload','resources','input_artifacts','output_capability','finalized'}
RESULT_FIELDS = {'status','output_manifest_hash','evidence_hash','receipt','provider_signature','detail'}


def _integer(value,name,minimum=0,bits=64):
    if type(value) is not int or not minimum<=value<2**bits:
        raise ValueError(f'{name} must be bounded integer')


def _text(value,name,limit=256):
    if not isinstance(value,str) or not value or len(value.encode())>limit or any(ord(c)<32 for c in value):
        raise ValueError(f'invalid {name}')


def _digest(value,name,hex_only=False):
    pattern=r'0x[0-9a-f]{64}' if hex_only else r'sha256:[0-9a-f]{64}'
    if not isinstance(value,str) or re.fullmatch(pattern,value) is None:
        raise ValueError(f'invalid {name}')


def _json(value,depth=0,collection_limit=256):
    if depth>12: raise ValueError('JSON nesting limit')
    if value is None or type(value) is bool: return
    if type(value) is float:
        if not math.isfinite(value): raise ValueError('JSON float must be finite')
        return
    if type(value) is int:
        if not -(2**127)<=value<2**128: raise ValueError('JSON integer limit')
        return
    if isinstance(value,str):
        if len(value.encode())>32768: raise ValueError('JSON string limit')
        return
    if type(value) in (list,tuple):
        if len(value)>collection_limit: raise ValueError('JSON list limit')
        for item in value: _json(item,depth+1,collection_limit)
        return
    if type(value) is dict:
        if len(value)>collection_limit or any(not isinstance(k,str) or len(k)>256 for k in value): raise ValueError('JSON object limit')
        for item in value.values(): _json(item,depth+1,collection_limit)
        return
    raise ValueError('unsupported JSON value')


def canonical(value,*,max_bytes=MAX_MESSAGE):
    if max_bytes not in (MAX_MESSAGE,MAX_CHECKPOINT_PROPOSAL): raise ValueError('unsupported message bound')
    _json(value,collection_limit=65536 if max_bytes==MAX_CHECKPOINT_PROPOSAL else 256)
    result=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    if len(result.encode())>max_bytes: raise ValueError('message limit')
    return result


def execution_identity(task):
    return {key:task[key] for key in sorted(IDENTITY_FIELDS)}


def validate_identity(identity):
    if type(identity) is not dict or set(identity)!=IDENTITY_FIELDS: raise ValueError('invalid execution identity fields')
    for name in ('job_id','unit_id'): _text(identity[name],name)
    for name in ('coordinator_epoch','attempt'): _integer(identity[name],name,1)
    _integer(identity['generation'],'generation',0,32)
    _digest(identity['reservation_id'],'reservation_id',True)
    return identity


def validate_task(task):
    if type(task) is not dict or set(task)!=TASK_FIELDS: raise ValueError('invalid task fields')
    if type(task['version']) is not int or task['version']!=1: raise ValueError('unsupported wire version')
    validate_identity(execution_identity(task)); _integer(task['lease_until'],'lease_until',1,63)
    for name in ('spec_hash','image_digest','input_manifest_hash'): _digest(task[name],name)
    _digest(task['quote_hash'],'quote_hash',True)
    workload=task['workload']
    if type(workload) is not dict or set(workload)!={'id','version','digest','params','manifest_hash'}: raise ValueError('invalid workload fields')
    _text(workload['id'],'workload id'); _integer(workload['version'],'workload version',1,32)
    _digest(workload['digest'],'workload digest'); _digest(workload['manifest_hash'],'workload manifest')
    if workload['manifest_hash']!=task['input_manifest_hash']: raise ValueError('workload manifest must be the accepted input manifest')
    if type(workload['params']) is not dict: raise ValueError('workload params must be object')
    resources=task['resources']
    if type(resources) is not dict or set(resources)!={'architecture','cpus','ram_mib','gpu_count','gpu_memory_mib','gpu_model','device_uuids'}: raise ValueError('invalid resources fields')
    _text(resources['architecture'],'architecture',32)
    for name in ('cpus','ram_mib'): _integer(resources[name],name,1,32)
    for name in ('gpu_count','gpu_memory_mib'): _integer(resources[name],name,0,32)
    devices=resources['device_uuids']
    if type(devices) is not list or len(devices)!=resources['gpu_count']: raise ValueError('GPU UUIDs must exactly match allocation')
    for device in devices: _text(device,'GPU UUID',128)
    if len(set(devices))!=len(devices): raise ValueError('GPU UUIDs must be distinct')
    if bool(resources['gpu_count'])!=bool(resources['gpu_memory_mib']): raise ValueError('GPU memory allocation required')
    if resources['gpu_count']: _text(resources['gpu_model'],'GPU model',128)
    elif resources['gpu_model']!='': raise ValueError('CPU allocation cannot claim GPU model')
    artifacts=task['input_artifacts']
    if type(artifacts) is not list or len(artifacts)>16: raise ValueError('input artifacts limit')
    for artifact in artifacts:
        if type(artifact) is not dict or set(artifact)!={'artifact_url','token','manifest','scope'}: raise ValueError('invalid artifact fields')
        _text(artifact['artifact_url'],'artifact URL',2048); _text(artifact['token'],'artifact token',16384)
        origin=urlsplit(artifact['artifact_url'])
        if origin.scheme!='https' or not origin.hostname or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ('','/'):
            raise ValueError('artifact URL must be configured HTTPS origin')
        if type(artifact['manifest']) is not dict or type(artifact['scope']) is not dict: raise ValueError('artifact manifest/scope object required')
    if type(task['output_capability']) is not dict: raise ValueError('output capability must be object')
    finalized=task['finalized']
    if type(finalized) is not dict or set(finalized)!={'block_hash','height'}: raise ValueError('invalid finalized reference')
    _digest(finalized['block_hash'],'finalized hash',True); _integer(finalized['height'],'finalized height')
    canonical(task)
    return task


def validate_result(result):
    if type(result) is not dict or set(result)!=RESULT_FIELDS: raise ValueError('invalid result fields')
    if result['status'] not in ('COMPLETED','INFRA_ERROR','CANCELLED'): raise ValueError('unknown execution result')
    if not isinstance(result['detail'],str) or len(result['detail'].encode())>1024: raise ValueError('result detail limit')
    if result['status']=='COMPLETED':
        _digest(result['output_manifest_hash'],'output manifest'); _digest(result['evidence_hash'],'evidence hash')
    elif result['output_manifest_hash'] is not None or result['evidence_hash'] is not None:
        raise ValueError('noncompletion cannot publish accepted output')
    if result['receipt'] is not None or result['provider_signature'] is not None:
        raise ValueError('execution result cannot sign before coordinator output acceptance')
    canonical(result)
    return result


class RemoteTaskQueue:
    def __init__(self,path,*,clock,fence_check):
        self.clock,self.fence_check=clock,fence_check
        self.lock=threading.RLock()
        self.db=sqlite3.connect(path,isolation_level=None,check_same_thread=False,timeout=10)
        self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS remote_tasks(execution_id TEXT PRIMARY KEY,worker TEXT NOT NULL,task TEXT NOT NULL,identity TEXT NOT NULL,state TEXT NOT NULL,lease_id TEXT UNIQUE,expires INTEGER NOT NULL,last_seen INTEGER,result TEXT);
        CREATE TABLE IF NOT EXISTS remote_requests(worker TEXT,route TEXT,request_id TEXT,payload TEXT,response TEXT,PRIMARY KEY(worker,route,request_id));
        CREATE TABLE IF NOT EXISTS remote_outbox(event_id TEXT PRIMARY KEY,execution_id TEXT NOT NULL,payload TEXT NOT NULL,delivered INTEGER NOT NULL DEFAULT 0);
        ''')

    @contextmanager
    def _tx(self):
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                yield
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise

    def close(self): self.db.close()

    def publish(self,task,worker_id):
        validate_task(task); _text(worker_id,'worker id')
        encoded=canonical(task); identity=canonical(execution_identity(task))
        execution_id='sha256:'+hashlib.sha256(canonical({'task':task,'worker':worker_id}).encode()).hexdigest()
        with self._tx():
            old=self.db.execute('SELECT task,worker FROM remote_tasks WHERE execution_id=?',(execution_id,)).fetchone()
            if old:
                if old['task']!=encoded or old['worker']!=worker_id: raise Conflict('immutable task changed')
                return execution_id
            if task['lease_until']<=self.clock() or self.fence_check(execution_identity(task)) is not True: raise PermissionError('execution fence unavailable or expired')
            # One authoritative delivery per execution identity, even if changed
            # parameters would otherwise produce another content hash.
            if self.db.execute('SELECT 1 FROM remote_tasks WHERE identity=?',(identity,)).fetchone(): raise Conflict('execution identity already assigned')
            self.db.execute('INSERT INTO remote_tasks(execution_id,worker,task,identity,state,expires) VALUES(?,?,?,?,?,?)',(execution_id,worker_id,encoded,identity,'queued',task['lease_until']))
        return execution_id

    def _request(self,worker,route,request_id,payload,action,*,max_bytes=MAX_MESSAGE,before_replay=None):
        _text(worker,'worker');_text(request_id,'request id',128)
        encoded=canonical(payload,max_bytes=max_bytes)
        with self._tx():
            old=self.db.execute('SELECT payload,response FROM remote_requests WHERE worker=? AND route=? AND request_id=?',(worker,route,request_id)).fetchone()
            if old:
                if old['payload']!=encoded: raise Conflict('request ID reused with different payload')
                if before_replay is not None: before_replay()
                return json.loads(old['response'])
            result=action()
            self.db.execute('INSERT INTO remote_requests VALUES(?,?,?,?,?)',(worker,route,request_id,encoded,canonical(result)))
            return result

    def _active(self,worker,lease_id,identity):
        validate_identity(identity);_text(lease_id,'lease id',128)
        row=self.db.execute('SELECT * FROM remote_tasks WHERE lease_id=?',(lease_id,)).fetchone()
        if not row or row['worker']!=worker: raise PermissionError('unknown worker lease')
        if row['identity']!=canonical(identity): raise PermissionError('execution fence mismatch')
        if row['state']=='cancelled' or row['expires']<=self.clock() or self.fence_check(identity) is not True:
            raise PermissionError('cancelled, expired or superseded lease')
        return row

    @staticmethod
    def _envelope(row):
        return {'lease_id':row['lease_id'],'execution_id':row['execution_id'],'task':json.loads(row['task']),'expires_at':row['expires'],'worker_id':row['worker']}

    def lease(self,worker_id,request_id):
        def claim():
            rows=self.db.execute("SELECT * FROM remote_tasks WHERE worker=? AND state='queued' AND expires>? ORDER BY rowid",(worker_id,self.clock()))
            for row in rows:
                if self.fence_check(json.loads(row['identity'])) is not True: continue
                lease_id=uuid.uuid4().hex
                self.db.execute("UPDATE remote_tasks SET lease_id=?,state='leased',last_seen=? WHERE execution_id=?",(lease_id,self.clock(),row['execution_id']))
                updated=self.db.execute('SELECT * FROM remote_tasks WHERE execution_id=?',(row['execution_id'],)).fetchone()
                return self._envelope(updated)
            return None
        lease=self._request(worker_id,'lease',request_id,{},claim)
        if lease is not None:
            with self._tx(): self._active(worker_id,lease['lease_id'],execution_identity(lease['task']))
        return lease

    def status(self,worker,lease_id,identity):
        with self._tx():
            row=self._active(worker,lease_id,identity)
            return {'execution_id':row['execution_id'],'state':row['state'],'expires_at':row['expires']}

    def heartbeat(self,worker,lease_id,identity):
        with self._tx():
            row=self._active(worker,lease_id,identity)
            self.db.execute('UPDATE remote_tasks SET last_seen=? WHERE execution_id=?',(self.clock(),row['execution_id']))
            return {'execution_id':row['execution_id'],'state':row['state'],'expires_at':row['expires']}

    def assignment(self,worker,lease_id,identity):
        with self._tx(): return self._envelope(self._active(worker,lease_id,identity))

    def submit_result(self,worker,lease_id,identity,result,request_id):
        validate_result(result)
        def accept():
            row=self._active(worker,lease_id,identity)
            encoded=canonical(result)
            if row['result'] and row['result']!=encoded: raise Conflict('authoritative result is immutable')
            if not row['result']:
                self.db.execute("UPDATE remote_tasks SET result=?,state='completed' WHERE execution_id=?",(encoded,row['execution_id']))
                self.db.execute('INSERT INTO remote_outbox(event_id,execution_id,payload) VALUES(?,?,?)',(row['execution_id'],row['execution_id'],encoded))
            return {'execution_id':row['execution_id'],'result_digest':'sha256:'+hashlib.sha256(encoded.encode()).hexdigest(),'accepted':True,'verification':'pending','payment_authorized':False}
        payload={'lease_id':lease_id,'identity':identity,'result':result}
        return self._request(worker,'result',request_id,payload,accept)

    def result(self,execution_id):
        with self.lock:
            row=self.db.execute('SELECT result FROM remote_tasks WHERE execution_id=?',(execution_id,)).fetchone()
            return json.loads(row[0]) if row and row[0] else None

    def cancel(self,execution_id):
        with self._tx():
            self.db.execute("UPDATE remote_tasks SET state='cancelled' WHERE execution_id=? AND state!='completed'",(execution_id,))

    def pending_events(self):
        with self.lock: return [dict(r) for r in self.db.execute('SELECT * FROM remote_outbox WHERE delivered=0 ORDER BY rowid')]

    def acknowledge_event(self,event_id):
        with self._tx(): self.db.execute('UPDATE remote_outbox SET delivered=1 WHERE event_id=?',(event_id,))


class RemoteAPI:
    def __init__(self,queue,*,workers,grant_output=None,grant_input=None):
        self.queue,self.workers,self.grant_output,self.grant_input=queue,dict(workers),grant_output,grant_input
        for fingerprint,worker in self.workers.items():
            if re.fullmatch(r'[0-9a-f]{64}',fingerprint) is None: raise ValueError('worker certificate fingerprint required')
            _text(worker,'worker id')
        if len(set(self.workers.values()))!=len(self.workers): raise ValueError('one pinned certificate per worker identity')

    @staticmethod
    def request_limit(path):
        return MAX_CHECKPOINT_PROPOSAL if path=='/v1/remote/output-grant' else MAX_MESSAGE

    def handle(self,method,path,headers,body=None):
        try:
            fingerprint=headers.get('tls-peer-sha256')
            worker=self.workers.get(fingerprint)
            if worker is None: return 401,{'error':'pinned worker certificate required'}
            if method!='POST': return 404,{'error':'route not found'}
            if type(body) is not dict: raise ValueError('JSON object required')
            canonical(body,max_bytes=self.request_limit(path))
            if path=='/v1/remote/lease':
                if set(body)!={'version','request_id'} or type(body['version']) is not int or body['version']!=1: raise ValueError('invalid lease request')
                return 200,{'version':1,'lease':self.queue.lease(worker,body['request_id'])}
            base={'version','lease_id','identity'}
            expected=base|({'result','request_id'} if path=='/v1/remote/result' else {'manifest','request_id'} if path=='/v1/remote/output-grant' else {'artifact_id','request_id'} if path=='/v1/remote/input-grant' else set())
            if set(body)!=expected or type(body['version']) is not int or body['version']!=1: raise ValueError('invalid remote request fields')
            args=(worker,body['lease_id'],body['identity'])
            if path=='/v1/remote/heartbeat': return 200,self.queue.heartbeat(*args)
            if path=='/v1/remote/status': return 200,self.queue.status(*args)
            if path=='/v1/remote/result': return 200,self.queue.submit_result(*args,body['result'],body['request_id'])
            if path=='/v1/remote/input-grant':
                if self.grant_input is None: return 503,{'error':'input grant service unavailable'}
                _digest(body['artifact_id'],'input artifact ID')
                def input_grant():
                    assignment=self.queue._envelope(self.queue._active(*args))
                    assignment['worker_tls_sha256']=fingerprint
                    return self.grant_input(assignment,body['artifact_id'])
                return 200,self.queue._request(worker,'input-grant',body['request_id'],body,input_grant,before_replay=lambda:self.queue._active(*args))
            if path=='/v1/remote/output-grant':
                if self.grant_output is None: return 503,{'error':'output grant service unavailable'}
                if type(body['manifest']) is not dict: raise ValueError('manifest must be object')
                def grant():
                    assignment=self.queue._envelope(self.queue._active(*args))
                    assignment['worker_tls_sha256']=fingerprint
                    return self.grant_output(assignment,body['manifest'])
                return 200,self.queue._request(worker,'output-grant',body['request_id'],body,grant,max_bytes=MAX_CHECKPOINT_PROPOSAL,before_replay=lambda:self.queue._active(*args))
            return 404,{'error':'route not found'}
        except PermissionError: return 403,{'error':'lease identity is unauthorized, expired or cancelled'}
        except Conflict as exc: return 409,{'error':str(exc)}
        except (ValueError,TypeError,KeyError): return 400,{'error':'invalid bounded remote request'}
        except Exception: return 503,{'error':'remote dependency unavailable'}


class RemoteTransportError(RuntimeError):
    def __init__(self,status,payload):
        super().__init__(f'remote HTTP status {status}')
        self.status,self.payload=status,payload


class RemoteClient:
    def __init__(self,base_url,*,cert_file,key_file,ca_file,timeout=10):
        url=urlsplit(base_url)
        if url.scheme!='https' or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ('','/'):
            raise ValueError('remote coordinator must be configured HTTPS origin')
        if type(timeout) is not int or not 1<=timeout<=30: raise ValueError('bounded timeout required')
        self.host,self.port,self.timeout=url.hostname,url.port or 443,timeout
        self.context=ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert_file,key_file)

    def _post(self,path,body):
        payload=canonical(body,max_bytes=RemoteAPI.request_limit(path)).encode()
        conn=http.client.HTTPSConnection(self.host,self.port,context=self.context,timeout=self.timeout)
        try:
            conn.request('POST',path,body=payload,headers={'Content-Type':'application/json'})
            response=conn.getresponse()
            expected_length=response.length
            raw=response.read(MAX_MESSAGE+1)
            if len(raw)>MAX_MESSAGE: raise ValueError('remote response limit')
            if response.status==200 and expected_length is not None and len(raw)<expected_length:
                raise http.client.IncompleteRead(b'',expected_length-len(raw))
            result=json.loads(raw);canonical(result)
            if response.status!=200: raise RemoteTransportError(response.status,result)
            return result
        finally: conn.close()

    def lease(self,request_id):
        result=self._post('/v1/remote/lease',{'version':1,'request_id':request_id})
        if type(result) is not dict or set(result)!={'version','lease'} or type(result['version']) is not int or result['version']!=1: raise ValueError('unsupported lease response')
        lease=result['lease']
        if lease is not None:
            if set(lease)!={'lease_id','execution_id','task','expires_at','worker_id'}: raise ValueError('invalid lease response')
            _text(lease['lease_id'],'lease ID',128);_text(lease['worker_id'],'worker ID')
            _digest(lease['execution_id'],'execution ID')
            validate_task(lease['task'])
            if lease['expires_at']!=lease['task']['lease_until']: raise ValueError('lease deadline mismatch')
            expected='sha256:'+hashlib.sha256(canonical({'task':lease['task'],'worker':lease['worker_id']}).encode()).hexdigest()
            if lease['execution_id']!=expected: raise ValueError('immutable assignment hash mismatch')
        return lease

    @staticmethod
    def _status_response(result):
        if type(result) is not dict or set(result)!={'execution_id','state','expires_at'} or result['state'] not in ('leased','completed'):
            raise ValueError('invalid remote status response')
        _digest(result['execution_id'],'execution ID'); _integer(result['expires_at'],'lease deadline',1,63)
        return result

    def heartbeat(self,lease_id,identity):
        return self._status_response(self._post('/v1/remote/heartbeat',{'version':1,'lease_id':lease_id,'identity':identity}))

    def status(self,lease_id,identity):
        return self._status_response(self._post('/v1/remote/status',{'version':1,'lease_id':lease_id,'identity':identity}))

    def submit_result(self,lease_id,identity,result,request_id):
        validate_result(result)
        ack=self._post('/v1/remote/result',{'version':1,'lease_id':lease_id,'identity':identity,'result':result,'request_id':request_id})
        if type(ack) is not dict or set(ack)!={'execution_id','result_digest','accepted','verification','payment_authorized'} or ack['accepted'] is not True or ack['verification']!='pending' or ack['payment_authorized'] is not False:
            raise ValueError('invalid remote result acknowledgement')
        _digest(ack['execution_id'],'execution ID')
        if ack['result_digest']!='sha256:'+hashlib.sha256(canonical(result).encode()).hexdigest(): raise ValueError('result acknowledgement digest mismatch')
        return ack

    def output_grant(self,lease_id,identity,manifest,request_id):
        return self._post('/v1/remote/output-grant',{'version':1,'lease_id':lease_id,'identity':identity,'manifest':manifest,'request_id':request_id})


    def input_grant(self,lease_id,identity,artifact_id,request_id):
        _digest(artifact_id,'input artifact ID')
        return self._post('/v1/remote/input-grant',{'version':1,'lease_id':lease_id,'identity':identity,'artifact_id':artifact_id,'request_id':request_id})


def make_remote_server(bind,queue,*,workers,cert_file,key_file,ca_file,grant_output=None,grant_input=None):
    """Construct the actual bounded mTLS server; caller runs serve_forever()."""
    return serve_mtls(RemoteAPI(queue,workers=workers,grant_output=grant_output,grant_input=grant_input),host=bind[0],port=bind[1],cert_file=cert_file,key_file=key_file,ca_file=ca_file)
