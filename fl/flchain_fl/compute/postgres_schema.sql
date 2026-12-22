CREATE TABLE IF NOT EXISTS compute_schema(version INTEGER NOT NULL PRIMARY KEY);
INSERT INTO compute_schema VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS coordinator(id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT, epoch BIGINT NOT NULL, expires BIGINT NOT NULL);
INSERT INTO coordinator VALUES(1,'',0,0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS jobs(job_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,request_id TEXT NOT NULL,spec TEXT NOT NULL,state TEXT NOT NULL,UNIQUE(tenant,request_id));
CREATE TABLE IF NOT EXISTS units(job_id TEXT NOT NULL REFERENCES jobs(job_id),unit_id TEXT NOT NULL,auth TEXT,attempt BIGINT NOT NULL DEFAULT 0,lease_until BIGINT NOT NULL DEFAULT 0,epoch BIGINT NOT NULL DEFAULT 0,output TEXT,execution TEXT NOT NULL DEFAULT 'queued',artifact TEXT NOT NULL DEFAULT 'missing',verification TEXT NOT NULL DEFAULT 'pending',settlement TEXT NOT NULL DEFAULT 'unfunded',spent_raw TEXT NOT NULL DEFAULT '0',PRIMARY KEY(job_id,unit_id));
CREATE TABLE IF NOT EXISTS reservations(reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,PRIMARY KEY(reservation_id,generation));
CREATE TABLE IF NOT EXISTS outbox(id BIGSERIAL PRIMARY KEY,event TEXT NOT NULL,payload TEXT NOT NULL,delivered INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS finality_observations(block_hash TEXT PRIMARY KEY,first_seen BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS finality_tip(id INTEGER PRIMARY KEY CHECK(id=1),height BIGINT NOT NULL,block_hash TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS compute_inventory(node_id TEXT PRIMARY KEY,profile TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS resource_leases(reservation_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,request TEXT NOT NULL,admission TEXT NOT NULL,assignments TEXT NOT NULL,expires BIGINT NOT NULL,released INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS service_capacity(account TEXT NOT NULL,role TEXT NOT NULL,config TEXT NOT NULL,PRIMARY KEY(account,role));
CREATE TABLE IF NOT EXISTS service_slots(reservation_id TEXT NOT NULL,account TEXT NOT NULL,role TEXT NOT NULL,expires BIGINT NOT NULL,PRIMARY KEY(reservation_id,role));
CREATE TABLE IF NOT EXISTS admission_cache(reservation_id TEXT PRIMARY KEY,observation TEXT NOT NULL,expires BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS workflow_queue(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,phase TEXT NOT NULL DEFAULT 'queued',receipt TEXT,receipt_id TEXT,owner_epoch BIGINT NOT NULL DEFAULT 0,claim_until BIGINT NOT NULL DEFAULT 0,errors BIGINT NOT NULL DEFAULT 0,last_error TEXT,reservation_id TEXT,generation BIGINT,scope_status TEXT NOT NULL DEFAULT 'unbound',PRIMARY KEY(job_id,unit_id));
CREATE TABLE IF NOT EXISTS workflow_queue_history(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,scope_key TEXT NOT NULL,reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,snapshot TEXT NOT NULL,snapshot_hash TEXT NOT NULL,archived_at BIGINT NOT NULL,owner_epoch BIGINT NOT NULL,PRIMARY KEY(job_id,unit_id,scope_key));
CREATE TABLE IF NOT EXISTS workflow_visits(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,visits BIGINT NOT NULL DEFAULT 0,PRIMARY KEY(job_id,unit_id));
CREATE INDEX IF NOT EXISTS workflow_unit_drained_payload ON outbox USING hash (payload) WHERE event='unit_drained';
CREATE TABLE IF NOT EXISTS outbox_dead_letters(id BIGINT PRIMARY KEY,event TEXT NOT NULL,payload TEXT NOT NULL,error TEXT NOT NULL,quarantined_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS service_admissions(event_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',visits BIGINT NOT NULL DEFAULT 0,last_error TEXT,UNIQUE(job_id,unit_id,reservation_id,generation));
CREATE INDEX IF NOT EXISTS service_admissions_scope ON service_admissions(job_id,unit_id,generation);

CREATE TABLE IF NOT EXISTS service_terminal_cleanups(reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',visits BIGINT NOT NULL DEFAULT 0,last_error TEXT,PRIMARY KEY(reservation_id,generation));
CREATE INDEX IF NOT EXISTS service_terminal_cleanup_pending ON service_terminal_cleanups(state,visits,reservation_id);
