//! Durable endpoint state.
//!
//! Redoubt keeps security evidence in a versioned SQLite database using WAL mode. The store is
//! intentionally a small, synchronous API: callers already serialize access through daemon state,
//! and each security event is committed before it is reported as durable.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use redoubt_core::{
    now_ms, Alert, AllowRule, AuditRecord, Decision, Event, FeedbackRecord, Incident, Policy,
    PolicyVersion, QuarantineRecord, StrategicAssessment, Verdict,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub const DATABASE_SCHEMA_VERSION: i64 = 3;

/// Safe local defaults. Operators may lower these values, but zero is never accepted as unlimited.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_age_days: u64,
    pub max_records_per_table: u64,
    pub max_database_bytes: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        RetentionPolicy {
            max_age_days: 30,
            max_records_per_table: 100_000,
            max_database_bytes: 256 * 1024 * 1024,
        }
    }
}

impl RetentionPolicy {
    pub fn validate(self) -> Result<Self> {
        if self.max_age_days == 0 || self.max_age_days > 3_650 {
            bail!("retention max_age_days must be between 1 and 3650");
        }
        if self.max_records_per_table < 1_000 {
            bail!("retention max_records_per_table must be at least 1000");
        }
        if self.max_database_bytes < 16 * 1024 * 1024 {
            bail!("retention max_database_bytes must be at least 16 MiB");
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct StoreCounts {
    pub events: u64,
    pub decisions: u64,
    pub denies: u64,
    pub escalations: u64,
    pub alerts: u64,
    pub incidents: u64,
    pub auto_kills: u64,
}

pub struct Store {
    connection: Connection,
    path: PathBuf,
    retention: RetentionPolicy,
    writes_since_retention: u64,
}

impl Store {
    pub fn open(path: impl AsRef<Path>, retention: RetentionPolicy) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let retention = retention.validate()?;
        prepare_parent(path.parent())?;

        let connection = Connection::open(&path)
            .with_context(|| format!("opening Redoubt database {}", path.display()))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA secure_delete=ON;",
        )?;

        let mut store = Store {
            connection,
            path,
            retention,
            writes_since_retention: 0,
        };
        store.migrate()?;
        store.configure_size_limit()?;
        store.secure_files()?;
        store.enforce_retention()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn retention(&self) -> RetentionPolicy {
        self.retention
    }

    fn migrate(&mut self) -> Result<()> {
        let mut version: i64 = self
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > DATABASE_SCHEMA_VERSION {
            bail!(
                "database schema version {version} is newer than this build supports ({DATABASE_SCHEMA_VERSION})"
            );
        }
        if version == 0 {
            let transaction = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute_batch(
                "CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX events_ts ON events(ts_ms);

                 CREATE TABLE decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id INTEGER REFERENCES events(id),
                    ts_ms INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    escalate INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX decisions_ts ON decisions(ts_ms);
                 CREATE INDEX decisions_event ON decisions(event_id);

                 CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    rule_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX alerts_ts ON alerts(ts_ms);

                 CREATE TABLE incidents (
                    incident_id INTEGER PRIMARY KEY,
                    first_ms INTEGER NOT NULL,
                    last_ms INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX incidents_last ON incidents(last_ms);

                 CREATE TABLE assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    ts_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX assessments_ts ON assessments(ts_ms);

                 CREATE TABLE response_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    incident_id INTEGER,
                    action TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    detail TEXT NOT NULL
                 );
                 CREATE INDEX response_actions_ts ON response_actions(ts_ms);

                 CREATE TABLE audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    request_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX audit_ts ON audit(ts_ms);
                 CREATE INDEX audit_request ON audit(request_id);

                 CREATE TABLE policies (
                    version INTEGER PRIMARY KEY AUTOINCREMENT,
                    activated_ms INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    active INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE UNIQUE INDEX one_active_policy ON policies(active) WHERE active = 1;

                 CREATE TABLE replay_requests (
                    request_id TEXT PRIMARY KEY,
                    expires_ms INTEGER NOT NULL
                 );
                 CREATE INDEX replay_expiry ON replay_requests(expires_ms);

                 CREATE TABLE counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                 );

                 CREATE TABLE settings (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                 );

                 CREATE TABLE quarantine (
                    quarantine_id TEXT PRIMARY KEY,
                    updated_ms INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX quarantine_updated ON quarantine(updated_ms);

                 CREATE TABLE allow_rules (
                    rule_id TEXT PRIMARY KEY,
                    created_ms INTEGER NOT NULL,
                    expires_ms INTEGER,
                    enabled INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX allow_rules_expiry ON allow_rules(expires_ms);

                 CREATE TABLE feedback (
                    feedback_id TEXT PRIMARY KEY,
                    incident_id INTEGER NOT NULL,
                    created_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX feedback_incident ON feedback(incident_id);

                 PRAGMA user_version=3;",
            )?;
            transaction.commit()?;
            version = 3;
        }
        if version == 1 {
            let transaction = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute_batch(
                "CREATE TABLE settings (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                 );
                 CREATE TABLE quarantine (
                    quarantine_id TEXT PRIMARY KEY,
                    updated_ms INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX quarantine_updated ON quarantine(updated_ms);
                 CREATE TABLE allow_rules (
                    rule_id TEXT PRIMARY KEY,
                    created_ms INTEGER NOT NULL,
                    expires_ms INTEGER,
                    enabled INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX allow_rules_expiry ON allow_rules(expires_ms);
                 CREATE TABLE feedback (
                    feedback_id TEXT PRIMARY KEY,
                    incident_id INTEGER NOT NULL,
                    created_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                 );
                 CREATE INDEX feedback_incident ON feedback(incident_id);
                 PRAGMA user_version=2;",
            )?;
            transaction.commit()?;
            version = 2;
        }
        if version == 2 {
            let transaction = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute_batch(
                "ALTER TABLE decisions ADD COLUMN event_id INTEGER REFERENCES events(id);
                 CREATE INDEX decisions_event ON decisions(event_id);
                 PRAGMA user_version=3;",
            )?;
            transaction.commit()?;
        }
        Ok(())
    }

    fn configure_size_limit(&self) -> Result<()> {
        let page_size: u64 = self
            .connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let pages = (self.retention.max_database_bytes / page_size).max(1);
        self.connection
            .execute_batch(&format!("PRAGMA max_page_count={pages};"))?;
        Ok(())
    }

    pub fn load_active_policy(&self) -> Result<Option<Policy>> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT payload_json FROM policies WHERE active = 1 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(json) => {
                let policy: Policy = serde_json::from_str(&json).context("parsing active policy")?;
                policy
                    .validate()
                    .map_err(|e| anyhow::anyhow!("stored policy is invalid: {e}"))?;
                Ok(Some(policy))
            }
            None => Ok(None),
        }
    }

    pub fn activate_policy(&mut self, policy: &Policy, actor: &str) -> Result<i64> {
        policy
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid policy: {e}"))?;
        let json = serde_json::to_string(policy)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("UPDATE policies SET active = 0 WHERE active = 1", [])?;
        transaction.execute(
            "INSERT INTO policies(activated_ms, actor, active, payload_json) VALUES(?1, ?2, 1, ?3)",
            params![as_i64(now_ms()), actor, json],
        )?;
        let version = transaction.last_insert_rowid();
        transaction.commit()?;
        self.after_write()?;
        Ok(version)
    }

    pub fn policy_history(&self, limit: usize) -> Result<Vec<PolicyVersion>> {
        let mut statement = self.connection.prepare(
            "SELECT version, activated_ms, actor, active, payload_json
             FROM policies ORDER BY version DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit as i64], |row| {
            let json: String = row.get(4)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
                json,
            ))
        })?;
        let mut versions = Vec::new();
        for row in rows {
            let (version, activated_ms, actor, active, json) = row?;
            versions.push(PolicyVersion {
                version,
                activated_ms: as_u64(activated_ms),
                actor,
                active,
                policy: serde_json::from_str(&json)?,
            });
        }
        Ok(versions)
    }

    pub fn rollback_policy(&mut self, version: i64, actor: &str) -> Result<Policy> {
        let json: String = self
            .connection
            .query_row(
                "SELECT payload_json FROM policies WHERE version = ?1",
                [version],
                |row| row.get(0),
            )
            .with_context(|| format!("policy version {version} does not exist"))?;
        let policy: Policy = serde_json::from_str(&json)?;
        self.activate_policy(&policy, actor)?;
        Ok(policy)
    }

    pub fn record_event(&mut self, event: &Event) -> Result<()> {
        self.connection.execute(
            "INSERT INTO events(ts_ms, payload_json) VALUES(?1, ?2)",
            params![as_i64(event.ts_ms), serde_json::to_string(event)?],
        )?;
        self.after_write()
    }

    /// Commit the observation and its decision as one durable unit. This prevents a crash between
    /// separate writes from pairing the wrong event with a later decision during replay/preview.
    pub fn record_observation(&mut self, event: &Event, decision: &Decision) -> Result<()> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO events(ts_ms, payload_json) VALUES(?1, ?2)",
            params![as_i64(event.ts_ms), serde_json::to_string(event)?],
        )?;
        let event_id = transaction.last_insert_rowid();
        transaction.execute(
            "INSERT INTO decisions(event_id, ts_ms, verdict, escalate, payload_json)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                event_id,
                as_i64(decision.ts_ms),
                match decision.verdict {
                    Verdict::Allow => "allow",
                    Verdict::Deny => "deny",
                },
                decision.escalate,
                serde_json::to_string(decision)?
            ],
        )?;
        transaction.commit()?;
        self.after_write()
    }

    pub fn record_decision(&mut self, decision: &Decision) -> Result<()> {
        self.connection.execute(
            "INSERT INTO decisions(ts_ms, verdict, escalate, payload_json) VALUES(?1, ?2, ?3, ?4)",
            params![
                as_i64(decision.ts_ms),
                match decision.verdict {
                    Verdict::Allow => "allow",
                    Verdict::Deny => "deny",
                },
                decision.escalate,
                serde_json::to_string(decision)?
            ],
        )?;
        self.after_write()
    }

    pub fn record_alerts(&mut self, alerts: &[Alert]) -> Result<()> {
        let transaction = self.connection.transaction()?;
        for alert in alerts {
            transaction.execute(
                "INSERT INTO alerts(ts_ms, rule_id, payload_json) VALUES(?1, ?2, ?3)",
                params![
                    as_i64(alert.ts_ms),
                    alert.rule_id,
                    serde_json::to_string(alert)?
                ],
            )?;
        }
        transaction.commit()?;
        self.after_write()
    }

    pub fn upsert_incident(&mut self, incident: &Incident) -> Result<()> {
        self.connection.execute(
            "INSERT INTO incidents(incident_id, first_ms, last_ms, status, payload_json)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(incident_id) DO UPDATE SET
                first_ms=excluded.first_ms,
                last_ms=excluded.last_ms,
                status=excluded.status,
                payload_json=excluded.payload_json",
            params![
                incident.id as i64,
                as_i64(incident.first_ms),
                as_i64(incident.last_ms),
                format!("{:?}", incident.status).to_lowercase(),
                serde_json::to_string(incident)?
            ],
        )?;
        self.after_write()
    }

    pub fn record_assessment(&mut self, assessment: &StrategicAssessment) -> Result<()> {
        self.connection.execute(
            "INSERT INTO assessments(incident_id, ts_ms, payload_json) VALUES(?1, ?2, ?3)",
            params![
                assessment.incident_id as i64,
                as_i64(now_ms()),
                serde_json::to_string(assessment)?
            ],
        )?;
        self.after_write()
    }

    pub fn record_response_action(
        &mut self,
        incident_id: Option<u64>,
        action: &str,
        success: bool,
        detail: &str,
    ) -> Result<()> {
        self.connection.execute(
            "INSERT INTO response_actions(ts_ms, incident_id, action, success, detail)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                as_i64(now_ms()),
                incident_id.map(|id| id as i64),
                action,
                success,
                detail
            ],
        )?;
        self.after_write()
    }

    pub fn record_audit(&mut self, record: &AuditRecord) -> Result<()> {
        self.connection.execute(
            "INSERT INTO audit(ts_ms, request_id, actor, action, success, payload_json)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                as_i64(record.ts_ms),
                record.request_id,
                record.actor,
                record.action,
                record.success,
                serde_json::to_string(record)?
            ],
        )?;
        self.after_write()
    }

    /// Persist and atomically consume a remote request id. `false` means it was already seen.
    pub fn consume_remote_request(&mut self, request_id: &str, expires_ms: u64) -> Result<bool> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM replay_requests WHERE expires_ms < ?1",
            [as_i64(now_ms())],
        )?;
        let inserted = transaction.execute(
            "INSERT OR IGNORE INTO replay_requests(request_id, expires_ms) VALUES(?1, ?2)",
            params![request_id, as_i64(expires_ms)],
        )?;
        transaction.commit()?;
        self.after_write()?;
        Ok(inserted == 1)
    }

    pub fn increment_counter(&mut self, name: &str) -> Result<()> {
        self.connection.execute(
            "INSERT INTO counters(name, value) VALUES(?1, 1)
             ON CONFLICT(name) DO UPDATE SET value = value + 1",
            [name],
        )?;
        self.after_write()
    }

    pub fn set_setting(&mut self, name: &str, value: &str) -> Result<()> {
        self.connection.execute(
            "INSERT INTO settings(name, value) VALUES(?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, value],
        )?;
        self.after_write()
    }

    pub fn setting(&self, name: &str) -> Result<Option<String>> {
        Ok(self
            .connection
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn upsert_quarantine(&mut self, record: &QuarantineRecord) -> Result<()> {
        self.connection.execute(
            "INSERT INTO quarantine(quarantine_id, updated_ms, state, payload_json)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(quarantine_id) DO UPDATE SET
                updated_ms=excluded.updated_ms,
                state=excluded.state,
                payload_json=excluded.payload_json",
            params![
                record.id,
                as_i64(record.updated_ms),
                format!("{:?}", record.state).to_lowercase(),
                serde_json::to_string(record)?
            ],
        )?;
        self.after_write()
    }

    pub fn quarantine(&self, id: &str) -> Result<Option<QuarantineRecord>> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT payload_json FROM quarantine WHERE quarantine_id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|json| serde_json::from_str(&json).map_err(Into::into))
            .transpose()
    }

    pub fn quarantine_list(&self, include_resolved: bool, limit: usize) -> Result<Vec<QuarantineRecord>> {
        let sql = if include_resolved {
            "SELECT payload_json FROM quarantine ORDER BY updated_ms DESC LIMIT ?1"
        } else {
            "SELECT payload_json FROM quarantine WHERE state = 'quarantined' ORDER BY updated_ms DESC LIMIT ?1"
        };
        load_json_rows(&self.connection, sql, limit)
    }

    pub fn add_allow_rule(&mut self, rule: &AllowRule) -> Result<()> {
        self.connection.execute(
            "INSERT INTO allow_rules(rule_id, created_ms, expires_ms, enabled, payload_json)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                rule.id,
                as_i64(rule.created_ms),
                rule.expires_ms.map(as_i64),
                rule.enabled,
                serde_json::to_string(rule)?
            ],
        )?;
        self.after_write()
    }

    pub fn delete_allow_rule(&mut self, id: &str) -> Result<bool> {
        let deleted = self
            .connection
            .execute("DELETE FROM allow_rules WHERE rule_id = ?1", [id])?;
        self.after_write()?;
        Ok(deleted == 1)
    }

    pub fn allow_rules(&self, include_disabled: bool) -> Result<Vec<AllowRule>> {
        let now = as_i64(now_ms());
        let sql = if include_disabled {
            "SELECT payload_json FROM allow_rules ORDER BY created_ms"
        } else {
            "SELECT payload_json FROM allow_rules
             WHERE enabled = 1 AND (expires_ms IS NULL OR expires_ms >= ?1)
             ORDER BY created_ms"
        };
        let mut statement = self.connection.prepare(sql)?;
        let mut rules = Vec::new();
        if include_disabled {
            let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                rules.push(serde_json::from_str(&row?)?);
            }
        } else {
            let rows = statement.query_map([now], |row| row.get::<_, String>(0))?;
            for row in rows {
                rules.push(serde_json::from_str(&row?)?);
            }
        }
        Ok(rules)
    }

    pub fn record_feedback(&mut self, feedback: &FeedbackRecord) -> Result<()> {
        self.connection.execute(
            "INSERT INTO feedback(feedback_id, incident_id, created_ms, payload_json)
             VALUES(?1, ?2, ?3, ?4)",
            params![
                feedback.id,
                feedback.incident_id as i64,
                as_i64(feedback.created_ms),
                serde_json::to_string(feedback)?
            ],
        )?;
        self.after_write()
    }

    pub fn counts(&self) -> Result<StoreCounts> {
        Ok(StoreCounts {
            events: count(&self.connection, "events", None)?,
            decisions: count(&self.connection, "decisions", None)?,
            denies: count(&self.connection, "decisions", Some("verdict = 'deny'"))?,
            escalations: count(&self.connection, "decisions", Some("escalate = 1"))?,
            alerts: count(&self.connection, "alerts", None)?,
            incidents: count(&self.connection, "incidents", None)?,
            auto_kills: self
                .connection
                .query_row(
                    "SELECT value FROM counters WHERE name = 'auto_kills'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .map(as_u64)
                .unwrap_or(0),
        })
    }

    pub fn load_recent_decisions(&self, limit: usize) -> Result<Vec<Decision>> {
        load_json_rows(
            &self.connection,
            "SELECT payload_json FROM decisions ORDER BY id DESC LIMIT ?1",
            limit,
        )
    }

    pub fn load_recent_alerts(&self, limit: usize) -> Result<Vec<Alert>> {
        load_json_rows(
            &self.connection,
            "SELECT payload_json FROM alerts ORDER BY id DESC LIMIT ?1",
            limit,
        )
    }

    pub fn load_incidents(&self) -> Result<Vec<Incident>> {
        load_json_rows_unlimited(
            &self.connection,
            "SELECT payload_json FROM incidents ORDER BY last_ms DESC",
        )
    }

    pub fn load_recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        load_json_rows(
            &self.connection,
            "SELECT payload_json FROM audit ORDER BY id DESC LIMIT ?1",
            limit,
        )
    }

    pub fn load_learning_history(&self, limit: usize) -> Result<Vec<(Event, Decision)>> {
        let mut statement = self.connection.prepare(
            "SELECT e.payload_json, d.payload_json
             FROM events e JOIN decisions d ON d.event_id = e.id
             ORDER BY e.id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut history = Vec::new();
        for row in rows {
            let (event, decision) = row?;
            history.push((serde_json::from_str(&event)?, serde_json::from_str(&decision)?));
        }
        history.reverse();
        Ok(history)
    }

    /// Export a bounded evidence snapshot. The redacted form is safe to attach to a support case.
    pub fn export_json(&self, limit: usize, redacted: bool) -> Result<String> {
        let limit = limit.clamp(1, 10_000);
        let mut root = serde_json::json!({
            "schema_version": DATABASE_SCHEMA_VERSION,
            "generated_ms": now_ms(),
            "redacted": redacted,
            "retention": self.retention,
            "counts": self.counts()?,
            "active_policy": self.load_active_policy()?,
            "events": load_json_values(&self.connection, "events", limit)?,
            "decisions": load_json_values(&self.connection, "decisions", limit)?,
            "alerts": load_json_values(&self.connection, "alerts", limit)?,
            "incidents": load_json_values_by(&self.connection, "incidents", "last_ms", limit)?,
            "assessments": load_json_values(&self.connection, "assessments", limit)?,
            "audit": load_json_values(&self.connection, "audit", limit)?,
            "response_actions": load_response_actions(&self.connection, limit)?,
            "quarantine": load_json_values_by(&self.connection, "quarantine", "updated_ms", limit)?,
            "allow_rules": load_json_values_by(&self.connection, "allow_rules", "created_ms", limit)?,
            "feedback": load_json_values_by(&self.connection, "feedback", "created_ms", limit)?,
        });
        if redacted {
            redact_value(&mut root, None);
        }
        Ok(serde_json::to_string_pretty(&root)?)
    }

    /// CSV export with one evidence item per row and a JSON payload column for lossless structure.
    pub fn export_csv(&self, limit: usize, redacted: bool) -> Result<String> {
        let limit = limit.clamp(1, 10_000);
        let mut output = String::from("record_type,ts_ms,payload_json\n");
        for (record_type, table, order) in [
            ("event", "events", "id"),
            ("decision", "decisions", "id"),
            ("alert", "alerts", "id"),
            ("incident", "incidents", "last_ms"),
            ("assessment", "assessments", "id"),
            ("audit", "audit", "id"),
        ] {
            let sql = format!(
                "SELECT payload_json FROM {table} ORDER BY {order} DESC LIMIT ?1"
            );
            let mut statement = self.connection.prepare(&sql)?;
            let rows = statement.query_map([limit as i64], |row| row.get::<_, String>(0))?;
            for row in rows {
                let mut value: serde_json::Value = serde_json::from_str(&row?)?;
                if redacted {
                    redact_value(&mut value, None);
                }
                let ts_ms = value
                    .get("ts_ms")
                    .or_else(|| value.get("last_ms"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                output.push_str(&csv_field(record_type));
                output.push(',');
                output.push_str(&ts_ms.to_string());
                output.push(',');
                output.push_str(&csv_field(&serde_json::to_string(&value)?));
                output.push('\n');
            }
        }
        Ok(output)
    }

    pub fn enforce_retention(&mut self) -> Result<()> {
        let cutoff = now_ms().saturating_sub(self.retention.max_age_days * 86_400_000);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (table, timestamp) in [
            ("events", "ts_ms"),
            ("decisions", "ts_ms"),
            ("alerts", "ts_ms"),
            ("incidents", "last_ms"),
            ("assessments", "ts_ms"),
            ("response_actions", "ts_ms"),
            ("audit", "ts_ms"),
        ] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE {timestamp} < ?1"),
                [as_i64(cutoff)],
            )?;
        }
        transaction.execute(
            "DELETE FROM replay_requests WHERE expires_ms < ?1",
            [as_i64(now_ms())],
        )?;
        transaction.execute(
            "DELETE FROM quarantine WHERE state != 'quarantined' AND updated_ms < ?1",
            [as_i64(cutoff)],
        )?;
        transaction.execute(
            "DELETE FROM allow_rules WHERE expires_ms IS NOT NULL AND expires_ms < ?1",
            [as_i64(now_ms())],
        )?;
        transaction.execute(
            "DELETE FROM feedback WHERE created_ms < ?1",
            [as_i64(cutoff)],
        )?;
        for table in [
            "events",
            "decisions",
            "alerts",
            "assessments",
            "response_actions",
            "audit",
        ] {
            transaction.execute(
                &format!(
                    "DELETE FROM {table} WHERE id NOT IN
                     (SELECT id FROM {table} ORDER BY id DESC LIMIT ?1)"
                ),
                [self.retention.max_records_per_table as i64],
            )?;
        }
        transaction.execute(
            "DELETE FROM feedback WHERE feedback_id NOT IN
             (SELECT feedback_id FROM feedback ORDER BY created_ms DESC LIMIT ?1)",
            [self.retention.max_records_per_table as i64],
        )?;
        transaction.commit()?;
        self.connection.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA incremental_vacuum(256);",
        )?;
        self.writes_since_retention = 0;
        self.secure_files()?;
        Ok(())
    }

    pub fn integrity_check(&self) -> Result<()> {
        let result: String = self
            .connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if result != "ok" {
            bail!("SQLite quick_check failed: {result}");
        }
        Ok(())
    }

    fn after_write(&mut self) -> Result<()> {
        self.writes_since_retention = self.writes_since_retention.saturating_add(1);
        if self.writes_since_retention >= 1_000 {
            self.enforce_retention()?;
        }
        Ok(())
    }

    fn secure_files(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                self.path.clone(),
                PathBuf::from(format!("{}-wal", self.path.display())),
                PathBuf::from(format!("{}-shm", self.path.display())),
            ] {
                if path.exists() {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
            }
        }
        #[cfg(windows)]
        {
            for path in [
                self.path.clone(),
                PathBuf::from(format!("{}-wal", self.path.display())),
                PathBuf::from(format!("{}-shm", self.path.display())),
            ] {
                if path.exists() {
                    secure_windows_path(&path, false)?;
                }
            }
        }
        Ok(())
    }
}

fn prepare_parent(parent: Option<&Path>) -> Result<()> {
    let parent = parent.ok_or_else(|| anyhow::anyhow!("database path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("database parent must be a real directory: {}", parent.display());
        }
        let expected_uid = unsafe { libc::geteuid() };
        if metadata.uid() != expected_uid {
            bail!("database parent is not owned by the current user: {}", parent.display());
        }
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    secure_windows_path(parent, true)?;
    Ok(())
}

#[cfg(windows)]
fn secure_windows_path(path: &Path, directory: bool) -> Result<()> {
    use std::process::Command;

    let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(domain), Ok(user)) if !domain.is_empty() => format!(r"{domain}\{user}"),
        (_, Ok(user)) => user,
        _ => bail!("cannot determine Windows user for owner-only ACL"),
    };
    let inheritance = if directory { "(OI)(CI)F" } else { "F" };
    let user_grant = format!("{user}:{inheritance}");
    let system_grant = format!("SYSTEM:{inheritance}");
    let output = Command::new("icacls")
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            &user_grant,
            "/grant:r",
            &system_grant,
        ])
        .output()
        .with_context(|| format!("setting owner-only ACL on {}", path.display()))?;
    if !output.status.success() {
        bail!(
            "could not set owner-only ACL on {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn count(connection: &Connection, table: &str, condition: Option<&str>) -> Result<u64> {
    let sql = match condition {
        Some(condition) => format!("SELECT COUNT(*) FROM {table} WHERE {condition}"),
        None => format!("SELECT COUNT(*) FROM {table}"),
    };
    let value: i64 = connection.query_row(&sql, [], |row| row.get(0))?;
    Ok(as_u64(value))
}

fn load_json_rows<T: for<'de> Deserialize<'de>>(
    connection: &Connection,
    sql: &str,
    limit: usize,
) -> Result<Vec<T>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([limit as i64], |row| row.get::<_, String>(0))?;
    let mut values = Vec::new();
    for row in rows {
        values.push(serde_json::from_str(&row?)?);
    }
    values.reverse();
    Ok(values)
}

fn load_json_rows_unlimited<T: for<'de> Deserialize<'de>>(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<T>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    let mut values = Vec::new();
    for row in rows {
        values.push(serde_json::from_str(&row?)?);
    }
    values.reverse();
    Ok(values)
}

fn load_json_values(connection: &Connection, table: &str, limit: usize) -> Result<Vec<serde_json::Value>> {
    load_json_values_by(connection, table, "id", limit)
}

fn load_json_values_by(
    connection: &Connection,
    table: &str,
    order: &str,
    limit: usize,
) -> Result<Vec<serde_json::Value>> {
    let sql = format!("SELECT payload_json FROM {table} ORDER BY {order} DESC LIMIT ?1");
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map([limit as i64], |row| row.get::<_, String>(0))?;
    let mut values = Vec::new();
    for row in rows {
        values.push(serde_json::from_str(&row?)?);
    }
    values.reverse();
    Ok(values)
}

fn load_response_actions(connection: &Connection, limit: usize) -> Result<Vec<serde_json::Value>> {
    let mut statement = connection.prepare(
        "SELECT ts_ms, incident_id, action, success, detail
         FROM response_actions ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = statement.query_map([limit as i64], |row| {
        Ok(serde_json::json!({
            "ts_ms": as_u64(row.get::<_, i64>(0)?),
            "incident_id": row.get::<_, Option<i64>>(1)?.map(as_u64),
            "action": row.get::<_, String>(2)?,
            "success": row.get::<_, bool>(3)?,
            "detail": row.get::<_, String>(4)?,
        }))
    })?;
    let mut values = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    values.reverse();
    Ok(values)
}

fn redact_value(value: &mut serde_json::Value, key: Option<&str>) {
    const SENSITIVE_KEYS: &[&str] = &[
        "cmd",
        "exe",
        "path",
        "subject",
        "detail",
        "rationale",
        "reasons",
        "narrative",
        "client_private_key_path",
    ];
    if key
        .map(|key| SENSITIVE_KEYS.iter().any(|candidate| key.eq_ignore_ascii_case(candidate)))
        .unwrap_or(false)
    {
        *value = serde_json::Value::String("<redacted>".into());
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                redact_value(value, Some(key));
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                redact_value(value, key);
            }
        }
        _ => {}
    }
}

fn csv_field(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn as_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn as_u64(value: i64) -> u64 {
    value.max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{DecisionSource, EnforcementMode};
    use tempfile::TempDir;

    fn store() -> (TempDir, Store) {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path().join("state.db"), RetentionPolicy::default()).unwrap();
        (dir, store)
    }

    #[test]
    fn policy_history_and_rollback_are_atomic() {
        let (_dir, mut store) = store();
        let first = Policy::default();
        let first_version = store.activate_policy(&first, "test").unwrap();
        let mut second = first.clone();
        second.enforcement = EnforcementMode::Enforce;
        store.activate_policy(&second, "test").unwrap();
        assert_eq!(
            store.load_active_policy().unwrap().unwrap().enforcement,
            EnforcementMode::Enforce
        );
        let restored = store.rollback_policy(first_version, "rollback-test").unwrap();
        assert_eq!(restored.enforcement, EnforcementMode::Monitor);
        assert_eq!(store.policy_history(10).unwrap().len(), 3);
    }

    #[test]
    fn evidence_and_replay_state_survive_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.db");
        {
            let mut store = Store::open(&path, RetentionPolicy::default()).unwrap();
            let decision = Decision {
                ts_ms: now_ms(),
                verdict: Verdict::Deny,
                score: 0.95,
                confidence: 0.8,
                reasons: vec!["test".into()],
                source: DecisionSource::Fused,
                escalate: true,
                pid: Some(42),
            };
            store.record_decision(&decision).unwrap();
            assert!(store
                .consume_remote_request("request-1", now_ms() + 60_000)
                .unwrap());
        }
        let mut reopened = Store::open(&path, RetentionPolicy::default()).unwrap();
        assert_eq!(reopened.load_recent_decisions(10).unwrap().len(), 1);
        assert!(!reopened
            .consume_remote_request("request-1", now_ms() + 60_000)
            .unwrap());
        let counts = reopened.counts().unwrap();
        assert_eq!(counts.decisions, 1);
        assert_eq!(counts.denies, 1);
        assert_eq!(counts.escalations, 1);
    }

    #[test]
    fn corrupt_database_fails_closed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.db");
        std::fs::write(&path, b"not a sqlite database").unwrap();
        assert!(Store::open(&path, RetentionPolicy::default()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn database_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let mode = std::fs::metadata(store.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn support_export_redacts_sensitive_evidence() {
        let (_dir, mut store) = store();
        let event = Event::new(redoubt_core::EventKind::FileCreated {
            path: "/Users/alice/private.txt".into(),
        });
        store.record_event(&event).unwrap();
        let export = store.export_json(100, true).unwrap();
        assert!(export.contains("<redacted>"));
        assert!(!export.contains("/Users/alice/private.txt"));
        let csv = store.export_csv(100, true).unwrap();
        assert!(csv.starts_with("record_type,ts_ms,payload_json"));
    }

    #[test]
    fn version_one_database_migrates_without_losing_existing_evidence() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.db");
        {
            let mut store = Store::open(&path, RetentionPolicy::default()).unwrap();
            store
                .record_event(&Event {
                    ts_ms: now_ms(),
                    kind: redoubt_core::EventKind::FileCreated {
                        path: "/tmp/evidence".into(),
                    },
                })
                .unwrap();
            store
                .connection
                .execute_batch(
                    "DROP TABLE feedback;
                     DROP TABLE allow_rules;
                     DROP TABLE quarantine;
                     DROP TABLE settings;
                     DROP INDEX decisions_event;
                     ALTER TABLE decisions DROP COLUMN event_id;
                     PRAGMA user_version=1;",
                )
                .unwrap();
        }
        let store = Store::open(&path, RetentionPolicy::default()).unwrap();
        let version: i64 = store
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, DATABASE_SCHEMA_VERSION);
        assert_eq!(store.counts().unwrap().events, 1);
        assert!(store.allow_rules(false).unwrap().is_empty());
    }

    #[test]
    fn quarantine_allow_and_feedback_survive_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.db");
        let quarantine = QuarantineRecord {
            id: "q-test".into(),
            original_path: "/tmp/payload".into(),
            quarantine_path: "/tmp/quarantine/payload".into(),
            sha256: "a".repeat(64),
            signature: redoubt_core::SignatureStatus::Unsigned,
            signer: None,
            quarantined_ms: now_ms(),
            updated_ms: now_ms(),
            incident_id: Some(7),
            decision_ts_ms: Some(1),
            original_mode: Some(0o755),
            state: redoubt_core::QuarantineState::Quarantined,
            action_result: "moved".into(),
        };
        let rule = AllowRule {
            id: "allow-test".into(),
            kind: redoubt_core::AllowRuleKind::Sha256,
            value: "b".repeat(64),
            parent: None,
            reason: "known".into(),
            actor: "test".into(),
            created_ms: now_ms(),
            expires_ms: None,
            enabled: true,
        };
        let feedback = FeedbackRecord {
            id: "feedback-test".into(),
            incident_id: 7,
            verdict: redoubt_core::FeedbackVerdict::Malicious,
            reason: "confirmed".into(),
            actor: "test".into(),
            created_ms: now_ms(),
        };
        {
            let mut store = Store::open(&path, RetentionPolicy::default()).unwrap();
            store.upsert_quarantine(&quarantine).unwrap();
            store.add_allow_rule(&rule).unwrap();
            store.record_feedback(&feedback).unwrap();
        }
        let reopened = Store::open(&path, RetentionPolicy::default()).unwrap();
        assert_eq!(reopened.quarantine("q-test").unwrap().unwrap().sha256, quarantine.sha256);
        assert_eq!(reopened.allow_rules(false).unwrap()[0].id, rule.id);
        assert!(reopened.export_json(10, false).unwrap().contains("feedback-test"));
    }

    #[test]
    fn retention_removes_expired_evidence_and_caps_record_count() {
        let dir = TempDir::new().unwrap();
        let retention = RetentionPolicy {
            max_age_days: 1,
            max_records_per_table: 1_000,
            max_database_bytes: 16 * 1024 * 1024,
        };
        let mut store = Store::open(dir.path().join("state.db"), retention).unwrap();
        store
            .record_event(&Event {
                ts_ms: 1,
                kind: redoubt_core::EventKind::FileCreated {
                    path: "/tmp/old".into(),
                },
            })
            .unwrap();
        for index in 0..1_005 {
            store
                .record_decision(&Decision {
                    ts_ms: now_ms(),
                    verdict: Verdict::Allow,
                    score: 0.0,
                    confidence: 1.0,
                    reasons: vec![format!("decision {index}")],
                    source: DecisionSource::Rules,
                    escalate: false,
                    pid: None,
                })
                .unwrap();
        }
        store.enforce_retention().unwrap();
        let counts = store.counts().unwrap();
        assert_eq!(counts.events, 0);
        assert_eq!(counts.decisions, 1_000);
    }
}
