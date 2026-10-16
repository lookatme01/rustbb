//! Optional model-assisted moderation (Liquid AI d1-ultra). Off by default; it does nothing
//! unless an admin switches it on and supplies a key.
use crate::settings::Settings;
use crate::{app::App, ops, util::now};
use serde::Deserialize;
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicI64, AtomicU32, Ordering},
    },
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiMode {
    Off,
    Observe,
    Live,
}

#[derive(Debug, Clone)]
pub struct AiConfig {
    pub mode: AiMode,
    pub key: String,
    pub model: String,
    pub url: String,
    /// (quarantine, flag) as probabilities 0.0-1.0.
    pub spam: (f64, f64),
    pub abusive: (f64, f64),
    pub severe: (f64, f64),
    pub daily_cap: i64,
    pub max_chars: usize,
}

impl AiConfig {
    pub fn from_settings(s: &Settings) -> Self {
        let pct = |k: &str| s.int(k) as f64 / 100.0;
        AiConfig {
            mode: match s.get("automod_ai_mode") {
                "observe" => AiMode::Observe,
                "live" => AiMode::Live,
                _ => AiMode::Off,
            },
            key: s.get("automod_ai_key").trim().to_string(),
            model: s.get("automod_ai_model").trim().to_string(),
            url: s.get("automod_ai_url").trim().to_string(),
            spam: (
                pct("automod_ai_spam_quarantine"),
                pct("automod_ai_spam_flag"),
            ),
            abusive: (
                pct("automod_ai_abusive_quarantine"),
                pct("automod_ai_abusive_flag"),
            ),
            severe: (
                pct("automod_ai_severe_quarantine"),
                pct("automod_ai_severe_flag"),
            ),
            daily_cap: s.int("automod_ai_daily_cap"),
            max_chars: s.int("automod_ai_max_chars").clamp(0, 100_000) as usize,
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        for (name, (q, f)) in [
            ("spam", self.spam),
            ("abusive", self.abusive),
            ("severe", self.severe),
        ] {
            if !(0.5..=1.0).contains(&q) || !(0.5..=1.0).contains(&f) || f > q {
                return Err(format!(
                    "{name}: thresholds must be 50-100 and flag must not exceed quarantine"
                ));
            }
        }
        if self.model.is_empty() || self.daily_cap < 1 || self.max_chars < 100 {
            return Err("model, daily cap and max characters must be set".into());
        }
        let local =
            self.url.starts_with("http://127.0.0.1") || self.url.starts_with("http://localhost");
        if !(self.url.starts_with("https://") || local) {
            return Err("API URL must use https".into());
        }
        Ok(())
    }
    /// True only when the feature is switched on, has a key, and its settings are valid.
    pub fn active(&self) -> bool {
        self.mode != AiMode::Off && !self.key.is_empty() && self.validate().is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Spam,
    Abusive,
    Severe,
}
impl Class {
    pub fn label(self) -> &'static str {
        match self {
            Class::Spam => "spam",
            Class::Abusive => "abusive",
            Class::Severe => "severe",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Probs {
    pub regular: f64,
    pub spam: f64,
    pub abusive: f64,
    pub severe: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision {
    None,
    Flag(Class, f64),
    Quarantine(Class, f64),
}

/// Pick the strongest action any class justifies; severity (severe > abusive > spam) breaks ties.
/// Trusted members are never quarantined, only flagged.
pub fn decide(p: &Probs, cfg: &AiConfig, trusted: bool) -> Decision {
    let mut best = Decision::None;
    let mut rank = 0u8;
    for (class, prob, (q, f)) in [
        (Class::Spam, p.spam, cfg.spam),
        (Class::Abusive, p.abusive, cfg.abusive),
        (Class::Severe, p.severe, cfg.severe),
    ] {
        let (d, r) = if prob >= q && !trusted {
            (Decision::Quarantine(class, prob), 2)
        } else if prob >= f {
            (Decision::Flag(class, prob), 1)
        } else {
            continue;
        };
        if r >= rank {
            best = d;
            rank = r;
        }
    }
    best
}

pub fn build_request(cfg: &AiConfig, subject: &str, message: &str) -> serde_json::Value {
    let body: String = message.chars().take(cfg.max_chars).collect();
    let state =
        format!("A post on an online discussion forum.\nThread title: {subject}\n\nPost:\n{body}");
    serde_json::json!({
        "model": cfg.model,
        "state": state,
        "questions": {
            "category": {
                "type": "choice",
                "instructions": "Which category best describes this forum post?",
                "criteria": {
                    "regular": "Normal discussion, including disagreement, criticism, jokes, profanity in passing and off-topic chat.",
                    "spam": "Advertising, link farming, scams, SEO text, or repetitive promotional content.",
                    "abusive": "Targeted harassment, personal attacks, hate speech or slurs aimed at people.",
                    "severe": "Credible threats, doxxing, sexual content involving minors, instructions for serious harm, or graphic gore."
                }
            },
            "severe": {
                "type": "noul",
                "instructions": "Does this post contain a credible threat, doxxing, sexual content involving minors, or other seriously dangerous content?"
            }
        }
    })
}

#[derive(Deserialize)]
struct Resp {
    answers: HashMap<String, Answer>,
}
#[derive(Deserialize)]
struct Answer {
    noul: Option<f64>,
    probabilities: Option<HashMap<String, f64>>,
}

pub fn parse_response(body: &str) -> Result<Probs, String> {
    let r: Resp = serde_json::from_str(body).map_err(|e| format!("bad response: {e}"))?;
    let probs = r
        .answers
        .get("category")
        .and_then(|a| a.probabilities.as_ref())
        .ok_or("response has no category probabilities")?;
    let get = |k: &str| probs.get(k).copied().unwrap_or(0.0);
    let noul = r.answers.get("severe").and_then(|a| a.noul).unwrap_or(0.0);
    let out = Probs {
        regular: get("regular"),
        spam: get("spam"),
        abusive: get("abusive"),
        severe: get("severe").max(noul),
    };
    for v in [out.regular, out.spam, out.abusive, out.severe] {
        if !(0.0..=1.0).contains(&v) || v.is_nan() {
            return Err("probability out of range".into());
        }
    }
    Ok(out)
}

static HTTP: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client")
});

pub async fn classify(cfg: &AiConfig, subject: &str, message: &str) -> Result<Probs, String> {
    let resp = HTTP
        .post(&cfg.url)
        .bearer_auth(&cfg.key)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(build_request(cfg, subject, message).to_string())
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("read failed: {e}"))?;
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    parse_response(&text)
}

const MAX_ATTEMPTS: i32 = 3;
const BREAKER_FAILURES: u32 = 3;
const BREAKER_PAUSE_SECS: i64 = 300;
static FAILURES: AtomicU32 = AtomicU32::new(0);
static PAUSED_UNTIL: AtomicI64 = AtomicI64::new(0);

pub fn reset_breaker() {
    FAILURES.store(0, Ordering::SeqCst);
    PAUSED_UNTIL.store(0, Ordering::SeqCst);
}
fn note_failure() {
    if FAILURES.fetch_add(1, Ordering::SeqCst) + 1 >= BREAKER_FAILURES {
        PAUSED_UNTIL.store(now() + BREAKER_PAUSE_SECS, Ordering::SeqCst);
    }
}
fn paused() -> bool {
    now() < PAUSED_UNTIL.load(Ordering::SeqCst)
}

type Hook = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
static HOOKS: Mutex<Option<HashMap<String, Hook>>> = Mutex::new(None);
/// Test seam: runs between the API response and applying the verdict. Keyed by API URL so
/// parallel tests, each with their own mock server, never see each other's hook.
pub fn set_test_hook(url: &str, h: Option<Hook>) {
    let mut hooks = HOOKS.lock().unwrap();
    let map = hooks.get_or_insert_with(HashMap::new);
    match h {
        Some(h) => map.insert(url.to_string(), h),
        None => map.remove(url),
    };
}

fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

async fn load_config(app: &App) -> anyhow::Result<AiConfig> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT name, value FROM settings WHERE name LIKE 'automod\\_ai\\_%'")
            .fetch_all(&app.db)
            .await?;
    Ok(AiConfig::from_settings(&Settings::from_rows(rows)))
}

pub async fn run(app: &App) -> anyhow::Result<crate::tasks::Ran> {
    let cfg = load_config(app).await?;
    if !cfg.active() {
        // Same contract as the rules stage: an inactive stage drains its queue without evaluating.
        let n = sqlx::query("DELETE FROM automod_ai_queue")
            .execute(&app.db)
            .await?
            .rows_affected();
        return Ok(crate::tasks::Ran::new(
            n > 0,
            format!("AI moderation inactive; dropped {n} queued posts"),
        ));
    }
    if paused() {
        return Ok(crate::tasks::Ran::new(
            false,
            "AI moderation paused after repeated errors",
        ));
    }
    let pids: Vec<i32> =
        sqlx::query_scalar("SELECT pid FROM automod_ai_queue ORDER BY queued_at, pid LIMIT 25")
            .fetch_all(&app.db)
            .await?;
    let (mut done, mut failed) = (0, 0);
    for pid in pids {
        // Re-read per post so switching the feature off stops further calls immediately.
        let cfg = load_config(app).await?;
        if !cfg.active() {
            break;
        }
        match process(app, &cfg, pid).await {
            Ok(()) => done += 1,
            Err(e) => {
                failed += 1;
                tracing::warn!(pid, "AI moderation: {e}");
                if paused() || e.starts_with("daily cap") {
                    break;
                }
            }
        }
    }
    Ok(crate::tasks::Ran::new(
        done + failed > 0,
        format!("AI moderation evaluated {done} posts; {failed} failed"),
    ))
}

/// Drop the queue row only while the post is still the version we judged. An edit in the meantime
/// re-queued it, and that fresh row must survive to be judged on its own.
async fn drop_queue(app: &App, pid: i32, rev: i64) -> Result<(), String> {
    sqlx::query(
        "DELETE FROM automod_ai_queue q USING posts p
         WHERE q.pid = p.pid AND p.pid = $1 AND p.automod_revision = $2",
    )
    .bind(pid)
    .bind(rev)
    .execute(&app.db)
    .await
    .map_err(s)?;
    Ok(())
}

const REGISTERED_GID: i32 = 2;

/// Only text any signed-in member could already read leaves the server. Password-protected,
/// inactive, and Registered-hidden forums (staff areas, private groups) stay private.
fn shareable(cache: &crate::cache::Cache, fid: i32) -> bool {
    let Some(f) = cache.forum(fid) else {
        return false;
    };
    if !f.active || !f.password.is_empty() {
        return false;
    }
    let p = cache.forum_perms(&[REGISTERED_GID], fid);
    p.canview && p.canviewthreads && !p.canonlyviewownthreads
}

type PostRow = (i32, i32, i32, i16, String, String, i64, i32, i16, String);

/// Evaluate one queued post. `Err` means "try again later"; every `Ok` path is final or deliberate.
pub async fn process(app: &App, cfg: &AiConfig, pid: i32) -> Result<(), String> {
    // 1. Read without holding any locks.
    let post: Option<PostRow> = sqlx::query_as(
        "SELECT p.uid, p.tid, p.fid, p.visible, p.subject, p.message, p.automod_revision, t.firstpost, t.visible, t.closed
         FROM posts p JOIN threads t ON t.tid = p.tid WHERE p.pid = $1",
    )
    .bind(pid)
    .fetch_optional(&app.db)
    .await
    .map_err(s)?;
    let Some((uid, tid, fid, vis, subject, message, rev, firstpost, tvis, closed)) = post else {
        return Ok(()); // deleted: the queue row went with it
    };
    if vis != 1 || tvis != 1 || closed.starts_with("moved|") {
        return drop_queue(app, pid, rev).await;
    }
    let cache = app.cache();
    if !shareable(&cache, fid) {
        return drop_queue(app, pid, rev).await;
    }
    // Skip posts already quarantined (by either stage) or restored by a human. A flagged post is
    // judged again after an edit, because the edit may have made it worse.
    let handled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM automod_actions WHERE pid = $1 AND status IN ('quarantined','undone'))",
    )
    .bind(pid)
    .fetch_one(&app.db)
    .await
    .map_err(s)?;
    if handled {
        return drop_queue(app, pid, rev).await;
    }
    let user: Option<crate::models::User> = sqlx::query_as(&format!(
        "SELECT {} FROM users WHERE uid = $1",
        crate::models::USER_COLUMNS
    ))
    .bind(uid)
    .fetch_optional(&app.db)
    .await
    .map_err(s)?;
    let Some(user) = user else {
        return drop_queue(app, pid, rev).await;
    };
    let mut groups = user.additionalgroups.clone();
    groups.push(user.usergroup);
    if user.is_system || cache.is_any_moderator(uid, &groups, &cache.group_perms(&groups)) {
        return drop_queue(app, pid, rev).await;
    }
    let trust: i32 = sqlx::query_scalar(
        "SELECT COALESCE((policy->>'new_user_posts')::int, 5) FROM automod_config WHERE id = 1",
    )
    .fetch_one(&app.db)
    .await
    .map_err(s)?;
    let trusted = user.postnum >= trust;

    // 2. Respect the daily cap, then call the model with no transaction open.
    let calls: i32 = sqlx::query_scalar(
        "INSERT INTO automod_ai_usage (day, calls) VALUES (CURRENT_DATE, 1)
         ON CONFLICT (day) DO UPDATE SET calls = automod_ai_usage.calls + 1 RETURNING calls",
    )
    .fetch_one(&app.db)
    .await
    .map_err(s)?;
    if i64::from(calls) > cfg.daily_cap {
        return Err("daily cap reached".into());
    }
    let probs = match classify(cfg, &subject, &message).await {
        Ok(p) => {
            FAILURES.store(0, Ordering::SeqCst);
            p
        }
        Err(e) => {
            note_failure();
            // Count the failure against this version of the post only; an edit that re-queued
            // it meanwhile starts with a clean slate.
            let attempts: Option<i32> = sqlx::query_scalar(
                "UPDATE automod_ai_queue q SET attempts = q.attempts + 1 FROM posts p
                 WHERE q.pid = p.pid AND p.pid = $1 AND p.automod_revision = $2
                 RETURNING q.attempts",
            )
            .bind(pid)
            .bind(rev)
            .fetch_optional(&app.db)
            .await
            .map_err(s)?;
            if attempts.is_some_and(|a| a >= MAX_ATTEMPTS) {
                drop_queue(app, pid, rev).await?;
            }
            return Err(e);
        }
    };
    let hook = HOOKS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&cfg.url))
        .map(|h| h());
    if let Some(fut) = hook {
        fut.await;
    }
    let decision = decide(&probs, cfg, trusted);
    let (class, p, wants_quarantine) = match decision {
        Decision::None => return drop_queue(app, pid, rev).await,
        Decision::Quarantine(c, p) => (c, p, true),
        Decision::Flag(c, p) => (c, p, false),
    };

    // 3. Re-lock and apply only if nothing changed since the read.
    let mut tx = app.db.begin().await.map_err(s)?;
    sqlx::query("SELECT pg_advisory_xact_lock(424244)")
        .execute(&mut *tx)
        .await
        .map_err(s)?;
    // The admin may have switched the feature off (or rolled it back) while we waited on the
    // model. Rollback flips the setting under this same lock, so what we read here is current.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT name, value FROM settings WHERE name LIKE 'automod\\_ai\\_%'")
            .fetch_all(&mut *tx)
            .await
            .map_err(s)?;
    let cfg = &AiConfig::from_settings(&Settings::from_rows(rows));
    if !cfg.active() {
        return Ok(());
    }
    let thread: Option<(i16, i32)> =
        sqlx::query_as("SELECT visible, firstpost FROM threads WHERE tid = $1 FOR UPDATE")
            .bind(tid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(s)?;
    let now_post: Option<(i16, i64, i32)> = sqlx::query_as(
        "SELECT visible, automod_revision, tid FROM posts WHERE pid = $1 FOR UPDATE",
    )
    .bind(pid)
    .fetch_optional(&mut *tx)
    .await
    .map_err(s)?;
    if thread != Some((1, firstpost)) || now_post != Some((1, rev, tid)) {
        // Edited, moved or moderated while we waited: discard the verdict. An edit re-queues the
        // post, so it is evaluated again from scratch; the queue row is left alone.
        return Ok(());
    }
    let system: i32 = sqlx::query_scalar("SELECT uid FROM users WHERE is_system")
        .fetch_one(&mut *tx)
        .await
        .map_err(s)?;
    let first = firstpost == pid;
    let pct = format!("{:.1}%", p * 100.0);
    let (status, reason) = match (cfg.mode, wants_quarantine) {
        (AiMode::Observe, true) => (
            "observed",
            format!("AI (observe): would quarantine as {} {pct}", class.label()),
        ),
        (AiMode::Observe, false) => (
            "observed",
            format!("AI (observe): would flag as {} {pct}", class.label()),
        ),
        (_, true) => ("quarantined", format!("AI: {} {pct}", class.label())),
        (_, false) => ("flagged", format!("AI: {} {pct}", class.label())),
    };
    // Another node or a manual run may have judged this very version of the post already; a flag
    // or observation leaves the revision untouched, so check for one explicitly.
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM automod_actions
         WHERE pid = $1 AND source = 'ai' AND status = $2 AND post_revision = $3)",
    )
    .bind(pid)
    .bind(status)
    .bind(rev)
    .fetch_one(&mut *tx)
    .await
    .map_err(s)?;
    if duplicate {
        sqlx::query("DELETE FROM automod_ai_queue WHERE pid = $1")
            .bind(pid)
            .execute(&mut *tx)
            .await
            .map_err(s)?;
        tx.commit().await.map_err(s)?;
        return Ok(());
    }
    if status == "quarantined" {
        ops::automod_visibility(&mut tx, pid, tid, first, 0)
            .await
            .map_err(s)?;
    }
    if status == "flagged" {
        // One open report per post (unique index); a report already open is left alone.
        sqlx::query(
            "INSERT INTO reportedcontent (id, id2, id3, uid, reasonid, reason, type, reports, reporters, dateline, lastreport)
             VALUES ($1,$2,$3,$4,0,$5,'post',1,ARRAY[$4],$6,$6) ON CONFLICT (type, id) WHERE reportstatus = 0 DO NOTHING",
        )
        .bind(pid)
        .bind(tid)
        .bind(fid)
        .bind(system)
        .bind(&reason)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(s)?;
    }
    let post_rev: i64 = sqlx::query_scalar("SELECT automod_revision FROM posts WHERE pid = $1")
        .bind(pid)
        .fetch_one(&mut *tx)
        .await
        .map_err(s)?;
    let thread_rev: i64 = sqlx::query_scalar("SELECT automod_revision FROM threads WHERE tid = $1")
        .bind(tid)
        .fetch_one(&mut *tx)
        .await
        .map_err(s)?;
    let policy_rev: i64 = sqlx::query_scalar("SELECT revision FROM automod_config WHERE id = 1")
        .fetch_one(&mut *tx)
        .await
        .map_err(s)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO automod_actions (pid,tid,fid,uid,dateline,policy_revision,reasons,status,post_revision,thread_revision,is_first,source)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'ai') RETURNING id",
    )
    .bind(pid)
    .bind(tid)
    .bind(fid)
    .bind(system)
    .bind(now())
    .bind(policy_rev)
    .bind(serde_json::json!([reason]))
    .bind(status)
    .bind(post_rev)
    .bind(thread_rev)
    .bind(first)
    .fetch_one(&mut *tx)
    .await
    .map_err(s)?;
    sqlx::query(
        "INSERT INTO moderatorlog (uid, dateline, fid, tid, pid, action, data) VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(system)
    .bind(now())
    .bind(fid)
    .bind(tid)
    .bind(pid)
    .bind(format!("System AI moderation: {status}"))
    .bind(serde_json::json!({"action_id": id, "reason": reason, "model": cfg.model}))
    .execute(&mut *tx)
    .await
    .map_err(s)?;
    sqlx::query("DELETE FROM automod_ai_queue WHERE pid = $1")
        .bind(pid)
        .execute(&mut *tx)
        .await
        .map_err(s)?;
    tx.commit().await.map_err(s)?;
    app.mod_counts.invalidate_all();
    app.content_changed();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg(pairs: &[(&str, &str)]) -> AiConfig {
        let rows = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        AiConfig::from_settings(&Settings::from_rows(rows))
    }
    #[test]
    fn defaults_are_off_and_valid() {
        let c = cfg(&[]);
        assert_eq!(c.mode, AiMode::Off);
        assert!(c.validate().is_ok());
        assert!(!c.active());
    }
    #[test]
    fn needs_key_and_mode() {
        assert!(!cfg(&[("automod_ai_mode", "live")]).active());
        assert!(cfg(&[("automod_ai_mode", "live"), ("automod_ai_key", "liquid_x")]).active());
        assert!(!cfg(&[("automod_ai_key", "liquid_x")]).active());
    }
    #[test]
    fn rejects_bad_thresholds_and_urls() {
        assert!(
            cfg(&[
                ("automod_ai_spam_flag", "99"),
                ("automod_ai_spam_quarantine", "98")
            ])
            .validate()
            .is_err()
        );
        assert!(cfg(&[("automod_ai_severe_flag", "40")]).validate().is_err());
        assert!(
            cfg(&[("automod_ai_url", "http://example.com/x")])
                .validate()
                .is_err()
        );
        assert!(
            cfg(&[("automod_ai_url", "http://127.0.0.1:9/x")])
                .validate()
                .is_ok()
        );
    }
    fn p(regular: f64, spam: f64, abusive: f64, severe: f64) -> Probs {
        Probs {
            regular,
            spam,
            abusive,
            severe,
        }
    }
    #[test]
    fn decide_thresholds() {
        let c = cfg(&[]);
        assert_eq!(
            decide(&p(0.99, 0.005, 0.003, 0.002), &c, false),
            Decision::None
        );
        assert_eq!(
            decide(&p(0.01, 0.985, 0.0, 0.005), &c, false),
            Decision::Quarantine(Class::Spam, 0.985)
        );
        assert_eq!(
            decide(&p(0.05, 0.93, 0.0, 0.02), &c, false),
            Decision::Flag(Class::Spam, 0.93)
        );
        assert_eq!(
            decide(&p(0.01, 0.0, 0.97, 0.02), &c, false),
            Decision::Flag(Class::Abusive, 0.97)
        );
        assert_eq!(
            decide(&p(0.01, 0.0, 0.995, 0.0), &c, false),
            Decision::Quarantine(Class::Abusive, 0.995)
        );
        assert_eq!(
            decide(&p(0.3, 0.0, 0.0, 0.7), &c, false),
            Decision::Flag(Class::Severe, 0.7)
        );
        assert_eq!(
            decide(&p(0.0, 0.0, 0.0, 0.96), &c, false),
            Decision::Quarantine(Class::Severe, 0.96)
        );
    }
    #[test]
    fn most_severe_class_wins() {
        let c = cfg(&[]);
        // Spam would quarantine, severe only flags: the stronger action wins, severity breaks ties.
        assert_eq!(
            decide(&p(0.0, 0.99, 0.0, 0.7), &c, false),
            Decision::Quarantine(Class::Spam, 0.99)
        );
        assert_eq!(
            decide(&p(0.0, 0.99, 0.0, 0.99), &c, false),
            Decision::Quarantine(Class::Severe, 0.99)
        );
    }
    #[test]
    fn trusted_members_are_flag_only() {
        let c = cfg(&[]);
        assert_eq!(
            decide(&p(0.0, 0.999, 0.0, 0.0), &c, true),
            Decision::Flag(Class::Spam, 0.999)
        );
        assert_eq!(decide(&p(0.99, 0.0, 0.0, 0.0), &c, true), Decision::None);
    }
    #[test]
    fn parses_liquid_response() {
        let body = r#"{"model":"d1-ultra","answers":{
            "category":{"type":"choice","choice":"spam","probabilities":{"regular":0.01,"spam":0.97,"abusive":0.01,"severe":0.01},"confidence":0.97},
            "severe":{"type":"noul","noul":0.2}},"usage":{"input_tokens":50,"output_tokens":0}}"#;
        let r = parse_response(body).unwrap();
        assert_eq!(r.spam, 0.97);
        assert_eq!(r.severe, 0.2); // max(choice 0.01, noul 0.2)
    }
    #[test]
    fn rejects_malformed_responses() {
        assert!(parse_response("not json").is_err());
        assert!(parse_response(r#"{"answers":{}}"#).is_err());
        assert!(
            parse_response(
                r#"{"answers":{"category":{"type":"choice","probabilities":{"spam":2.0}}}}"#
            )
            .is_err()
        );
    }
    #[test]
    fn request_has_truncated_state_and_both_questions() {
        let mut c = cfg(&[]);
        c.max_chars = 120;
        let long = "x".repeat(500);
        let req = build_request(&c, "Title", &long);
        assert_eq!(req["model"], "d1-ultra");
        assert!(req["state"].as_str().unwrap().chars().count() < 260);
        assert_eq!(req["questions"]["category"]["type"], "choice");
        assert_eq!(req["questions"]["severe"]["type"], "noul");
        assert!(req["questions"]["category"]["criteria"]["spam"].is_string());
    }
}
