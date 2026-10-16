//! Optional AI moderation against a mock Liquid server and a real database.

mod common;

use axum::{Router, extract::State, routing::post};
use rbb::app::App;
use rbb::automod_ai::run;
use rbb::util::now;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct Mock {
    reply: Arc<Mutex<(u16, String)>>,
    calls: Arc<Mutex<u32>>,
}
fn body(spam: f64, abusive: f64, severe: f64) -> String {
    let regular = (1.0 - spam - abusive - severe).max(0.0);
    format!(
        r#"{{"model":"d1-ultra","answers":{{"category":{{"type":"choice","probabilities":{{"regular":{regular},"spam":{spam},"abusive":{abusive},"severe":{severe}}}}},"severe":{{"type":"noul","noul":{severe}}}}},"usage":{{"input_tokens":1,"output_tokens":0}}}}"#
    )
}
async fn start(reply: String) -> (String, Mock) {
    let mock = Mock {
        reply: Arc::new(Mutex::new((200, reply))),
        calls: Arc::new(Mutex::new(0)),
    };
    async fn h(State(m): State<Mock>) -> (axum::http::StatusCode, String) {
        *m.calls.lock().unwrap() += 1;
        let (c, b) = m.reply.lock().unwrap().clone();
        (axum::http::StatusCode::from_u16(c).unwrap(), b)
    }
    let app = Router::new()
        .route("/decide", post(h))
        .with_state(mock.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/decide", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, mock)
}
async fn setting(app: &App, k: &str, v: &str) {
    sqlx::query(
        "INSERT INTO settings (name,value) VALUES ($1,$2) ON CONFLICT (name) DO UPDATE SET value=$2",
    )
    .bind(k)
    .bind(v)
    .execute(&app.db)
    .await
    .unwrap();
}
async fn enable(app: &App, url: &str, mode: &str) {
    setting(app, "automod_ai_mode", mode).await;
    setting(app, "automod_ai_key", "liquid_test").await;
    setting(app, "automod_ai_url", url).await;
}
async fn member(app: &App, name: &str, postnum: i32) -> i32 {
    sqlx::query_scalar("INSERT INTO users (username,password,email,usergroup,regdate,postnum) VALUES ($1,'!',$2,2,$3,$4) RETURNING uid")
        .bind(name).bind(format!("{name}@invalid")).bind(now()).bind(postnum).fetch_one(&app.db).await.unwrap()
}
/// A thread with an opening post by `uid` plus one reply carrying `text`; returns (tid, first, reply).
async fn thread(app: &App, uid: i32, text: &str) -> (i32, i32, i32) {
    let tid: i32 = sqlx::query_scalar("INSERT INTO threads (fid,subject,uid,username,dateline) VALUES (3,'T',$1,'u',$2) RETURNING tid")
        .bind(uid).bind(now() - 5).fetch_one(&app.db).await.unwrap();
    let mut pids = vec![];
    for (i, m) in ["Opening post", text].iter().enumerate() {
        let pid: i32 = sqlx::query_scalar("INSERT INTO posts (tid,fid,uid,username,dateline,message) VALUES ($1,3,$2,'u',$3,$4) RETURNING pid")
            .bind(tid).bind(uid).bind(now() - 4 + i as i64).bind(m).fetch_one(&app.db).await.unwrap();
        pids.push(pid);
    }
    sqlx::query("UPDATE threads SET firstpost=$2 WHERE tid=$1")
        .bind(tid)
        .bind(pids[0])
        .execute(&app.db)
        .await
        .unwrap();
    // The opening post is not what these tests are about.
    sqlx::query("DELETE FROM automod_ai_queue WHERE pid=$1")
        .bind(pids[0])
        .execute(&app.db)
        .await
        .unwrap();
    (tid, pids[0], pids[1])
}
async fn vis(app: &App, pid: i32) -> i16 {
    sqlx::query_scalar("SELECT visible FROM posts WHERE pid=$1")
        .bind(pid)
        .fetch_one(&app.db)
        .await
        .unwrap()
}
async fn status(app: &App, pid: i32) -> Option<String> {
    sqlx::query_scalar(
        "SELECT status FROM automod_actions WHERE pid=$1 AND source='ai' ORDER BY id DESC LIMIT 1",
    )
    .bind(pid)
    .fetch_optional(&app.db)
    .await
    .unwrap()
}
async fn reports(app: &App, pid: i32) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM reportedcontent WHERE type='post' AND id=$1")
        .bind(pid)
        .fetch_one(&app.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn off_by_default_makes_no_calls_and_drains() {
    let t = test_app!();
    let (url, mock) = start(body(0.99, 0.0, 0.0)).await;
    setting(&t.app, "automod_ai_url", &url).await; // key and mode left unset
    let u = member(&t.app, "quiet", 0).await;
    let (_, _, reply) = thread(&t.app, u, "buy cheap pills").await;
    run(&t.app).await.unwrap();
    assert_eq!(*mock.calls.lock().unwrap(), 0);
    assert_eq!(vis(&t.app, reply).await, 1);
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automod_ai_queue")
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(queued, 0, "inactive mode drains the queue");
}

#[tokio::test]
async fn quarantines_confident_spam_and_undo_restores() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "newbie", 0).await;
    let (_, _, reply) = thread(&t.app, u, "buy cheap pills now").await;
    // Seeded with raw INSERTs, so start from consistent counters.
    rbb::ops::rebuild_all_counters(&t.app).await.unwrap();
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 0);
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("quarantined"));
    let id: i64 = sqlx::query_scalar("SELECT id FROM automod_actions WHERE pid=$1 AND source='ai'")
        .bind(reply)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert!(rbb::automod::undo(&t.app, id, 1).await.unwrap());
    assert_eq!(vis(&t.app, reply).await, 1);
    let errors = rbb::ops::check_counters(&t.app.db).await.unwrap();
    assert!(errors.is_empty(), "{errors:?}");
}

#[tokio::test]
async fn moderate_confidence_flags_without_hiding() {
    let t = test_app!();
    let (url, _m) = start(body(0.93, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "flagme", 0).await;
    let (_, _, reply) = thread(&t.app, u, "check my site").await;
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("flagged"));
    assert_eq!(reports(&t.app, reply).await, 1);
    let system: i32 = sqlx::query_scalar("SELECT uid FROM users WHERE is_system")
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    let by: i32 = sqlx::query_scalar("SELECT uid FROM reportedcontent WHERE type='post' AND id=$1")
        .bind(reply)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(by, system);
}

#[tokio::test]
async fn trusted_member_is_flag_only() {
    let t = test_app!();
    let (url, _m) = start(body(0.999, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "veteran", 500).await;
    let (_, _, reply) = thread(&t.app, u, "sounds like spam").await;
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("flagged"));
}

#[tokio::test]
async fn observe_records_but_never_acts() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "observe").await;
    let u = member(&t.app, "watched", 0).await;
    let (_, _, reply) = thread(&t.app, u, "spammy").await;
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("observed"));
    assert_eq!(reports(&t.app, reply).await, 0);
}

#[tokio::test]
async fn first_post_quarantine_hides_thread_and_undo_restores() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "opener", 0).await;
    let (tid, first, _) = thread(&t.app, u, "reply").await;
    sqlx::query("DELETE FROM automod_ai_queue")
        .execute(&t.app.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO automod_ai_queue (pid,queued_at) VALUES ($1,$2)")
        .bind(first)
        .bind(now())
        .execute(&t.app.db)
        .await
        .unwrap();
    run(&t.app).await.unwrap();
    let tvis: i16 = sqlx::query_scalar("SELECT visible FROM threads WHERE tid=$1")
        .bind(tid)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(tvis, 0);
    let id: i64 = sqlx::query_scalar(
        "SELECT id FROM automod_actions WHERE pid=$1 AND source='ai' AND status='quarantined'",
    )
    .bind(first)
    .fetch_one(&t.app.db)
    .await
    .unwrap();
    assert!(rbb::automod::undo(&t.app, id, 1).await.unwrap());
    let tvis: i16 = sqlx::query_scalar("SELECT visible FROM threads WHERE tid=$1")
        .bind(tid)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(tvis, 1);
}

#[tokio::test]
async fn staff_posts_are_never_sent_out() {
    let t = test_app!();
    let (url, mock) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let admin: i32 = sqlx::query_scalar("SELECT uid FROM users WHERE usergroup = 4 LIMIT 1")
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    let (_, _, reply) = thread(&t.app, admin, "staff post").await;
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert_eq!(
        *mock.calls.lock().unwrap(),
        0,
        "staff content is never sent out"
    );
}

#[tokio::test]
async fn api_errors_retry_and_never_act() {
    let t = test_app!();
    let (url, mock) = start("oops".into()).await;
    *mock.reply.lock().unwrap() = (503, "unavailable".into());
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "unlucky", 0).await;
    let (_, _, reply) = thread(&t.app, u, "buy pills").await;
    rbb::automod_ai::reset_breaker();
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert!(status(&t.app, reply).await.is_none());
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automod_ai_queue WHERE pid=$1")
        .bind(reply)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(queued, 1, "kept for a later retry");
    // Garbage that is valid HTTP 200 must not act either.
    *mock.reply.lock().unwrap() = (200, "{\"answers\":{}}".into());
    rbb::automod_ai::reset_breaker();
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 1);
    assert!(status(&t.app, reply).await.is_none());
}

#[tokio::test]
async fn edit_during_call_discards_result_and_reevaluates() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "editor", 0).await;
    let (_, _, reply) = thread(&t.app, u, "buy pills").await;
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT name,value FROM settings")
        .fetch_all(&t.app.db)
        .await
        .unwrap();
    let cfg = rbb::automod_ai::AiConfig::from_settings(&rbb::settings::Settings::from_rows(rows));
    // Simulate the race: the post is edited after the model was asked but before the verdict is applied.
    rbb::automod_ai::set_test_hook(
        &url,
        Some(Box::new({
            let db = t.app.db.clone();
            move || {
                let db = db.clone();
                Box::pin(async move {
                    sqlx::query("UPDATE posts SET message = 'edited text' WHERE pid = $1")
                        .bind(reply)
                        .execute(&db)
                        .await
                        .unwrap();
                })
            }
        })),
    );
    rbb::automod_ai::process(&t.app, &cfg, reply).await.unwrap();
    rbb::automod_ai::set_test_hook(&url, None);
    assert_eq!(
        vis(&t.app, reply).await,
        1,
        "stale verdict must not hide the edited post"
    );
    assert!(status(&t.app, reply).await.is_none());
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automod_ai_queue WHERE pid=$1")
        .bind(reply)
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert_eq!(queued, 1, "edited post stays queued for a fresh evaluation");
}

#[tokio::test]
async fn daily_cap_stops_calls() {
    let t = test_app!();
    let (url, mock) = start(body(0.0, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    setting(&t.app, "automod_ai_daily_cap", "1").await;
    let u = member(&t.app, "chatty", 0).await;
    thread(&t.app, u, "one").await;
    thread(&t.app, u, "two").await;
    run(&t.app).await.unwrap();
    assert_eq!(*mock.calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn rollback_restores_ai_quarantines_and_switches_ai_off() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "rolled", 0).await;
    let (_, _, reply) = thread(&t.app, u, "spam spam").await;
    rbb::ops::rebuild_all_counters(&t.app).await.unwrap();
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 0);
    let c = t.login_as(1).await;
    sqlx::query("UPDATE logins SET acp_verified = $1 WHERE uid = 1")
        .bind(now())
        .execute(&t.app.db)
        .await
        .unwrap();
    let page = c.get("/admin/automod").await;
    assert!(
        page.body.contains("AI moderation"),
        "page mentions the AI stage"
    );
    assert!(
        page.body.contains("AI: spam"),
        "decision list shows the AI reason"
    );
    let rev: i64 = sqlx::query_scalar("SELECT revision FROM automod_config WHERE id=1")
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    let r = c
        .post_form("/admin/automod/rollback", &[("revision", &rev.to_string())])
        .await;
    assert!(r.status.is_redirection(), "{}", r.status);
    assert_eq!(vis(&t.app, reply).await, 1);
    let mode: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE name='automod_ai_mode'")
            .fetch_one(&t.app.db)
            .await
            .unwrap();
    assert_eq!(mode, "off");
}

async fn live_config(app: &App) -> rbb::automod_ai::AiConfig {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT name,value FROM settings")
        .fetch_all(&app.db)
        .await
        .unwrap();
    rbb::automod_ai::AiConfig::from_settings(&rbb::settings::Settings::from_rows(rows))
}
async fn queued(app: &App, pid: i32) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM automod_ai_queue WHERE pid=$1")
        .bind(pid)
        .fetch_one(&app.db)
        .await
        .unwrap()
}
fn hook(
    db: sqlx::PgPool,
    sql: &'static str,
    arg: Option<i32>,
) -> Box<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>
{
    Box::new(move || {
        let db = db.clone();
        Box::pin(async move {
            let q = sqlx::query(sql);
            let q = if let Some(a) = arg { q.bind(a) } else { q };
            q.execute(&db).await.unwrap();
        })
    })
}

#[tokio::test]
async fn edit_during_a_no_action_call_keeps_the_requeue() {
    let t = test_app!();
    let (url, _m) = start(body(0.0, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "sneaky", 0).await;
    let (_, _, reply) = thread(&t.app, u, "perfectly nice").await;
    let cfg = live_config(&t.app).await;
    // The clean text is judged fine while the author swaps in spam.
    rbb::automod_ai::set_test_hook(
        &url,
        Some(hook(
            t.app.db.clone(),
            "UPDATE posts SET message = 'buy cheap pills' WHERE pid = $1",
            Some(reply),
        )),
    );
    rbb::automod_ai::process(&t.app, &cfg, reply).await.unwrap();
    rbb::automod_ai::set_test_hook(&url, None);
    assert_eq!(
        queued(&t.app, reply).await,
        1,
        "the edit must be judged too"
    );
}

#[tokio::test]
async fn switching_off_during_a_call_discards_the_verdict() {
    let t = test_app!();
    let (url, _m) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "unlucky2", 0).await;
    let (_, _, reply) = thread(&t.app, u, "buy pills").await;
    let cfg = live_config(&t.app).await;
    rbb::automod_ai::set_test_hook(
        &url,
        Some(hook(
            t.app.db.clone(),
            "UPDATE settings SET value = 'off' WHERE name = 'automod_ai_mode' AND $1 > 0",
            Some(1),
        )),
    );
    rbb::automod_ai::process(&t.app, &cfg, reply).await.unwrap();
    rbb::automod_ai::set_test_hook(&url, None);
    assert_eq!(vis(&t.app, reply).await, 1, "off means off, even mid-run");
    assert!(status(&t.app, reply).await.is_none());
}

#[tokio::test]
async fn a_flagged_post_is_judged_again_after_an_edit() {
    let t = test_app!();
    let (url, mock) = start(body(0.93, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "escalator", 0).await;
    let (_, _, reply) = thread(&t.app, u, "check my site").await;
    run(&t.app).await.unwrap();
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("flagged"));
    *mock.reply.lock().unwrap() = (200, body(0.995, 0.0, 0.0));
    sqlx::query("UPDATE posts SET message = 'BUY NOW cheap pills' WHERE pid = $1")
        .bind(reply)
        .execute(&t.app.db)
        .await
        .unwrap();
    run(&t.app).await.unwrap();
    assert_eq!(vis(&t.app, reply).await, 0);
    assert_eq!(status(&t.app, reply).await.as_deref(), Some("quarantined"));
}

#[tokio::test]
async fn the_same_post_version_is_never_flagged_twice() {
    let t = test_app!();
    let (url, _m) = start(body(0.93, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    let u = member(&t.app, "twice", 0).await;
    let (_, _, reply) = thread(&t.app, u, "check my site").await;
    run(&t.app).await.unwrap();
    // Another node (or a manual run) picks up the same row for the same version of the post.
    sqlx::query("INSERT INTO automod_ai_queue (pid,queued_at) VALUES ($1,$2)")
        .bind(reply)
        .bind(now())
        .execute(&t.app.db)
        .await
        .unwrap();
    run(&t.app).await.unwrap();
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM automod_actions WHERE pid=$1 AND source='ai'")
            .bind(reply)
            .fetch_one(&t.app.db)
            .await
            .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn posts_in_forums_members_cannot_read_are_never_sent_out() {
    let t = test_app!();
    let (url, mock) = start(body(0.99, 0.0, 0.0)).await;
    enable(&t.app, &url, "live").await;
    sqlx::query("INSERT INTO forumpermissions (fid, gid, perms) VALUES (3, 2, '{\"canview\":false}') ON CONFLICT (fid, gid) DO UPDATE SET perms = EXCLUDED.perms")
        .execute(&t.app.db)
        .await
        .unwrap();
    t.app.invalidate(&["forums", "forumperms"]).await.unwrap();
    let u = member(&t.app, "insider", 0).await;
    let (_, _, reply) = thread(&t.app, u, "staff-only chatter").await;
    run(&t.app).await.unwrap();
    assert_eq!(*mock.calls.lock().unwrap(), 0, "private text stays private");
    assert_eq!(vis(&t.app, reply).await, 1);
    assert_eq!(queued(&t.app, reply).await, 0);
}
