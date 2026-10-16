//! Optional model-assisted moderation (Liquid AI d1-ultra). Off by default; it does nothing
//! unless an admin switches it on and supplies a key.
use crate::settings::Settings;
use serde::Deserialize;
use std::{collections::HashMap, time::Duration};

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
