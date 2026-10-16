//! Optional model-assisted moderation (Liquid AI d1-ultra). Off by default; it does nothing
//! unless an admin switches it on and supplies a key.
use crate::settings::Settings;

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
}
