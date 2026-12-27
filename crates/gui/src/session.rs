use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use axum::http::{HeaderMap, HeaderValue, header};

const WINDOW: Duration = Duration::from_secs(300);
const BLOCK: Duration = Duration::from_secs(60);
const MAX_FAILURES: u32 = 5;

struct Attempts {
    failures: u32,
    started: Instant,
    blocked_until: Option<Instant>,
}

pub struct LoginLimiter {
    attempts: HashMap<String, Attempts>,
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self {
            attempts: HashMap::new(),
        }
    }

    pub fn allowed(&mut self, key: &str) -> bool {
        self.prune(key);
        self.attempts.get(key).is_none_or(|attempt| {
            attempt
                .blocked_until
                .is_none_or(|blocked| blocked <= Instant::now())
        })
    }

    pub fn failed(&mut self, key: &str) {
        self.prune(key);
        let attempt = self
            .attempts
            .entry(key.to_owned())
            .or_insert_with(|| Attempts {
                failures: 0,
                started: Instant::now(),
                blocked_until: None,
            });
        attempt.failures = attempt.failures.saturating_add(1);
        if attempt.failures >= MAX_FAILURES {
            attempt.blocked_until = Some(Instant::now() + BLOCK);
            attempt.failures = 0;
            attempt.started = Instant::now();
        }
    }

    pub fn succeeded(&mut self, key: &str) {
        self.attempts.remove(key);
    }

    fn prune(&mut self, key: &str) {
        let now = Instant::now();
        self.attempts.retain(|_, attempt| {
            attempt.blocked_until.is_some_and(|blocked| blocked > now)
                || now.duration_since(attempt.started) < WINDOW
        });
        if self.attempts.len() > 4096 {
            self.attempts.clear();
        }
        let _ = key;
    }
}

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == "usque_session")
        .map(|(_, value)| value.to_owned())
}

pub fn session_cookie(token: &str, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "usque_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800{secure}"
    ))
    .expect("session cookie contains only safe characters")
}

pub fn clear_cookie(secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "usque_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
    ))
    .expect("static cookie")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_failures_temporarily_block_login() {
        let mut limiter = LoginLimiter::new();
        for _ in 0..MAX_FAILURES {
            assert!(limiter.allowed("user"));
            limiter.failed("user");
        }
        assert!(!limiter.allowed("user"));
        limiter.succeeded("user");
        assert!(limiter.allowed("user"));
    }

    #[test]
    fn extracts_only_the_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("other=value; usque_session=abc123"),
        );
        assert_eq!(cookie_token(&headers).as_deref(), Some("abc123"));
    }
}
