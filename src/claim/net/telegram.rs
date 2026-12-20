//! Telegram alerts. The bot token is read from a 0600 config file at send time and never
//! stored on the notifier.
//!
//! The solver sends only the fixed texts of [`FixedAlert`]: no key, code, address, transaction,
//! path or error text ever enters an alert.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;

use crate::claim::code::ClaimCode;
use crate::claim::memory::secure_zero;
use crate::claim::net::allowlist::{self, Method};
use crate::claim::net::error::NetError;
use crate::claim::net::http::Transport;

const TIMEOUT_SECS: u64 = 30;
const TEST_ALERT_TEXT: &str = "PUZZLE #71 – Alarmtest, kein Treffer";

/// Verified hit is durably stored.
pub const ALERT_HIT_SAVED: &str =
    "PUZZLE #71: verifizierter Treffer lokal gespeichert. Dashboard am Mini öffnen.";
/// Verified hit exists but storing it failed (first failure; retries continue silently).
pub const ALERT_HIT_PERSIST_FAILING: &str =
    "PUZZLE #71: verifizierter Treffer, Speichern scheitert. Sofort Mini prüfen.";
/// The search stopped because of a fatal error.
pub const ALERT_SEARCH_HALTED: &str = "PUZZLE #71: Suche angehalten (Fehler). Log am Mini prüfen.";
/// Restart with an already existing verified hit (throttled by the caller).
pub const ALERT_HIT_REMINDER: &str =
    "PUZZLE #71: Neustart mit vorhandenem verifiziertem Treffer. Dashboard am Mini öffnen.";

/// The complete set of texts the solver may send. Each text is a constant and carries no
/// secret, address, path or error detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedAlert {
    HitSaved,
    HitPersistFailing,
    SearchHalted,
    HitReminder,
}

impl FixedAlert {
    pub const fn text(self) -> &'static str {
        match self {
            FixedAlert::HitSaved => ALERT_HIT_SAVED,
            FixedAlert::HitPersistFailing => ALERT_HIT_PERSIST_FAILING,
            FixedAlert::SearchHalted => ALERT_SEARCH_HALTED,
            FixedAlert::HitReminder => ALERT_HIT_REMINDER,
        }
    }
}

/// Sends the one-time claim code to the owner. Implementations must never include the key,
/// public key, or transaction.
pub trait Notifier {
    fn send_hit_alert(&self, code: &ClaimCode) -> Result<(), NetError>;
}

/// Telegram `sendMessage` notifier. `config_path` is supplied by phase 3; it is not hardcoded.
pub struct TelegramNotifier<T: Transport> {
    transport: T,
    config_path: PathBuf,
}

impl<T: Transport> TelegramNotifier<T> {
    pub fn new(transport: T, config_path: PathBuf) -> Self {
        Self {
            transport,
            config_path,
        }
    }

    pub fn send_test_alert(&self) -> Result<(), NetError> {
        self.send_text(TEST_ALERT_TEXT.to_string())
    }

    /// Sends one of the fixed, secret-free alert texts.
    pub fn send_fixed(&self, alert: FixedAlert) -> Result<(), NetError> {
        self.send_text(alert.text().to_string())
    }

    /// Checks that the config file exists, is owner-only and well-formed, without any network
    /// access. Used once at start to warn when alerts cannot be delivered.
    pub fn check_config(&self) -> Result<(), NetError> {
        let mut config = self.load_config()?;
        zero_config(&mut config);
        Ok(())
    }

    fn load_config(&self) -> Result<TelegramConfigFile, NetError> {
        let metadata = std::fs::metadata(&self.config_path).map_err(|_| NetError::ConfigFormat)?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(NetError::ConfigPermissions);
        }
        let content =
            std::fs::read_to_string(&self.config_path).map_err(|_| NetError::ConfigFormat)?;
        let parsed = serde_json::from_str::<TelegramConfigFile>(&content);
        let mut content_bytes = content.into_bytes();
        secure_zero(&mut content_bytes);
        let mut config = parsed.map_err(|_| NetError::ConfigFormat)?;
        if !allowlist::is_bot_token(&config.bot_token)
            || !allowlist::is_private_chat_id(&config.chat_id)
        {
            zero_config(&mut config);
            return Err(NetError::ConfigFormat);
        }
        Ok(config)
    }

    fn send_text(&self, mut text: String) -> Result<(), NetError> {
        let mut config = match self.load_config() {
            Ok(config) => config,
            Err(error) => {
                zero_string(&mut text);
                return Err(error);
            }
        };

        let mut url = format!(
            "https://api.telegram.org/bot{}/sendMessage",
            config.bot_token
        );
        let mut body = SendMessageBody {
            chat_id: config.chat_id.clone(),
            text,
        };
        let mut json = match serde_json::to_string(&body) {
            Ok(json) => json,
            Err(_) => {
                zero_string(&mut body.text);
                zero_string(&mut body.chat_id);
                return Err(NetError::InvalidInput);
            }
        };
        let mut text_bytes = std::mem::take(&mut body.text).into_bytes();
        secure_zero(&mut text_bytes);
        let mut chat_bytes = std::mem::take(&mut body.chat_id).into_bytes();
        secure_zero(&mut chat_bytes);

        let result = self
            .transport
            .execute(Method::PostJson, &url, Some(&json), TIMEOUT_SECS);

        zero_config(&mut config);
        let mut url_bytes = std::mem::take(&mut url).into_bytes();
        secure_zero(&mut url_bytes);
        let mut json_bytes = std::mem::take(&mut json).into_bytes();
        secure_zero(&mut json_bytes);

        let response = result?;
        if response.status != 200 {
            let mut response_bytes = response.body.into_bytes();
            secure_zero(&mut response_bytes);
            return Err(NetError::HttpStatus(response.status));
        }
        let mut response_body = response.body;
        let parsed = serde_json::from_str::<Value>(&response_body);
        let mut response_bytes = std::mem::take(&mut response_body).into_bytes();
        secure_zero(&mut response_bytes);
        let value = parsed.map_err(|_| NetError::BadResponse)?;
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(NetError::BadResponse);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct TelegramConfigFile {
    #[serde(rename = "botToken")]
    bot_token: String,
    #[serde(rename = "chatId")]
    chat_id: String,
}

#[derive(serde::Serialize)]
struct SendMessageBody {
    chat_id: String,
    text: String,
}

impl<T: Transport> Notifier for TelegramNotifier<T> {
    fn send_hit_alert(&self, code: &ClaimCode) -> Result<(), NetError> {
        let mut digits = code.digits_for_alert();
        let text = alert_text(&digits);
        let mut digits_bytes = std::mem::take(&mut digits).into_bytes();
        secure_zero(&mut digits_bytes);
        self.send_text(text)
    }
}

fn alert_text(digits: &str) -> String {
    format!(
        "PUZZLE #71 SOLVED\n\nClaim-Code: {digits}\nDashboard: http://127.0.0.1:8080\n\nDer Code gilt einmal. Key und Transaktion werden nie per Telegram gesendet."
    )
}

fn zero_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    secure_zero(&mut bytes);
}

fn zero_config(config: &mut TelegramConfigFile) {
    let mut token = std::mem::take(&mut config.bot_token).into_bytes();
    secure_zero(&mut token);
    let mut chat = std::mem::take(&mut config.chat_id).into_bytes();
    secure_zero(&mut chat);
}

#[cfg(test)]
mod tests {
    use super::{
        ALERT_HIT_PERSIST_FAILING, ALERT_HIT_REMINDER, ALERT_HIT_SAVED, ALERT_SEARCH_HALTED,
        FixedAlert, Notifier, SendMessageBody, TEST_ALERT_TEXT, TelegramNotifier, alert_text,
    };
    use crate::claim::code::ClaimCode;
    use crate::claim::net::allowlist::Method;
    use crate::claim::net::error::NetError;
    use crate::claim::net::http::{HttpResponse, Transport};
    use std::cell::RefCell;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    const FAKE_TOKEN: &str = "12345:AAEFakeTokenForUnitTestsOnly012345";
    const CHAT_ID: &str = "123456789";

    struct FakeTransport {
        response: HttpResponse,
        recorded: Rc<RefCell<Vec<(String, String)>>>,
    }

    impl Transport for FakeTransport {
        fn execute(
            &self,
            _method: Method,
            url: &str,
            json_body: Option<&str>,
            _timeout_secs: u64,
        ) -> Result<HttpResponse, NetError> {
            self.recorded
                .borrow_mut()
                .push((url.to_string(), json_body.unwrap_or("").to_string()));
            Ok(self.response.clone())
        }
    }

    fn temp_dir() -> std::path::PathBuf {
        loop {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "puzzle71-telegram-test-{}-{}-{}",
                std::process::id(),
                nanos,
                seq
            ));
            match fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create telegram temp dir: {err}"),
            }
        }
    }

    fn write_config(path: &std::path::Path, mode: u32, body: &str) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .unwrap();
        file.write_all(body.as_bytes()).unwrap();
    }

    fn ok_transport(recorded: Rc<RefCell<Vec<(String, String)>>>) -> FakeTransport {
        FakeTransport {
            response: HttpResponse {
                status: 200,
                body: r#"{"ok":true,"result":{}}"#.to_string(),
            },
            recorded,
        }
    }

    fn sample_code() -> ClaimCode {
        ClaimCode::generate().expect("entropy")
    }

    #[test]
    fn rejects_world_readable_config() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o644,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(recorded), path.clone());
        let err = notifier.send_hit_alert(&sample_code()).expect_err("0o644");
        assert_eq!(err, NetError::ConfigPermissions);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn rejects_broken_json() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(&path, 0o600, "{not json");
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(recorded), path.clone());
        let err = notifier.send_hit_alert(&sample_code()).expect_err("json");
        assert_eq!(err, NetError::ConfigFormat);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn rejects_negative_chat_ids() {
        for chat in ["-100123", "-5"] {
            let dir = temp_dir();
            let path = dir.join("telegram.json");
            write_config(
                &path,
                0o600,
                &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{chat}"}}"#),
            );
            let recorded = Rc::new(RefCell::new(Vec::new()));
            let notifier = TelegramNotifier::new(ok_transport(recorded), path.clone());
            let err = notifier
                .send_hit_alert(&sample_code())
                .expect_err("negative chat");
            assert_eq!(err, NetError::ConfigFormat);
            fs::remove_file(&path).unwrap();
            fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn text_is_exact_and_response_without_ok_fails() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o600,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), path.clone());
        let code = sample_code();
        notifier.send_hit_alert(&code).expect("send");
        let posts = recorded.borrow();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].0,
            format!("https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage")
        );
        let expected = serde_json::to_string(&SendMessageBody {
            chat_id: CHAT_ID.to_string(),
            text: alert_text(&code.digits_for_alert()),
        })
        .unwrap();
        assert_eq!(posts[0].1, expected);

        let bad = FakeTransport {
            response: HttpResponse {
                status: 200,
                body: r#"{"ok":false}"#.to_string(),
            },
            recorded: Rc::new(RefCell::new(Vec::new())),
        };
        let notifier = TelegramNotifier::new(bad, path.clone());
        let err = notifier.send_hit_alert(&code).expect_err("ok false");
        assert_eq!(err, NetError::BadResponse);

        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn rejects_invalid_token_format() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o600,
            &format!(r#"{{"botToken":"not-a-token","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(recorded), path.clone());
        let err = notifier
            .send_hit_alert(&sample_code())
            .expect_err("bad token");
        assert_eq!(err, NetError::ConfigFormat);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn debug_and_display_of_errors_do_not_contain_the_fake_token() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o600,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let bad = FakeTransport {
            response: HttpResponse {
                status: 200,
                body: r#"{"ok":false}"#.to_string(),
            },
            recorded: Rc::new(RefCell::new(Vec::new())),
        };
        let notifier = TelegramNotifier::new(bad, path.clone());
        let err = notifier
            .send_hit_alert(&sample_code())
            .expect_err("ok false");
        let shown = format!("{err:?}{err}");
        assert!(!shown.contains(FAKE_TOKEN), "{shown}");

        let perm_dir = temp_dir();
        let perm_path = perm_dir.join("telegram.json");
        write_config(
            &perm_path,
            0o644,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(recorded), perm_path.clone());
        let err = notifier.send_hit_alert(&sample_code()).expect_err("perms");
        let shown = format!("{err:?}{err}");
        assert!(!shown.contains(FAKE_TOKEN), "{shown}");

        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_file(&perm_path).unwrap();
        fs::remove_dir(perm_dir).unwrap();
    }

    #[test]
    fn send_test_alert_posts_exact_test_text() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o600,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), path.clone());
        notifier.send_test_alert().expect("send");
        let posts = recorded.borrow();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].0,
            format!("https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage")
        );
        let body: serde_json::Value = serde_json::from_str(&posts[0].1).expect("json body");
        assert_eq!(body["chat_id"].as_str(), Some(CHAT_ID));
        assert_eq!(body["text"].as_str(), Some(TEST_ALERT_TEXT));
        let text = body["text"].as_str().expect("text");
        assert!(!text.contains("SOLVED"), "{text}");
        assert!(!text.contains("Claim-Code"), "{text}");

        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn send_test_alert_rejects_world_readable_config() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o644,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), path.clone());
        let err = notifier.send_test_alert().expect_err("0o644");
        assert_eq!(err, NetError::ConfigPermissions);
        assert!(recorded.borrow().is_empty());
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    const ALL_ALERTS: [(FixedAlert, &str); 4] = [
        (
            FixedAlert::HitSaved,
            "PUZZLE #71: verifizierter Treffer lokal gespeichert. Dashboard am Mini öffnen.",
        ),
        (
            FixedAlert::HitPersistFailing,
            "PUZZLE #71: verifizierter Treffer, Speichern scheitert. Sofort Mini prüfen.",
        ),
        (
            FixedAlert::SearchHalted,
            "PUZZLE #71: Suche angehalten (Fehler). Log am Mini prüfen.",
        ),
        (
            FixedAlert::HitReminder,
            "PUZZLE #71: Neustart mit vorhandenem verifiziertem Treffer. Dashboard am Mini öffnen.",
        ),
    ];

    #[test]
    fn every_fixed_alert_posts_its_exact_text_exactly_once() {
        for (alert, expected) in ALL_ALERTS {
            let dir = temp_dir();
            let path = dir.join("telegram.json");
            write_config(
                &path,
                0o600,
                &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
            );
            let recorded = Rc::new(RefCell::new(Vec::new()));
            let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), path.clone());
            notifier.send_fixed(alert).expect("send");
            let posts = recorded.borrow();
            assert_eq!(posts.len(), 1, "{alert:?}");
            assert_eq!(
                posts[0].0,
                format!("https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage")
            );
            let body: serde_json::Value = serde_json::from_str(&posts[0].1).expect("json");
            assert_eq!(body["chat_id"].as_str(), Some(CHAT_ID));
            assert_eq!(body["text"].as_str(), Some(expected), "{alert:?}");
            assert_eq!(alert.text(), expected);
            fs::remove_file(&path).unwrap();
            fs::remove_dir(dir).unwrap();
        }
        assert_eq!(ALERT_HIT_SAVED, ALL_ALERTS[0].1);
        assert_eq!(ALERT_HIT_PERSIST_FAILING, ALL_ALERTS[1].1);
        assert_eq!(ALERT_SEARCH_HALTED, ALL_ALERTS[2].1);
        assert_eq!(ALERT_HIT_REMINDER, ALL_ALERTS[3].1);
    }

    #[test]
    fn fixed_alert_texts_contain_no_key_address_or_claim_material() {
        use crate::puzzle_config::{RANGE_MIN, TARGET_ADDRESS};
        let range_min_hex = format!("{RANGE_MIN:x}");
        for (alert, _) in ALL_ALERTS {
            let text = alert.text();
            assert!(!text.contains(TARGET_ADDRESS), "{text}");
            assert!(!text.contains("0x"), "{text}");
            assert!(!text.contains(&range_min_hex), "{text}");
            assert!(!text.contains("Claim-Code"), "{text}");
            assert!(!text.contains("FOUND_KEY"), "{text}");
            assert!(!text.contains('/'), "{text}");
            // No run of 16 or more hex digits (a key, hash or txid would have one).
            let mut run = 0;
            for ch in text.chars() {
                if ch.is_ascii_hexdigit() {
                    run += 1;
                    assert!(run < 16, "{text}");
                } else {
                    run = 0;
                }
            }
            // No base58-looking address of 26 or more alphanumeric characters.
            for word in text.split(|c: char| !c.is_ascii_alphanumeric()) {
                assert!(word.len() < 26, "{text}");
            }
        }
    }

    struct FailingTransport;
    impl Transport for FailingTransport {
        fn execute(
            &self,
            _method: Method,
            _url: &str,
            _json_body: Option<&str>,
            _timeout_secs: u64,
        ) -> Result<HttpResponse, NetError> {
            Err(NetError::BadResponse)
        }
    }

    #[test]
    fn transport_failure_is_reported_without_panic() {
        let dir = temp_dir();
        let path = dir.join("telegram.json");
        write_config(
            &path,
            0o600,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let notifier = TelegramNotifier::new(FailingTransport, path.clone());
        assert_eq!(
            notifier.send_fixed(FixedAlert::HitSaved),
            Err(NetError::BadResponse)
        );
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn check_config_accepts_valid_and_rejects_missing_loose_or_malformed() {
        let dir = temp_dir();
        let good = dir.join("good.json");
        write_config(
            &good,
            0o600,
            &format!(r#"{{"botToken":"{FAKE_TOKEN}","chatId":"{CHAT_ID}"}}"#),
        );
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), good.clone());
        assert_eq!(notifier.check_config(), Ok(()));
        assert!(recorded.borrow().is_empty(), "check must not send");

        let loose = dir.join("loose.json");
        write_config(&loose, 0o644, "{}");
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), loose.clone());
        assert_eq!(notifier.check_config(), Err(NetError::ConfigPermissions));

        let broken = dir.join("broken.json");
        write_config(&broken, 0o600, "{nope");
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), broken.clone());
        assert_eq!(notifier.check_config(), Err(NetError::ConfigFormat));

        let missing = dir.join("missing.json");
        let notifier = TelegramNotifier::new(ok_transport(Rc::clone(&recorded)), missing);
        assert_eq!(notifier.check_config(), Err(NetError::ConfigFormat));

        for file in [good, loose, broken] {
            fs::remove_file(file).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
