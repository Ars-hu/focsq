// SPDX-FileCopyrightText: 2026 SpaceNeuroX
// SPDX-FileCopyrightText: 2026 luminescq
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// TURN-креды через VK Teams: регистрируем гостя, сами создаём звонок в OK Calls
// и берём turn_server из ответа. Не нужны ни аккаунт VK, ни ссылка на звонок,
// ни изменения на сервере. Логика повторяет qWDTT (go_client/creds_teams.go и
// go_client/creds_teams_store.go). Токены, aimsid и пароли в логи и ошибки не
// попадают.

use crate::{
    auth::{TurnCredentials, VkRateLimitError, VkRateLimitType, parse_turn_credentials},
    dns,
    namegen::generate_name,
};
use anyhow::{Context, Result, bail};
use primp::{Client, Impersonate, ImpersonateOS, cookie::Jar, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::Mutex, time::Instant};
use url::form_urlencoded;
use uuid::Uuid;

pub const TEAMS_LINK_PLACEHOLDER: &str = "vkteams";

const TEAMS_BASE_URL: &str = "https://u.myteam.vmailru.net/api/v149";
const TEAMS_OK_URL: &str = "https://calls.okcdn.ru/fb.do";
const TEAMS_APP_KEY: &str = "CIAPPDKGDIHBABABA";
// После "zm" — строчная буква l, не цифра 1.
const TEAMS_WIM_KEY: &str = "ic1zmlWFTdkiTnkL";
const TEAMS_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const TEAMS_EXPIRY_MARGIN_SECS: i64 = 10 * 60;
const TEAMS_FALLBACK_LIFETIME_SECS: i64 = 9 * 60;
const TEAMS_MAX_LIFETIME_SECS: i64 = 48 * 60 * 60;
const TEAMS_REUSE_MIN_LEFT_SECS: i64 = 30 * 60;

const TEAMS_MIN_INTERVAL: Duration = Duration::from_secs(1);
const TEAMS_RATE_LIMIT_LOCKOUT: Duration = Duration::from_secs(60);
const TEAMS_ATTEMPTS: usize = 3;
const TEAMS_BUDGET_WINDOW: Duration = Duration::from_secs(10 * 60);
const TEAMS_BUDGET: usize = 20;
const TEAMS_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: usize = 1 << 20;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StoredTurnCreds {
    username: String,
    password: String,
    server_addresses: Vec<String>,
    expires_at_unix: i64,
}

impl StoredTurnCreds {
    fn from_turn_credentials(creds: &TurnCredentials, expires_at_unix: i64) -> Self {
        Self {
            username: creds.username.as_ref().to_owned(),
            password: creds.password.as_ref().to_owned(),
            server_addresses: creds
                .server_addresses
                .iter()
                .map(|addr| addr.as_ref().to_owned())
                .collect(),
            expires_at_unix,
        }
    }

    fn to_turn_credentials(&self) -> TurnCredentials {
        TurnCredentials {
            username: Arc::from(self.username.as_str()),
            password: Arc::from(self.password.as_str()),
            server_addresses: self
                .server_addresses
                .iter()
                .map(|addr| Arc::from(addr.as_str()))
                .collect::<Vec<Arc<str>>>()
                .into(),
        }
    }

    fn is_reusable(&self, now_unix: i64) -> bool {
        !self.username.is_empty()
            && !self.password.is_empty()
            && !self.server_addresses.is_empty()
            && now_unix.saturating_add(TEAMS_REUSE_MIN_LEFT_SECS) < self.expires_at_unix
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TeamsStoredEntry {
    creds: StoredTurnCreds,
    #[serde(default, skip_serializing_if = "is_false")]
    pending: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

struct TeamsStore {
    cache_file: Option<PathBuf>,
    own_pending: HashSet<usize>,
}

impl TeamsStore {
    fn new(cache_file: Option<PathBuf>) -> Self {
        Self {
            cache_file,
            own_pending: HashSet::new(),
        }
    }

    fn read_entries(&self) -> HashMap<String, TeamsStoredEntry> {
        let Some(path) = self.cache_file.as_ref() else {
            return HashMap::new();
        };
        let Ok(raw) = std::fs::read(path) else {
            return HashMap::new();
        };
        serde_json::from_slice(&raw).unwrap_or_default()
    }

    fn write_entries(&self, entries: &HashMap<String, TeamsStoredEntry>) {
        let Some(path) = self.cache_file.as_ref() else {
            return;
        };
        if let Err(error) = write_entries_atomic(path, entries) {
            crate::log_error!("[VK Teams] Кэш кредов не сохранён: {error:#}");
        }
    }

    fn load(&mut self, cache_id: usize, now_unix: i64) -> Option<TurnCredentials> {
        let mut entries = self.read_entries();
        let key = cache_id.to_string();
        let mut entry = entries.get(&key)?.clone();
        if !entry.creds.is_reusable(now_unix) {
            return None;
        }
        if entry.pending && !self.own_pending.contains(&cache_id) {
            crate::log_error!(
                "[VK Teams] На сохранённых кредах в прошлый раз не поднялся ни один поток — беру новые"
            );
            entries.remove(&key);
            self.write_entries(&entries);
            return None;
        }
        if !entry.pending {
            entry.pending = true;
            entries.insert(key, entry.clone());
            self.write_entries(&entries);
            self.own_pending.insert(cache_id);
        }
        Some(entry.creds.to_turn_credentials())
    }

    fn save(&mut self, cache_id: usize, creds: &TurnCredentials, expires_at_unix: i64) {
        let mut entries = self.read_entries();
        let key = cache_id.to_string();
        entries.insert(
            key,
            TeamsStoredEntry {
                creds: StoredTurnCreds::from_turn_credentials(creds, expires_at_unix),
                pending: true,
            },
        );
        self.write_entries(&entries);
        self.own_pending.insert(cache_id);
    }

    fn confirm(&mut self, cache_id: usize) {
        if !self.own_pending.remove(&cache_id) {
            return;
        }
        let mut entries = self.read_entries();
        let key = cache_id.to_string();
        if let Some(entry) = entries.get_mut(&key)
            && entry.pending
        {
            entry.pending = false;
            self.write_entries(&entries);
        }
    }

    fn drop_entry(&mut self, cache_id: usize) {
        self.own_pending.remove(&cache_id);
        let mut entries = self.read_entries();
        let key = cache_id.to_string();
        if entries.remove(&key).is_some() {
            self.write_entries(&entries);
        }
    }
}

fn write_entries_atomic(path: &Path, entries: &HashMap<String, TeamsStoredEntry>) -> Result<()> {
    let parent = path
        .parent()
        .context("отсутствует каталог кэша VK Teams")?;
    std::fs::create_dir_all(parent).context("не удалось создать каталог кэша VK Teams")?;
    let raw = serde_json::to_vec(entries).context("сериализация кэша VK Teams")?;
    let tmp_name = format!("teams-{}.tmp", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);
    let write_result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        use std::io::Write;
        file.write_all(&raw)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}

pub fn default_cache_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))?;
        Some(PathBuf::from(base).join("FOCSQ").join("teams_creds.json"))
    }
    #[cfg(not(windows))]
    {
        let base = if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            PathBuf::from(xdg)
        } else {
            let home = std::env::var_os("HOME")?;
            PathBuf::from(home).join(".local").join("share")
        };
        Some(base.join("focsq").join("teams_creds.json"))
    }
}

struct TeamsRateState {
    last_fetch: Option<Instant>,
    locked_until: Option<Instant>,
    recent: Vec<Instant>,
}

impl TeamsRateState {
    fn new() -> Self {
        Self {
            last_fetch: None,
            locked_until: None,
            recent: Vec::new(),
        }
    }

    fn check_and_wait_duration(&mut self, attempt: usize, retry_delay: Duration) -> Result<Duration> {
        let now = Instant::now();
        if let Some(until) = self.locked_until
            && until > now
        {
            let left = until.saturating_duration_since(now);
            let secs = left.as_secs().max(1);
            return Err(VkRateLimitError {
                limit_type: VkRateLimitType::RateLimit,
                code: 29,
                message: format!("VK Teams: пауза после rate limit ещё {secs} с"),
                cooldown: left,
            }
            .into());
        }

        self.recent
            .retain(|stamp| now.saturating_duration_since(*stamp) < TEAMS_BUDGET_WINDOW);
        if self.recent.len() >= TEAMS_BUDGET {
            return Err(VkRateLimitError {
                limit_type: VkRateLimitType::RateLimit,
                code: 29,
                message: format!(
                    "VK Teams: слишком много регистраций ({} за {} с)",
                    self.recent.len(),
                    TEAMS_BUDGET_WINDOW.as_secs()
                ),
                cooldown: Duration::from_secs(30),
            }
            .into());
        }

        let wait = if attempt > 1 {
            retry_delay.saturating_mul((attempt - 1) as u32)
        } else if let Some(last) = self.last_fetch {
            TEAMS_MIN_INTERVAL.saturating_sub(now.saturating_duration_since(last))
        } else {
            Duration::ZERO
        };
        Ok(wait)
    }

    fn record_attempt(&mut self) {
        let now = Instant::now();
        self.last_fetch = Some(now);
        self.recent.push(now);
    }

    fn engage_rate_limit_lockout(&mut self) {
        self.locked_until = Some(Instant::now() + TEAMS_RATE_LIMIT_LOCKOUT);
    }
}

struct MintedCredentials {
    credentials: TurnCredentials,
    expires_at_unix: i64,
}

type TeamsResponseFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(Value, Option<String>)>> + Send + 'a>>;

trait TeamsPoster: Send + Sync {
    fn post<'a>(
        &'a self,
        url: &'a str,
        content_type: &'static str,
        body: String,
        extra_header: Option<(&'static str, &'a str)>,
    ) -> TeamsResponseFuture<'a>;
}

struct PrimpTeamsPoster {
    client: Client,
}

impl PrimpTeamsPoster {
    fn new() -> Result<Self> {
        let mut client = Client::builder()
            .impersonate(Impersonate::ChromeV146)
            .impersonate_os(ImpersonateOS::Linux)
            .timeout(Duration::from_secs(10))
            .cookie_provider(Arc::new(Jar::default()))
            .redirect(primp::redirect::Policy::limited(10))
            .dns_resolver(dns::global())
            .build()
            .context("VK Teams: не удалось создать HTTP-клиент")?;
        client.headers_mut().clear();
        Ok(Self { client })
    }
}

impl TeamsPoster for PrimpTeamsPoster {
    fn post<'a>(
        &'a self,
        url: &'a str,
        content_type: &'static str,
        body: String,
        extra_header: Option<(&'static str, &'a str)>,
    ) -> TeamsResponseFuture<'a> {
        Box::pin(async move {
            let mut headers = header::HeaderMap::with_capacity(6);
            headers.insert(
                header::USER_AGENT,
                header::HeaderValue::from_static(TEAMS_USER_AGENT),
            );
            headers.insert(header::ACCEPT, header::HeaderValue::from_static("*/*"));
            headers.insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(content_type),
            );
            headers.insert(
                header::ORIGIN,
                header::HeaderValue::from_static("https://myteam.mail.ru"),
            );
            headers.insert(
                header::REFERER,
                header::HeaderValue::from_static("https://myteam.mail.ru/"),
            );
            if let Some((name, value)) = extra_header {
                headers.insert(
                    header::HeaderName::from_static(name),
                    header::HeaderValue::from_str(value)
                        .context("VK Teams: некорректное значение заголовка")?,
                );
            }
            let response = self.client.post(url).headers(headers).body(body).send().await?;
            let status = response.status();
            let date_header = response
                .headers()
                .get(header::DATE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            if let Some(length) = response.content_length()
                && length > MAX_RESPONSE_BYTES as u64
            {
                bail!("HTTP {status}, ответ слишком большой");
            }
            let raw = response.bytes().await?;
            if raw.len() > MAX_RESPONSE_BYTES {
                bail!("HTTP {status}, ответ слишком большой");
            }
            let parsed: Value = serde_json::from_slice(&raw)
                .map_err(|_| anyhow::anyhow!("HTTP {status}, ответ не JSON"))?;
            Ok((parsed, date_header))
        })
    }
}

pub struct VkTeamsAuth {
    rate: Mutex<TeamsRateState>,
    store: Mutex<TeamsStore>,
}

impl VkTeamsAuth {
    pub fn new(cache_file: Option<PathBuf>) -> Self {
        Self {
            rate: Mutex::new(TeamsRateState::new()),
            store: Mutex::new(TeamsStore::new(cache_file)),
        }
    }

    pub async fn get_credentials(&self, stream_id: usize) -> Result<TurnCredentials> {
        let cache_id = stream_id / 100;
        let mut rate = self.rate.lock().await;

        let now_unix = unix_seconds_now();
        if let Some(creds) = self.store.lock().await.load(cache_id, now_unix) {
            let addrs = format_addrs(&creds);
            crate::log_error!("[STREAM {stream_id}] [VK Teams] Креды получены из кэша: TURN {addrs}");
            return Ok(creds);
        }

        let mut last_error = None;
        for attempt in 1..=TEAMS_ATTEMPTS {
            let wait = rate.check_and_wait_duration(attempt, TEAMS_RETRY_DELAY)?;
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            let poster = PrimpTeamsPoster::new()?;
            crate::log_error!(
                "[STREAM {stream_id}] [VK Teams] Регистрирую гостя и создаю звонок (попытка {attempt}/{TEAMS_ATTEMPTS})..."
            );
            let result = mint_teams_credentials(&poster, unix_seconds_now).await;
            rate.record_attempt();
            match result {
                Ok(minted) => {
                    let addrs = format_addrs(&minted.credentials);
                    let minutes = minted
                        .expires_at_unix
                        .saturating_sub(unix_seconds_now())
                        .max(0)
                        / 60;
                    crate::log_error!(
                        "[STREAM {stream_id}] [VK Teams] Креды получены: TURN {addrs}, живут ещё {minutes} мин"
                    );
                    self.store
                        .lock()
                        .await
                        .save(cache_id, &minted.credentials, minted.expires_at_unix);
                    return Ok(minted.credentials);
                }
                Err(error) => {
                    crate::log_error!("[STREAM {stream_id}] [VK Teams] Ошибка: {error:#}");
                    if is_rate_limit_error(&error) {
                        rate.engage_rate_limit_lockout();
                        return Err(VkRateLimitError {
                            limit_type: VkRateLimitType::RateLimit,
                            code: 29,
                            message: error.to_string(),
                            cooldown: TEAMS_RATE_LIMIT_LOCKOUT,
                        }
                        .into());
                    }
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("VK Teams: не удалось получить креды")))
    }

    pub async fn confirm_credentials(&self, stream_id: usize) {
        let cache_id = stream_id / 100;
        self.store.lock().await.confirm(cache_id);
    }

    pub async fn drop_credentials(&self, stream_id: usize) {
        let cache_id = stream_id / 100;
        self.store.lock().await.drop_entry(cache_id);
    }
}

fn format_addrs(creds: &TurnCredentials) -> String {
    creds
        .server_addresses
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<&str>>()
        .join(", ")
}

async fn mint_teams_credentials(
    poster: &dyn TeamsPoster,
    now_fn: impl Fn() -> i64,
) -> Result<MintedCredentials> {
    let device_id = Uuid::new_v4().to_string();
    let guest_name = generate_name();

    // 1. Регистрация гостя в VK Teams
    let req_id_1 = format!("78200-{}", now_fn());
    let guest_payload = json!({
        "reqId": req_id_1,
        "params": {
            "name": guest_name,
            "scopes": ["calls/probe"]
        }
    });
    let (resp1, _) = poster
        .post(
            &format!("{TEAMS_BASE_URL}/rapi/auth/guest"),
            "application/json",
            guest_payload.to_string(),
            None,
        )
        .await
        .context("VK Teams guest")?;
    let guest_token = need_str("guest", &resp1, "token")?.to_owned();
    let sn = need_str("guest", &resp1, "sn")?.to_owned();

    // 2. Открытие сессии
    let ts_str = now_fn().to_string();
    let start_session_body = encode_form(&[
        ("ts", ts_str.as_str()),
        ("a", guest_token.as_str()),
        ("userSn", sn.as_str()),
        ("k", TEAMS_WIM_KEY),
        ("view", "online"),
        ("clientName", "webVKTeams"),
        ("language", "en-US"),
        ("deviceId", device_id.as_str()),
        ("sessionTimeout", "2592000"),
        (
            "assertCaps",
            "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000",
        ),
        ("events", "myInfo,presence,webrtcMsg"),
    ]);
    let (resp2, _) = poster
        .post(
            &format!("{TEAMS_BASE_URL}/wim/aim/startSession"),
            "application/x-www-form-urlencoded",
            start_session_body,
            None,
        )
        .await
        .context("VK Teams startSession")?;
    let aimsid = need_str("startSession", &resp2, "aimsid")?.to_owned();

    // 3. Токен платформы звонков OK Calls
    let req_id_3 = format!("10711-{}", now_fn());
    let auth_tok_payload = json!({
        "reqId": req_id_3,
        "aimsid": aimsid.as_str()
    });
    let (resp3, _) = poster
        .post(
            &format!("{TEAMS_BASE_URL}/rapi/okcalls/getAuthToken"),
            "application/json",
            auth_tok_payload.to_string(),
            Some(("x-teams-aimsid", aimsid.as_str())),
        )
        .await
        .context("VK Teams getAuthToken")?;
    let auth_token = need_str("getAuthToken", &resp3, "token")?.to_owned();

    // 4. Анонимный вход в OK Calls
    let session_data = json!({
        "version": 3,
        "device_id": device_id,
        "client_version": "1.1",
        "client_type": "SDK_JS",
        "auth_token": auth_token
    })
    .to_string();
    let login_body = encode_form(&[
        ("method", "auth.anonymLogin"),
        ("application_key", TEAMS_APP_KEY),
        ("format", "JSON"),
        ("session_data", session_data.as_str()),
    ]);
    let (resp4, _) = poster
        .post(
            TEAMS_OK_URL,
            "application/x-www-form-urlencoded",
            login_body,
            None,
        )
        .await
        .context("VK Teams anonymLogin")?;
    let session_key = need_str("anonymLogin", &resp4, "session_key")?.to_owned();

    // 5. Создание своего звонка и извлечение TURN-кредов
    let conversation_id = Uuid::new_v4().to_string();
    let start_call_body = encode_form(&[
        ("method", "vchat.startConversation"),
        ("application_key", TEAMS_APP_KEY),
        ("format", "JSON"),
        ("session_key", session_key.as_str()),
        ("anonymToken", auth_token.as_str()),
        ("conversationId", conversation_id.as_str()),
        ("isVideo", "false"),
        ("protocolVersion", "6"),
        ("createJoinLink", "true"),
    ]);
    let (resp5, server_date) = poster
        .post(
            TEAMS_OK_URL,
            "application/x-www-form-urlencoded",
            start_call_body,
            None,
        )
        .await
        .context("VK Teams startConversation")?;
    let Some(turn_value) = teams_find(&resp5, "turn_server").filter(|value| value.is_object())
    else {
        bail!(
            "VK Teams startConversation: в ответе нет turn_server ({})",
            teams_error_summary(&resp5)
        );
    };
    let credentials = parse_turn_credentials(&json!({ "turn_server": turn_value.clone() }))
        .context("VK Teams startConversation: неполный turn_server")?;
    let expires_at_unix = teams_expiry_unix(
        credentials.username.as_ref(),
        server_date.as_deref(),
        now_fn(),
    );
    Ok(MintedCredentials {
        credentials,
        expires_at_unix,
    })
}

fn encode_form(fields: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(fields.iter().copied());
    serializer.finish()
}

fn need_str<'a>(step: &str, response: &'a Value, key: &str) -> Result<&'a str> {
    if let Some(value) = teams_find(response, key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
    {
        return Ok(value);
    }
    bail!(
        "VK Teams {step}: в ответе нет {key} ({})",
        teams_error_summary(response)
    );
}

fn teams_find<'a>(node: &'a Value, key: &str) -> Option<&'a Value> {
    match node {
        Value::Object(map) => {
            if let Some(found) = map.get(key)
                && !found.is_null()
                && found.as_str() != Some("")
            {
                return Some(found);
            }
            for child in map.values() {
                if let Some(found) = teams_find(child, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = teams_find(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn teams_error_summary(response: &Value) -> String {
    let mut parts = Vec::new();
    for key in [
        "error_code",
        "error_msg",
        "code",
        "statusCode",
        "statusText",
        "reason",
    ] {
        match teams_find(response, key) {
            Some(Value::String(text)) => {
                parts.push(format!("{key}={}", truncate_chars(text, 120)));
            }
            Some(Value::Number(num)) => {
                if let Some(integer) = num.as_i64() {
                    parts.push(format!("{key}={integer}"));
                } else if let Some(float) = num.as_f64() {
                    parts.push(format!("{key}={}", float as i64));
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        "без кода ошибки".to_owned()
    } else {
        parts.join(", ")
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn is_rate_limit_error(error: &anyhow::Error) -> bool {
    let lower = format!("{error:#}").to_ascii_lowercase();
    lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("flood control")
}

// username начинается с unix-времени окончания по часам сервера.
// Остаток считаем по заголовку Date, чтобы сбитые часы устройства не ломали кэш.
fn teams_expiry_unix(username: &str, server_date: Option<&str>, now_unix: i64) -> i64 {
    let fallback = now_unix.saturating_add(TEAMS_FALLBACK_LIFETIME_SECS);
    let Some((head, _)) = username.split_once(':') else {
        return fallback;
    };
    let Ok(expiry_unix) = head.parse::<i64>() else {
        return fallback;
    };
    let server_now = server_date
        .and_then(parse_http_date_unix)
        .unwrap_or(now_unix);
    let left = expiry_unix
        .saturating_sub(server_now)
        .saturating_sub(TEAMS_EXPIRY_MARGIN_SECS);
    if left <= 0 || left > TEAMS_MAX_LIFETIME_SECS {
        return fallback;
    }
    now_unix.saturating_add(left)
}

// Парсер IMF-fixdate ("Sat, 26 Dec 2026 19:22:32 GMT") без внешних крейтов.
fn parse_http_date_unix(value: &str) -> Option<i64> {
    let tokens: Vec<&str> = value.split_whitespace().collect();
    if tokens.len() < 5 {
        return None;
    }
    let idx = if tokens[0].ends_with(',') { 1 } else { 0 };
    if tokens.len() < idx + 5 {
        return None;
    }
    let day: i64 = tokens[idx].parse().ok()?;
    let month: i64 = match tokens[idx + 1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = tokens[idx + 2].parse().ok()?;
    let mut time_parts = tokens[idx + 3].split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

// Алгоритм Howard Hinnant: число дней от 1970-01-01 до заданной даты по Григорианскому календарю.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * shifted_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn unix_seconds_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeTeamsPoster {
        last_reply: Value,
        server_date: String,
    }

    impl TeamsPoster for FakeTeamsPoster {
        fn post<'a>(
            &'a self,
            url: &'a str,
            _content_type: &'static str,
            body: String,
            extra_header: Option<(&'static str, &'a str)>,
        ) -> TeamsResponseFuture<'a> {
            Box::pin(async move {
                let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
                    .into_owned()
                    .collect();
                let reply = if url.ends_with("/auth/guest") {
                    json!({"status": {"code": 20000}, "results": {"sn": "x@guest", "token": "G"}})
                } else if url.ends_with("/startSession") {
                    assert_eq!(form.get("a").map(String::as_str), Some("G"));
                    assert_eq!(form.get("userSn").map(String::as_str), Some("x@guest"));
                    json!({"response": {"statusCode": 200, "data": {"aimsid": "AIM"}}})
                } else if url.ends_with("/getAuthToken") {
                    assert_eq!(extra_header, Some(("x-teams-aimsid", "AIM")));
                    json!({"results": {"token": "AUTH"}})
                } else if form.get("method").map(String::as_str) == Some("auth.anonymLogin") {
                    let sd: Value = serde_json::from_str(form.get("session_data").unwrap()).unwrap();
                    assert_eq!(sd.get("auth_token").and_then(Value::as_str), Some("AUTH"));
                    json!({"session_key": "SK"})
                } else if form.get("method").map(String::as_str) == Some("vchat.startConversation") {
                    assert_eq!(form.get("session_key").map(String::as_str), Some("SK"));
                    assert_eq!(form.get("anonymToken").map(String::as_str), Some("AUTH"));
                    self.last_reply.clone()
                } else {
                    bail!("unexpected request {url}");
                };
                Ok((reply, Some(self.server_date.clone())))
            })
        }
    }

    #[test]
    fn http_date_parser_handles_epoch_and_rfc7231() {
        assert_eq!(parse_http_date_unix("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date_unix("Sat, 26 Dec 2026 19:22:32 GMT"),
            Some(1_798_312_952)
        );
        assert_eq!(parse_http_date_unix("not a date"), None);
    }

    #[tokio::test]
    async fn mint_teams_credentials_chains_tokens_and_uses_server_date() {
        // 2026-12-26 19:22:32 GMT + 8h = 1798341752
        let server_now = 1_798_312_952_i64;
        let device_now = server_now - 86_400;
        let poster = FakeTeamsPoster {
            server_date: "Sat, 26 Dec 2026 19:22:32 GMT".to_owned(),
            last_reply: json!({
                "turn_server": {
                    "urls": ["turn:192.0.2.1:19302", "turn:192.0.2.2:19302?transport=udp"],
                    "username": "1798341752:u",
                    "credential": "p"
                }
            }),
        };
        let minted = mint_teams_credentials(&poster, || device_now)
            .await
            .expect("mint must succeed");
        assert_eq!(
            minted
                .credentials
                .server_addresses
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            vec!["turn:192.0.2.1:19302", "turn:192.0.2.2:19302?transport=udp"]
        );
        assert_eq!(
            minted.expires_at_unix - device_now,
            8 * 3_600 - TEAMS_EXPIRY_MARGIN_SECS
        );
    }

    #[tokio::test]
    async fn mint_teams_error_hides_tokens() {
        let poster = FakeTeamsPoster {
            server_date: "Sat, 26 Dec 2026 19:22:32 GMT".to_owned(),
            last_reply: json!({
                "error_code": 4,
                "error_msg": "Rate limit",
                "secret_token": "LEAK_ME_NOT"
            }),
        };
        let err = mint_teams_credentials(&poster, || 1_798_312_952)
            .await
            .err()
            .expect("must fail");
        let text = format!("{err:#}");
        assert!(text.contains("Rate limit"));
        assert!(!text.contains("LEAK_ME_NOT"));
    }

    #[test]
    fn teams_store_pending_and_confirm_lifecycle() {
        let dir = std::env::temp_dir().join(format!("focsq-teams-test-{}", Uuid::new_v4()));
        let file = dir.join("teams_creds.json");
        let creds = TurnCredentials {
            username: Arc::from("u"),
            password: Arc::from("p"),
            server_addresses: vec![Arc::from("turn:192.0.2.1:19302")].into(),
        };
        let now = 1_798_312_952_i64;
        let expires = now + 8 * 3_600;

        let mut run1 = TeamsStore::new(Some(file.clone()));
        run1.save(1, &creds, expires);
        assert!(run1.load(1, now).is_some()); // own pending Entry reused in same run

        let mut run2 = TeamsStore::new(Some(file.clone()));
        assert!(run2.load(1, now).is_none()); // unconfirmed pending dropped on restart
        run2.save(1, &creds, expires);
        run2.confirm(1);

        let mut run3 = TeamsStore::new(Some(file.clone()));
        assert!(run3.load(1, now).is_some()); // confirmed entry reused on next run
        assert!(run3.load(1, expires - TEAMS_REUSE_MIN_LEFT_SECS).is_none());
        run3.drop_entry(1);
        assert!(run3.load(1, now).is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn teams_rate_state_enforces_lockout_and_budget() {
        let mut rate = TeamsRateState::new();
        rate.engage_rate_limit_lockout();
        assert!(rate.check_and_wait_duration(1, Duration::from_millis(1)).is_err());

        let mut budget = TeamsRateState::new();
        for _ in 0..TEAMS_BUDGET {
            budget.record_attempt();
        }
        assert!(budget.check_and_wait_duration(1, Duration::from_millis(1)).is_err());
    }
}
