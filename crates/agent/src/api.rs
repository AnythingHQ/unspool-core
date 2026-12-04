use std::{fmt, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use reqwest::{
    Method,
    header::{COOKIE, HeaderMap, HeaderValue, ORIGIN, SET_COOKIE},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use unspool_proto::device;

use crate::store::Identity;

#[derive(Debug)]
pub struct Status(pub u16);

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the service answered {}", self.0)
    }
}

impl std::error::Error for Status {}

pub fn status_of(error: &anyhow::Error) -> Option<u16> {
    error.downcast_ref::<Status>().map(|status| status.0)
}

#[derive(Debug, Deserialize)]
pub struct Slot {
    pub id: String,
    pub capability: String,
    pub mac: String,
    pub expires: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairInfo {
    pub id: String,
    pub mac: String,
    pub phone: Option<String>,
    pub transcript: Option<String>,
    pub mac_signature: Option<String>,
    pub phone_signature: Option<String>,
    pub active: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TransferInfo {
    pub id: String,
    pub pair: String,
    pub sender: String,
    pub receiver: String,
    pub payload: String,
    pub signature: String,
    pub bytes: u64,
    pub chunks: u32,
}

#[derive(Deserialize)]
struct Inbox {
    inbox: Vec<TransferInfo>,
}

pub struct Api {
    http: reqwest::Client,
    origin: String,
    me: Arc<Identity>,
    cookie: Mutex<Option<String>>,
    store: Option<std::path::PathBuf>,
}

impl Api {
    pub fn new(origin: &str, me: Arc<Identity>) -> Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, HeaderValue::from_str(origin)?);
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .user_agent(concat!("unspool-agent/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            http,
            origin: origin.to_owned(),
            me,
            cookie: Mutex::new(None),
            store: None,
        })
    }

    pub fn with_session_file(mut self, path: std::path::PathBuf) -> Self {
        self.store = Some(path);
        self
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    async fn login(&self) -> Result<String> {
        let challenge: Value = self
            .http
            .post(format!("{}/v1/auth/challenge", self.origin))
            .send()
            .await
            .context("cannot reach the service")?
            .error_for_status()
            .map_err(|error| Status(error.status().map_or(0, |s| s.as_u16())))?
            .json()
            .await?;
        let nonce = challenge["nonce"].as_str().context("no nonce")?;
        let sign =
            |message: String| device::sign(&self.me.device_secret, &message).context("cannot sign");
        let body = json!({
            "public_key": self.me.public_key,
            "nonce": nonce,
            "signature": sign(device::login_message(&self.origin, nonce))?,
            "agreement_key": self.me.agreement_key,
            "agreement_signature": sign(device::agreement_message(&self.me.agreement_key))?,
        });
        let response = self
            .http
            .post(format!("{}/v1/auth/device", self.origin))
            .json(&body)
            .send()
            .await
            .context("cannot reach the service")?;
        if !response.status().is_success() {
            return Err(Status(response.status().as_u16()).into());
        }
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| {
                value
                    .split(';')
                    .next()
                    .filter(|pair| pair.starts_with("unspool_device="))
            })
            .map(str::to_owned)
            .context("the service set no session")
    }

    pub async fn session(&self) -> Result<String> {
        let mut cookie = self.cookie.lock().await;
        if let Some(cookie) = cookie.as_ref() {
            return Ok(cookie.clone());
        }
        if let Some(saved) = self
            .store
            .as_deref()
            .and_then(|path| unspool_client::session::load(path, &self.origin, &self.me.id))
        {
            *cookie = Some(saved.clone());
            return Ok(saved);
        }
        let fresh = self.login().await?;
        if let Some(path) = self.store.as_deref() {
            unspool_client::session::save(path, &self.origin, &self.me.id, &fresh);
        }
        *cookie = Some(fresh.clone());
        Ok(fresh)
    }

    pub async fn forget_session(&self) {
        *self.cookie.lock().await = None;
        if let Some(path) = self.store.as_deref() {
            let _ = std::fs::remove_file(path);
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<reqwest::Response> {
        for attempt in 0..2 {
            let cookie = self.session().await?;
            let mut request = self
                .http
                .request(method.clone(), format!("{}{path}", self.origin))
                .header(COOKIE, cookie);
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send().await.context("cannot reach the service")?;
            let status = response.status();
            if status.as_u16() == 401 && attempt == 0 {
                self.forget_session().await;
                continue;
            }
            if !status.is_success() {
                return Err(Status(status.as_u16()).into());
            }
            return Ok(response);
        }
        Err(Status(401).into())
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        Ok(self.call(method, path, body).await?.json().await?)
    }

    pub async fn create_pair(&self) -> Result<Slot> {
        self.json(Method::POST, "/v1/pairs", None).await
    }

    pub async fn pair(&self, id: &str) -> Result<PairInfo> {
        self.json(Method::GET, &format!("/v1/pairs/{id}"), None)
            .await
    }

    pub async fn pairs(&self) -> Result<Vec<PairInfo>> {
        self.json(Method::GET, "/v1/pairs", None).await
    }

    pub async fn approve(&self, id: &str, signature: &str) -> Result<PairInfo> {
        self.json(
            Method::POST,
            &format!("/v1/pairs/{id}/approve"),
            Some(&json!({ "signature": signature })),
        )
        .await
    }

    pub async fn revoke(&self, id: &str) -> Result<()> {
        self.call(Method::POST, &format!("/v1/pairs/{id}/revoke"), None)
            .await?;
        Ok(())
    }

    pub async fn inbox(&self) -> Result<Vec<TransferInfo>> {
        Ok(self
            .json::<Inbox>(Method::GET, "/v1/transfers", None)
            .await?
            .inbox)
    }

    pub async fn chunk(&self, id: &str, index: u32) -> Result<Vec<u8>> {
        let response = self
            .call(
                Method::GET,
                &format!("/v1/transfers/{id}/chunks/{index}"),
                None,
            )
            .await?;
        Ok(response.bytes().await?.to_vec())
    }

    pub async fn receipt(&self, id: &str, accepted: bool) -> Result<()> {
        let signature = device::sign(
            &self.me.device_secret,
            &device::receipt_message(id, accepted),
        )
        .context("cannot sign")?;
        let result = self
            .call(
                Method::POST,
                &format!("/v1/transfers/{id}/receipt"),
                Some(&json!({ "accepted": accepted, "signature": signature })),
            )
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(error) if matches!(status_of(&error), Some(404 | 409)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
