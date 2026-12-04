use std::{sync::Mutex, time::Duration};

use reqwest::{
    Method,
    blocking::{Client, Response},
    header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, ORIGIN, SET_COOKIE},
};
use serde::de::DeserializeOwned;
use unspool_proto::device;

use crate::{Error, identity::Identity};

pub enum Body {
    Empty,
    Json(Vec<u8>),
    Octets(Vec<u8>),
}

pub struct Http {
    client: Client,
    pub origin: String,
    pub me: Identity,
    cookie: Mutex<Option<String>>,
    store: Mutex<Option<std::path::PathBuf>>,
}

fn network(error: reqwest::Error) -> Error {
    Error::Network {
        message: error.without_url().to_string(),
    }
}

impl Http {
    pub fn new(origin: &str, me: Identity) -> Result<Self, Error> {
        let mut headers = HeaderMap::new();
        headers.insert(
            ORIGIN,
            HeaderValue::from_str(origin).map_err(|_| Error::invalid("bad origin"))?,
        );
        let client = Client::builder()
            .default_headers(headers)
            .user_agent(concat!("unspool-client/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(network)?;
        Ok(Self {
            client,
            origin: origin.to_owned(),
            me,
            cookie: Mutex::new(None),
            store: Mutex::new(None),
        })
    }

    pub fn remember(&self, path: std::path::PathBuf) {
        *self.store.lock().unwrap() = Some(path);
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    fn checked(response: Response) -> Result<Response, Error> {
        let status = response.status();
        if status.is_success() {
            Ok(response)
        } else {
            Err(Error::Status {
                code: status.as_u16(),
            })
        }
    }

    pub fn challenge(&self) -> Result<String, Error> {
        let response = Self::checked(
            self.client
                .post(self.url("/v1/auth/challenge"))
                .send()
                .map_err(network)?,
        )?;
        let value: serde_json::Value = response.json().map_err(network)?;
        value["nonce"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::invalid("no nonce"))
    }

    fn login(&self) -> Result<String, Error> {
        let nonce = self.challenge()?;
        let sign = |message: String| {
            device::sign(&self.me.device, &message).ok_or_else(|| Error::invalid("cannot sign"))
        };
        let body = serde_json::json!({
            "public_key": self.me.public_key,
            "nonce": nonce,
            "signature": sign(device::login_message(&self.origin, &nonce))?,
            "agreement_key": self.me.agreement_key,
            "agreement_signature": sign(device::agreement_message(&self.me.agreement_key))?,
        });
        let response = Self::checked(
            self.client
                .post(self.url("/v1/auth/device"))
                .json(&body)
                .send()
                .map_err(network)?,
        )?;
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
            .ok_or_else(|| Error::invalid("the service set no session"))
    }

    fn session(&self) -> Result<String, Error> {
        let mut cookie = self.cookie.lock().unwrap();
        if let Some(cookie) = cookie.as_ref() {
            return Ok(cookie.clone());
        }
        let store = self.store.lock().unwrap().clone();
        if let Some(saved) = store
            .as_deref()
            .and_then(|path| crate::session::load(path, &self.origin, &self.me.id))
        {
            *cookie = Some(saved.clone());
            return Ok(saved);
        }
        let fresh = self.login()?;
        if let Some(path) = store.as_deref() {
            crate::session::save(path, &self.origin, &self.me.id, &fresh);
        }
        *cookie = Some(fresh.clone());
        Ok(fresh)
    }

    pub fn call(
        &self,
        method: Method,
        path: &str,
        body: Body,
        authorization: Option<&str>,
    ) -> Result<Response, Error> {
        for attempt in 0..2 {
            let mut request = self
                .client
                .request(method.clone(), self.url(path))
                .header(COOKIE, self.session()?);
            if let Some(value) = authorization {
                request = request.header(AUTHORIZATION, value);
            }
            request = match &body {
                Body::Empty => request,
                Body::Json(bytes) => request
                    .header(CONTENT_TYPE, "application/json")
                    .body(bytes.clone()),
                Body::Octets(bytes) => request
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(bytes.clone()),
            };
            let response = request.send().map_err(network)?;
            if response.status().as_u16() == 401 && attempt == 0 {
                *self.cookie.lock().unwrap() = None;
                if let Some(path) = self.store.lock().unwrap().as_deref() {
                    let _ = std::fs::remove_file(path);
                }
                continue;
            }
            return Self::checked(response);
        }
        Err(Error::Status { code: 401 })
    }

    pub fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Body,
        authorization: Option<&str>,
    ) -> Result<T, Error> {
        self.call(method, path, body, authorization)?
            .json()
            .map_err(network)
    }
}
