//! HTTP/1.1 browser requests on the existing bounded management transport.
use super::{Page, ui};
use crate::config::hex32;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    str,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const FORM: &[u8] = b"application/x-www-form-urlencoded";
const JSON: &[u8] = b"application/json";
const PREFERENCES: &str = "__Host-radix-preferences";

fn cookie_name(host: &str) -> String {
    let port = host
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(443);
    format!("__Host-radix-console-{port}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Asset {
    Styles,
    Script,
    PasskeyScript,
    EnrollScript,
    LogoSvg,
    FaviconSvg,
    FaviconIco,
    Icon32,
    AppleTouchIcon,
    Icon192,
    Icon512,
    IconMaskable512,
    Manifest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Endpoint {
    Page(Page),
    Home,
    Login,
    LoginState,
    Logout,
    Diagnostics,
    Review(Page),
    NasPolicyReview,
    Apply(Page),
    DeviceProfile,
    Inventory(InventoryRoute),
    Asset(Asset),
    EnrollmentCa,
    EnrollPage,
    EnrollInfo,
    EnrollRedeem,
    Preferences,
    Operator(OperatorRoute),
    Passkey(PasskeyRoute),
    Missing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InventoryRoute {
    CreateUser,
    UserStatus,
    UserProfile,
    CreateDevice,
    ReassignDevice,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OperatorRoute {
    Create,
    Access,
    Reset,
    Password,
    RemovePasskey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PasskeyRoute {
    LoginBegin,
    LoginFinish,
    RegisterBegin,
    RegisterFinish,
}

pub(crate) struct Request {
    pub(super) endpoint: Endpoint,
    pub(super) post: bool,
    pub(super) host: String,
    pub(super) origin: Option<String>,
    pub(super) session: Option<[u8; 32]>,
    pub(super) preferences: Option<String>,
    pub(super) accept_language: Option<String>,
    pub(super) query: Fields,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Fields(HashMap<String, Zeroizing<String>>);

impl Fields {
    pub(super) fn decode(encoded: &[u8]) -> Option<Self> {
        let mut fields = Self::default();
        if encoded.is_empty() {
            return Some(fields);
        }
        for pair in encoded.split(|b| *b == b'&') {
            let at = pair.iter().position(|b| *b == b'=')?;
            let key = unescape(&pair[..at])?;
            if fields.0.len() == 11
                || key.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return None;
            }
            let value = unescape(&pair[at + 1..])?;
            if fields.0.insert(key.to_string(), value).is_some() {
                return None;
            }
        }
        Some(fields)
    }

    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|value| value.as_str())
    }

    pub(super) fn only(&self, allowed: &[&str]) -> bool {
        self.0.keys().all(|key| allowed.contains(&key.as_str()))
    }

    pub(super) fn empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn unescape(src: &[u8]) -> Option<Zeroizing<String>> {
    let mut utf8 = Zeroizing::new(Vec::with_capacity(src.len()));
    let mut input = src.iter().copied();
    while let Some(byte) = input.next() {
        let byte = match byte {
            b'%' => {
                let a = char::from(input.next()?).to_digit(16)?;
                let b = char::from(input.next()?).to_digit(16)?;
                (a * 16 + b) as u8
            }
            b'+' => b' ',
            byte => byte,
        };
        if byte == 0 {
            return None;
        }
        utf8.push(byte);
    }
    Some(Zeroizing::new(str::from_utf8(&utf8).ok()?.to_owned()))
}

pub(crate) fn valid_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.len() > 253 {
        return false;
    }
    let port = if let Some(remainder) = authority.strip_prefix('[') {
        let Some((ip, tail)) = remainder.split_once(']') else {
            return false;
        };
        let Ok(address) = ip.parse::<Ipv6Addr>() else {
            return false;
        };
        if address.to_ipv4_mapped().is_some() || address.to_string() != ip {
            return false;
        }
        tail
    } else {
        let index = authority.find(':').unwrap_or(authority.len());
        let (name, tail) = authority.split_at(index);
        if !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) {
            return false;
        }
        let last = name.rsplit('.').next().unwrap_or_default();
        let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|suffix| suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if numeric && name.parse::<Ipv4Addr>().is_err() {
            return false;
        }
        tail
    };
    port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            digits.bytes().all(|byte| byte.is_ascii_digit())
                && !digits.starts_with('0')
                && digits.parse::<u16>().is_ok_and(|value| value != 443)
        })
}

pub(crate) fn is_console(raw: &[u8]) -> bool {
    raw.split(|byte| *byte == b' ').nth(1).is_some_and(|path| {
        path == b"/"
            || path == b"/console"
            || path.starts_with(b"/console/")
            || path == b"/enroll"
            || path.starts_with(b"/enroll/")
            || path == b"/favicon.ico"
            || path == b"/apple-touch-icon.png"
    })
}

impl Request {
    pub(crate) fn parse_head(raw: &[u8], body_limit: usize) -> Option<(Self, usize)> {
        let mut fields = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut fields);
        if req.parse(raw).ok()? != httparse::Status::Complete(raw.len())
            || req.version != Some(1)
            || raw
                .split(|b| *b == b'\n')
                .any(|line| !line.is_empty() && !line.ends_with(b"\r"))
        {
            return None;
        }
        let post = match req.method? {
            "POST" => true,
            "GET" => false,
            _ => return None,
        };
        let target = req.path?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let endpoint = if post {
            match path {
                "/console/login" => Endpoint::Login,
                "/console/logout" => Endpoint::Logout,
                "/console/diagnostics" => Endpoint::Diagnostics,
                "/console/devices/profile" => Endpoint::DeviceProfile,
                "/console/devices/create" => Endpoint::Inventory(InventoryRoute::CreateDevice),
                "/console/devices/reassign" => Endpoint::Inventory(InventoryRoute::ReassignDevice),
                "/console/devices/users/create" | "/console/owners/create" => {
                    Endpoint::Inventory(InventoryRoute::CreateUser)
                }
                "/console/devices/users/status" | "/console/owners/status" => {
                    Endpoint::Inventory(InventoryRoute::UserStatus)
                }
                "/console/owners/profile" => Endpoint::Inventory(InventoryRoute::UserProfile),
                "/enroll/info" => Endpoint::EnrollInfo,
                "/enroll/redeem" => Endpoint::EnrollRedeem,
                "/console/policies/review" => Endpoint::Review(Page::Policies),
                "/console/policies/nas/review" => Endpoint::NasPolicyReview,
                "/console/credentials/review" => Endpoint::Review(Page::Credentials),
                "/console/enforcement/review" => Endpoint::Review(Page::Enforcement),
                "/console/policies/apply" => Endpoint::Apply(Page::Policies),
                "/console/credentials/apply" => Endpoint::Apply(Page::Credentials),
                "/console/enforcement/apply" => Endpoint::Apply(Page::Enforcement),
                "/console/operators/create" => Endpoint::Operator(OperatorRoute::Create),
                "/console/operators/access" => Endpoint::Operator(OperatorRoute::Access),
                "/console/operators/reset" => Endpoint::Operator(OperatorRoute::Reset),
                "/console/account/password" => Endpoint::Operator(OperatorRoute::Password),
                "/console/account/passkeys/remove" => {
                    Endpoint::Operator(OperatorRoute::RemovePasskey)
                }
                "/console/passkeys/login/begin" => Endpoint::Passkey(PasskeyRoute::LoginBegin),
                "/console/passkeys/login/finish" => Endpoint::Passkey(PasskeyRoute::LoginFinish),
                "/console/passkeys/register/begin" => {
                    Endpoint::Passkey(PasskeyRoute::RegisterBegin)
                }
                "/console/passkeys/register/finish" => {
                    Endpoint::Passkey(PasskeyRoute::RegisterFinish)
                }
                _ => Endpoint::Missing,
            }
        } else {
            match path {
                "/" => Endpoint::Home,
                "/console/login" => Endpoint::Login,
                "/console/login/state" => Endpoint::LoginState,
                "/console/assets/console.css" => Endpoint::Asset(Asset::Styles),
                "/console/assets/console.js" => Endpoint::Asset(Asset::Script),
                "/console/assets/passkeys.js" => Endpoint::Asset(Asset::PasskeyScript),
                "/console/assets/enroll.js" => Endpoint::Asset(Asset::EnrollScript),
                "/console/assets/logo.svg" => Endpoint::Asset(Asset::LogoSvg),
                "/console/assets/favicon.svg" => Endpoint::Asset(Asset::FaviconSvg),
                "/console/assets/favicon.ico" | "/favicon.ico" => {
                    Endpoint::Asset(Asset::FaviconIco)
                }
                "/console/assets/icon-32.png" => Endpoint::Asset(Asset::Icon32),
                "/console/assets/apple-touch-icon.png" | "/apple-touch-icon.png" => {
                    Endpoint::Asset(Asset::AppleTouchIcon)
                }
                "/console/assets/icon-192.png" => Endpoint::Asset(Asset::Icon192),
                "/console/assets/icon-512.png" => Endpoint::Asset(Asset::Icon512),
                "/console/assets/icon-maskable-512.png" => Endpoint::Asset(Asset::IconMaskable512),
                "/console/assets/site.webmanifest" => Endpoint::Asset(Asset::Manifest),
                "/console/preferences" => Endpoint::Preferences,
                "/console/ca.pem" => Endpoint::EnrollmentCa,
                "/enroll" => Endpoint::EnrollPage,
                path => Page::from_path(path).map_or(Endpoint::Missing, Endpoint::Page),
            }
        };
        let query = Fields::decode(query.as_bytes())?;
        if post && !query.empty() {
            return None;
        }
        let mut host = None;
        let mut origin = None;
        let mut cookies = None;
        let mut length = None;
        let mut accept_language = None;
        let mut form = false;
        let media = if matches!(
            endpoint,
            Endpoint::Passkey(_) | Endpoint::EnrollInfo | Endpoint::EnrollRedeem
        ) {
            JSON
        } else {
            FORM
        };
        for field in req.headers {
            match field.name.to_ascii_lowercase().as_str() {
                "host" if host.is_none() => {
                    host = Some(str::from_utf8(field.value).ok()?.to_owned())
                }
                "origin" if origin.is_none() => {
                    origin = Some(str::from_utf8(field.value).ok()?.to_owned());
                }
                "cookie" if cookies.is_none() => cookies = Some(str::from_utf8(field.value).ok()?),
                "content-length"
                    if length.is_none() && field.value.iter().all(u8::is_ascii_digit) =>
                {
                    length = Some(str::from_utf8(field.value).ok()?.parse::<usize>().ok()?);
                }
                "accept-language" if accept_language.is_none() => {
                    if field.value.len() <= 512 {
                        accept_language = str::from_utf8(field.value).ok().map(str::to_owned);
                    }
                }
                "content-type" if !form && post && field.value.eq_ignore_ascii_case(media) => {
                    form = true;
                }
                "host" | "origin" | "cookie" | "content-length" | "content-type"
                | "transfer-encoding" | "content-encoding" | "expect" | "upgrade" | "trailer"
                | "authorization" => return None,
                _ => {}
            }
        }
        let length = length.unwrap_or(0);
        if (post && (!form || !(1..=body_limit).contains(&length))) || (!post && length != 0) {
            return None;
        }
        let host = host?;
        let expected_cookie = cookie_name(&host);
        let mut session = None;
        let mut preferences = None;
        for cookie in cookies.unwrap_or("").split(';') {
            if let Some((name, value)) = cookie.trim().split_once('=') {
                if name == expected_cookie {
                    if session.is_some() {
                        return None;
                    }
                    session = Some(hex32(value.as_bytes())?);
                } else if name == PREFERENCES && value.len() <= 20 {
                    preferences = Some(value.to_owned());
                }
            }
        }
        Some((
            Self {
                endpoint,
                post,
                host,
                origin,
                session,
                preferences,
                accept_language,
                query,
                body: Zeroizing::new(Vec::new()),
            },
            length,
        ))
    }
}

pub(crate) struct Response {
    pub(crate) status: u16,
    mime: &'static str,
    html: Zeroizing<String>,
    asset: &'static [u8],
    location: Option<String>,
    cookie: Option<String>,
}

impl Response {
    pub(super) fn html(status: u16, html: String) -> Self {
        Self {
            status,
            mime: "text/html; charset=utf-8",
            html: Zeroizing::new(html),
            asset: b"",
            location: None,
            cookie: None,
        }
    }

    pub(super) fn error(
        status: u16,
        title: &str,
        message: &str,
        preferences: ui::Preferences,
    ) -> Self {
        Self::html(status, ui::error(status, title, message, preferences))
    }

    pub(super) fn asset(mime: &'static str, asset: &'static [u8]) -> Self {
        Self {
            mime,
            asset,
            ..Self::html(200, String::new())
        }
    }

    pub(super) fn pem(body: String) -> Self {
        Self {
            mime: "application/x-pem-file; charset=utf-8",
            html: body.into(),
            ..Self::html(200, String::new())
        }
    }

    pub(super) fn redirect(location: impl Into<String>) -> Self {
        Self {
            location: Some(location.into()),
            ..Self::html(303, String::new())
        }
    }

    pub(super) fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            mime: "application/json",
            ..Self::html(status, value.to_string())
        }
    }

    pub(super) fn preferences_cookie(mut self, preferences: ui::Preferences) -> Self {
        self.cookie = Some(format!(
            "{PREFERENCES}={}.{}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000",
            preferences.locale.as_str(),
            preferences.theme.as_str()
        ));
        self
    }

    pub(super) fn cookie(mut self, host: &str, value: &str, max_age: Option<u32>) -> Self {
        let age = max_age.map_or_else(String::new, |max_age| format!("; Max-Age={max_age}"));
        self.cookie = Some(format!(
            "{}={value}; Path=/; Secure; HttpOnly; SameSite=Strict{age}",
            cookie_name(host)
        ));
        self
    }

    pub(crate) fn reason(&self) -> &'static str {
        match self.status {
            200 => "OK",
            303 => "See Other",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            429 => "Too Many Requests",
            _ => "Service Unavailable",
        }
    }

    pub(crate) async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> std::io::Result<()> {
        use std::fmt::Write;
        let body = if self.asset.is_empty() {
            self.html.as_bytes()
        } else {
            self.asset
        };
        let mut header = Zeroizing::new(format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
             Cache-Control: no-store\r\nReferrer-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\n\
             Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)\r\n\
             Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'self'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n",
            self.status,
            self.reason(),
            self.mime,
            body.len()
        ));
        if let Some(location) = &self.location {
            write!(header, "Location: {location}\r\n").expect("write to string");
        }
        if let Some(cookie) = &self.cookie {
            write!(header, "Set-Cookie: {cookie}\r\n").expect("write to string");
        }
        header.push_str("\r\n");
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;
        stream.shutdown().await
    }
}

pub(super) fn query_value(value: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("write to string");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_decoding_keeps_exact_ids_and_rejects_duplicate_fields() {
        let fields = Fields::decode(b"csr_sha256=abcd&device=lab%2BA%2F7").unwrap();
        assert_eq!(fields.get("csr_sha256"), Some("abcd"));
        assert_eq!(fields.get("device"), Some("lab+A/7"));
        assert!(Fields::decode(b"device=x&devi%63e=y").is_none());
        assert!(Fields::decode(b"device=%ff").is_none());
        assert!(Fields::decode(b"device=%00").is_none());
    }

    #[test]
    fn origin_config_accepts_each_family_and_refuses_ambiguous_authorities() {
        for origin in [
            "https://radix.test",
            "https://127.0.0.1:8443",
            "https://[::1]:8443",
        ] {
            assert!(valid_origin(origin), "{origin}");
        }
        for origin in [
            "http://radix.test",
            "https://radix.test/",
            "https://radix.test:443",
            "https://radix.test:0",
            "https://user@radix.test",
            "https://[::1]evil.example",
            "https://[0:0:0:0:0:0:0:1]:8443",
            "https://127.1:8443",
        ] {
            assert!(!valid_origin(origin), "{origin}");
        }
        assert_eq!(cookie_name("[::1]"), "__Host-radix-console-443");
        assert_ne!(
            cookie_name("radix.test:8443"),
            cookie_name("radix.test:9443")
        );
    }
}
