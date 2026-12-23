use base64::{engine::general_purpose::STANDARD, Engine};
use digest_auth::{AuthContext, HttpMethod, WwwAuthenticateHeader};
use url::{Position, Url};

pub struct DavRequest {
    url: Url,
    origin: url::Origin,
    user: String,
    password: String,
    method: String,
    challenge: Option<WwwAuthenticateHeader>,
    redirects: u8,
}

pub(crate) fn http(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

impl DavRequest {
    pub fn new(
        base: &str,
        user: String,
        password: String,
        method: String,
        path: &str,
    ) -> Option<Self> {
        let mut url = Url::parse(base.trim()).ok()?;
        if !http(&url)
            || !matches!(method.as_str(), "OPTIONS" | "MKCOL" | "PUT" | "GET")
            || user.contains(['\r', '\n'])
            || password.contains(['\r', '\n'])
        {
            return None;
        }
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut parts = url.path_segments_mut().ok()?;
            parts.pop_if_empty();
            for part in path.split('/').filter(|s| !s.is_empty()) {
                if matches!(part, "." | "..") || part.contains('\\') {
                    return None;
                }
                parts.push(part);
            }
            if matches!(method.as_str(), "OPTIONS" | "MKCOL") {
                parts.push("");
            }
        }
        Some(Self {
            origin: url.origin(),
            url,
            user,
            password,
            method,
            challenge: None,
            redirects: 0,
        })
    }

    pub fn headers(&mut self) -> Option<(String, Option<String>)> {
        let auth = if self.url.origin() != self.origin
            || (self.user.is_empty() && self.password.is_empty())
        {
            None
        } else if let Some(prompt) = &mut self.challenge {
            let context = AuthContext::new_with_method(
                self.user.as_str(),
                self.password.as_str(),
                &self.url[Position::BeforePath..Position::AfterQuery],
                None::<&[u8]>,
                HttpMethod::from(self.method.as_str()),
            );
            let header = prompt.respond(&context).ok()?.to_string();
            if header.contains(['\r', '\n']) {
                return None;
            }
            Some(header)
        } else {
            Some(format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{}", self.user, self.password))
            ))
        };
        Some((self.url.to_string(), auth))
    }

    pub fn response(
        &mut self,
        status: u16,
        location: Option<&str>,
        challenges: &[String],
    ) -> Option<bool> {
        let done = match self.method.as_str() {
            "OPTIONS" => matches!(status, 200 | 204),
            "MKCOL" => matches!(status, 200 | 201 | 204 | 405),
            "PUT" => matches!(status, 200 | 201 | 204),
            "GET" => status == 200,
            _ => false,
        };
        if done {
            return Some(true);
        }
        if status == 401
            && self.challenge.is_none()
            && self.url.origin() == self.origin
            && (!self.user.is_empty() || !self.password.is_empty())
        {
            self.challenge = Some(challenges.iter().find_map(|line| {
                let at = line.to_ascii_lowercase().find("digest ")?;
                digest_auth::parse(&line[at..]).ok()
            })?);
            return Some(false);
        }
        if !matches!(status, 301 | 302 | 303 | 307 | 308) || self.redirects >= 5 {
            return None;
        }
        let next = self.url.join(location.filter(|s| !s.is_empty())?).ok()?;
        if !http(&next)
            || (self.url.scheme() == "https" && next.scheme() != "https")
            || (matches!(self.method.as_str(), "MKCOL" | "PUT") && next.origin() != self.origin)
        {
            return None;
        }
        self.redirects += 1;
        self.url = next;
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_archive_or_credentials_cross_the_origin() {
        let mut get = DavRequest::new(
            "https://a.example/data/",
            "a".into(),
            "b".into(),
            "GET".into(),
            "/backup name.zip",
        )
        .unwrap();
        assert_eq!(
            get.headers().unwrap().0,
            "https://a.example/data/backup%20name.zip"
        );
        assert_eq!(
            get.response(302, Some("https://b.example"), &[]),
            Some(false)
        );
        assert!(get.headers().unwrap().1.is_none());
        assert_eq!(
            get.response(401, None, &["Digest realm=\"a\", nonce=\"n\"".into()]),
            None
        );
        let mut put = DavRequest::new(
            "https://a.example/",
            "".into(),
            "".into(),
            "PUT".into(),
            "/backup.zip",
        )
        .unwrap();
        assert!(put.response(307, Some("https://b.example"), &[]).is_none());
        assert!(put.response(307, Some("http://a.example"), &[]).is_none());
    }
}
