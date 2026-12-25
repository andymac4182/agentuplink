//! The few pages people see: signing in, a code from a terminal, and what
//! went wrong.  Plain HTML that loads nothing.

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use t3_connect_core::sha256;

const STYLE: &str = "
:root{color-scheme:light dark;font:16px/1.5 system-ui,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center}
main{max-width:26rem;padding:2rem}
h1{font-size:1.35rem;margin:0 0 .75rem}
p{margin:.5rem 0}
.code{font:600 1.6rem ui-monospace,monospace;letter-spacing:.12em}
.actions{display:flex;gap:.75rem;margin-top:1.5rem}
button,a.button{font:inherit;padding:.6rem 1.1rem;border-radius:.5rem;border:1px solid GrayText;
background:Canvas;color:CanvasText;cursor:pointer;text-decoration:none}
button.main,a.main{background:CanvasText;color:Canvas;border-color:CanvasText}
input[type=text]{font:600 1.4rem ui-monospace,monospace;letter-spacing:.12em;width:100%;
box-sizing:border-box;padding:.6rem;border-radius:.5rem;border:1px solid GrayText;
text-transform:uppercase}
small{color:GrayText}
";

pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[derive(Default)]
pub(crate) struct Page<'a> {
    pub(crate) status: StatusCode,
    pub(crate) title: &'a str,
    /// HTML.  Whoever writes it escapes what is not its own.
    pub(crate) body: String,
    /// Where a form's answer may lead, besides this origin.
    pub(crate) form_leads_to: Option<&'a str>,
    pub(crate) script: Option<&'a str>,
    /// Go on to this address without a click.
    pub(crate) go_on_to: Option<&'a str>,
}

impl IntoResponse for Page<'_> {
    fn into_response(self) -> Response {
        let hash = |text: &str| {
            use base64::{Engine, engine::general_purpose::STANDARD};
            format!("'sha256-{}'", STANDARD.encode(sha256(text.as_bytes())))
        };
        let script = self
            .script
            .map(|script| format!("<script>{script}</script>"))
            .unwrap_or_default();
        let html = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>{title}</title><style>{STYLE}</style></head>\
             <body><main><h1>{title}</h1>{body}</main>{script}</body></html>",
            title = escape(self.title),
            body = self.body,
        );
        let policy = format!(
            "default-src 'none'; style-src {}; script-src {}; form-action 'self' {}; \
             base-uri 'none'; frame-ancestors 'none'",
            hash(STYLE),
            self.script.map_or_else(|| "'none'".to_owned(), hash),
            self.form_leads_to.unwrap_or_default(),
        );
        let mut response = (self.status, html).into_response();
        let headers = response.headers_mut();
        let mut set = |name, value: &str| {
            if let Ok(value) = HeaderValue::try_from(value) {
                headers.insert(name, value);
            }
        };
        set(header::CONTENT_TYPE, "text/html; charset=utf-8");
        set(header::CONTENT_SECURITY_POLICY, &policy);
        set(header::X_FRAME_OPTIONS, "DENY");
        set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        // Forms need their own origin; nobody else learns an address.
        set(header::REFERRER_POLICY, "same-origin");
        set(header::CACHE_CONTROL, "no-store");
        if let Some(next) = self.go_on_to {
            set(header::REFRESH, &format!("0;url={next}"));
        }
        response
    }
}

/// The source a policy names for an address a form may lead to.
pub(crate) fn source_of(address: &str) -> Option<String> {
    let (scheme, rest) = address.split_once(':')?;
    if !matches!(scheme, "http" | "https") {
        return Some(format!("{scheme}:"));
    }
    let host = rest.strip_prefix("//")?.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{host}"))
}

/// Something that ends here, in words for the person who sees it.
pub(crate) fn message(status: StatusCode, title: &str, text: &str) -> Response {
    Page {
        status,
        title,
        body: format!("<p>{}</p>", escape(text)),
        ..Page::default()
    }
    .into_response()
}

/// Browser sign-in of the T3 Code CLI starts at `/connect` with its request
/// after the `#`, where only the page can read it.
pub(crate) const CONNECT_SCRIPT: &str = "\
(()=>{const q=new URLSearchParams(location.hash.slice(1));\
const s=q.get('state'),c=q.get('challenge'),p=q.get('port')||'34338';\
if(!s||!c||!/^[0-9]{1,5}$/.test(p))return;\
const t=new URLSearchParams({response_type:'code',client_id:'t3-code-cli',\
redirect_uri:'http://127.0.0.1:'+p+'/callback',\
scope:'openid profile email offline_access',state:s,\
code_challenge:c,code_challenge_method:'S256'});\
location.replace('/oauth/authorize?'+t);})()";

/// What makes a link an invitation follows its `#`.  Sent on at once, and out
/// of the address.
pub(crate) const INVITATION_SCRIPT: &str = "\
(()=>{const s=location.hash.slice(1),f=document.getElementById('invitation');\
if(!s)return;history.replaceState(null,'',location.pathname);\
f.elements.secret.value=s;f.submit();})()";

/// Turns the options in a page into a question to the browser, and its answer
/// into a form.  Everything binary is base64url in both.
pub(crate) const PASSKEY_SCRIPT: &str = "\
(()=>{const f=document.getElementById('passkey'),p=document.getElementById('problem'),\
o=JSON.parse(f.dataset.options),make=f.dataset.does==='create',\
from=t=>Uint8Array.from(atob(t.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)),\
to=b=>btoa(Array.from(new Uint8Array(b),c=>String.fromCharCode(c)).join(''))\
.replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');\
o.challenge=from(o.challenge);if(o.user)o.user.id=from(o.user.id);\
for(const k of o.excludeCredentials||[])k.id=from(k.id);\
let busy=false;\
f.addEventListener('submit',async e=>{e.preventDefault();if(busy)return;busy=true;\
p.textContent='';try{\
if(!window.PublicKeyCredential)throw new Error('none');\
const c=await navigator.credentials[make?'create':'get']({publicKey:o}),r=c.response,\
a={clientDataJSON:to(r.clientDataJSON)};\
if(make){a.attestationObject=to(r.attestationObject);}\
else{a.authenticatorData=to(r.authenticatorData);a.signature=to(r.signature);\
a.userHandle=r.userHandle?to(r.userHandle):null;}\
f.elements.credential.value=JSON.stringify({id:c.id,rawId:to(c.rawId),type:c.type,response:a});\
f.submit();}catch(x){busy=false;p.textContent=\
x.message==='none'?'This browser has no passkeys. Open this page in another one.':\
x.name==='InvalidStateError'?'This device has a passkey for you here already.':\
make?'No passkey was added. Try again.':'No passkey was used. Try again.';}});})()";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_become_markup() {
        let page = message(StatusCode::OK, "<b>", "\"><script>alert(1)</script>");
        let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(policy.contains("script-src 'none'"));
        assert_eq!(
            escape("\"><script>'&"),
            "&quot;&gt;&lt;script&gt;&#39;&amp;"
        );
    }

    #[test]
    fn a_policy_names_the_origin_or_the_scheme() {
        let source = |address| source_of(address).unwrap();
        assert_eq!(
            source("http://127.0.0.1:34338/callback"),
            "http://127.0.0.1:34338"
        );
        assert_eq!(source("dev.app:/oauth/callback"), "dev.app:");
    }
}
