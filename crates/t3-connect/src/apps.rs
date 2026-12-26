//! T3 Code's apps at the tenant's sign-in.

use axum::response::{IntoResponse, Response};
use tunnel_public::{
    pages::Page,
    signin::{AnswerAt, Client},
};
use url::Url;

use crate::contract::wire::{MOBILE_CLIENT_ID, WEB_CLIENT_ID};

pub(crate) const CLI_CLIENT_ID: &str = "t3-code-cli";
const DESKTOP_CLIENT_ID: &str = "t3-desktop";
const WEB_CALLBACK: &str = "/connect/callback";
/// The app's return address for any server, and the one of its builds until
/// then.
const MOBILE_REDIRECTS: [&str; 2] = [
    "com.t3tools.t3code.connect:/oauth/callback",
    "dev.agentuplink.t3code:/oauth/callback",
];

pub(crate) fn clients(web_origins: &[String]) -> Vec<Client> {
    let on_this_computer = || AnswerAt::Loopback {
        host: "127.0.0.1",
        path: "/callback",
    };
    // T3 Code's host serves the web app itself, on loopback.
    let mut web: Vec<AnswerAt> = ["127.0.0.1", "localhost"]
        .map(|host| AnswerAt::Loopback {
            host,
            path: WEB_CALLBACK,
        })
        .into();
    web.extend(
        web_origins
            .iter()
            .map(|origin| AnswerAt::Exactly(format!("{origin}{WEB_CALLBACK}"))),
    );
    let client = |id, name, answers, device| Client {
        id,
        name,
        answers,
        device,
    };
    vec![
        client(
            CLI_CLIENT_ID,
            Some("T3 Code on this computer"),
            vec![on_this_computer()],
            true,
        ),
        client(
            DESKTOP_CLIENT_ID,
            Some("the T3 Code app on this computer"),
            vec![on_this_computer()],
            false,
        ),
        client(
            MOBILE_CLIENT_ID,
            Some("the T3 Code app on this device"),
            MOBILE_REDIRECTS
                .map(|uri| AnswerAt::Exactly(uri.to_owned()))
                .into(),
            false,
        ),
        client(WEB_CLIENT_ID, None, web, false),
    ]
}

/// Whether a sign-in's token may be exchanged by this client of T3 Connect's
/// own contract, which knows two.  The desktop app is the web app there, and
/// a machine's command line is nobody.
pub(crate) fn may_act_as(signed_in: &str, client_id: &str) -> bool {
    match signed_in {
        MOBILE_CLIENT_ID => client_id == MOBILE_CLIENT_ID,
        WEB_CLIENT_ID | DESKTOP_CLIENT_ID => client_id == WEB_CLIENT_ID,
        _ => false,
    }
}

/// Browser sign-in of the T3 Code CLI starts at `/connect` with its request
/// after the `#`, where only the page can read it.
const CONNECT_SCRIPT: &str = "\
(()=>{const q=new URLSearchParams(location.hash.slice(1));\
const s=q.get('state'),c=q.get('challenge'),p=q.get('port')||'34338';\
if(!s||!c||!/^[0-9]{1,5}$/.test(p))return;\
const t=new URLSearchParams({response_type:'code',client_id:'t3-code-cli',\
redirect_uri:'http://127.0.0.1:'+p+'/callback',\
scope:'openid profile email offline_access',state:s,\
code_challenge:c,code_challenge_method:'S256'});\
location.replace('/oauth/authorize?'+t);})()";

pub(crate) async fn connect_page() -> Response {
    Page {
        title: "T3 Connect",
        body: "<p>This page continues a sign-in that T3 Code started. If nothing happens, start \
               again with <b>t3 connect login</b>.</p>"
            .to_owned(),
        script: Some(CONNECT_SCRIPT),
        ..Page::default()
    }
    .into_response()
}

/// Where a page of T3 Code's hosted app is, when the tenant named a web app.
pub(crate) fn hosted_page(web_app: Option<&str>, uri: &http::Uri) -> Option<String> {
    let mut url = Url::parse(web_app?).ok()?;
    url.set_path(uri.path());
    url.set_query(uri.query());
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_is_answered_only_where_it_is_known_to_listen() {
        let clients = clients(&["https://app.example.test".to_owned()]);
        let may = |id: &str, uri: &str| {
            let client = clients.iter().find(|client| client.id == id);
            client.is_some_and(|client| client.answers.iter().any(|at| at.allows(uri)))
        };
        assert!(may(CLI_CLIENT_ID, "http://127.0.0.1:34338/callback"));
        for uri in MOBILE_REDIRECTS {
            assert!(may(MOBILE_CLIENT_ID, uri), "{uri}");
            assert!(!may(WEB_CLIENT_ID, uri), "{uri}");
        }
        assert!(may(
            WEB_CLIENT_ID,
            "https://app.example.test/connect/callback"
        ));
        assert!(may(WEB_CLIENT_ID, "http://localhost:3773/connect/callback"));
        for (client, uri) in [
            (CLI_CLIENT_ID, "http://127.0.0.1/callback"),
            (CLI_CLIENT_ID, "http://127.0.0.1:/callback"),
            (CLI_CLIENT_ID, "http://127.0.0.1:99999/callback"),
            (
                CLI_CLIENT_ID,
                concat!("http://127.0.0.1:80", "@evil.test/callback"),
            ),
            (CLI_CLIENT_ID, "http://127.0.0.1:80/x/callback"),
            (CLI_CLIENT_ID, "http://127.0.0.1:80/callback?x=1"),
            (CLI_CLIENT_ID, "https://app.example.test/connect/callback"),
            (MOBILE_CLIENT_ID, "http://127.0.0.1:80/oauth/callback"),
            (MOBILE_CLIENT_ID, "dev.agentuplink.t3code:/oauth/callback#x"),
            (
                MOBILE_CLIENT_ID,
                "com.t3tools.t3code.connect:/oauth/callback?x=1",
            ),
            (MOBILE_CLIENT_ID, "com.t3tools.t3code:/oauth/callback"),
            (
                WEB_CLIENT_ID,
                "https://app.example.test.evil.test/connect/callback",
            ),
            (WEB_CLIENT_ID, "https://evil.test/connect/callback"),
            (
                WEB_CLIENT_ID,
                "http://localhost.evil.test:80/connect/callback",
            ),
            (WEB_CLIENT_ID, "http://127.0.0.1:80/callback"),
            (DESKTOP_CLIENT_ID, "http://localhost:80/callback"),
            ("other", "http://127.0.0.1:34338/callback"),
        ] {
            assert!(!may(client, uri), "{client} {uri}");
        }
    }

    #[test]
    fn a_machine_cannot_act_as_an_app() {
        assert!(may_act_as(DESKTOP_CLIENT_ID, WEB_CLIENT_ID));
        assert!(may_act_as(MOBILE_CLIENT_ID, MOBILE_CLIENT_ID));
        assert!(!may_act_as(WEB_CLIENT_ID, MOBILE_CLIENT_ID));
        for client in [CLI_CLIENT_ID, WEB_CLIENT_ID, MOBILE_CLIENT_ID] {
            assert!(!may_act_as(CLI_CLIENT_ID, client));
        }
    }

    #[test]
    fn a_hosted_page_stays_on_the_web_app() {
        let page = |uri: &str| hosted_page(Some("https://app.example.test"), &uri.parse().unwrap());
        assert_eq!(
            page("/approve-agent?id=1").unwrap(),
            "https://app.example.test/approve-agent?id=1"
        );
        assert_eq!(
            page("//evil.test/x").unwrap(),
            "https://app.example.test//evil.test/x"
        );
        assert_eq!(hosted_page(None, &"/x".parse().unwrap()), None);
    }
}
