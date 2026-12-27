//! Fewer bytes and fewer round trips, and older ends that know of neither.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio_tungstenite::tungstenite::handshake;

use super::*;
use crate::{Answer, FIRST, FIRST_READ, Hello};

/// What `ask` takes on the way, each way.
async fn carried(home: &Home, key: &AppKey, text: &str) -> [usize; 2] {
    let (app, mut kept, _) = recorded(home);
    let mut http = open(app, home.machine.fingerprint(), key, None)
        .await
        .unwrap();
    // The first answer says what the machine can do.
    ask(&mut http, "").await.unwrap();
    drain(&mut kept);
    assert!(ask(&mut http, text).await.unwrap().ends_with(text));
    let pieces = drain(&mut kept);
    [true, false].map(|way| {
        let of_one = pieces.iter().filter(|(app, _)| *app == way);
        of_one.map(|(_, piece)| piece.len()).sum()
    })
}

#[tokio::test]
async fn text_takes_less_both_ways_and_noise_no_more() {
    let home = Home::new().await;
    let key = home.approved().await;
    let text = "fn main() { println!(\"some text of a program\"); }\n".repeat(4000);
    let [up, down] = carried(&home, &key, &text).await;
    assert!(
        up < text.len() / 20 && down < text.len() / 20,
        "{up} {down}"
    );
    let noise = noise(200_000);
    let [up, down] = carried(&home, &key, &noise).await;
    let most = noise.len() + noise.len() / 50 + 2000;
    assert!(up < most && down < most, "{up} {down}");
}

/// An app from before says nothing of zstd, and one that does may find a
/// machine from before.
#[tokio::test]
async fn an_older_end_gets_what_it_knows() {
    let older = r#"{"key":"a","signature":"b"}"#;
    let older: Hello = serde_json::from_str(older).unwrap();
    assert!(!older.zstd && older.here.is_none());
    let older = serde_json::from_str(r#"{"answer":"welcome"}"#).unwrap();
    let expected = Answer::Welcome {
        passing: false,
        zstd: false,
        tickets: Vec::new(),
        direct: Vec::new(),
    };
    assert_eq!(expected, older);

    let home = Home::new().await;
    let key = home.approved().await;
    let (app, machine) = duplex(1 << 16);
    home.serve(machine);
    let request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
    let (socket, _) = tokio_tungstenite::client_async(request, app).await.unwrap();
    let machine = home.machine.fingerprint();
    let mut http = app::connect_with(link::stream(socket), machine, None, |exported| {
        let hello = key.hello(exported, None, None)?;
        Ok(Hello {
            zstd: false,
            ..hello
        })
    })
    .await
    .unwrap();
    let text = "the same again and again. ".repeat(4000);
    let request = Request::post(format!("https://{HOST}/"))
        .body(body(&text))
        .unwrap();
    http.http.ready().await.unwrap();
    let answer = http.http.send_request(request).await.unwrap();
    assert!(!answer.headers().contains_key(crate::packed::PACKED));
    let said = answer.into_body().collect().await.unwrap().to_bytes();
    assert!(said.ends_with(text.as_bytes()));
}

/// A service or an app that says a body is packed when it is not, or in a way
/// that nobody knows, gets an error and nothing else.
#[tokio::test]
async fn nobody_else_says_what_is_packed() {
    let home = Home::new().await;
    let (_key, mut http, _served) = home.entered().await;
    for (way, status) in [
        ("zstd", StatusCode::BAD_GATEWAY),
        ("br", StatusCode::UNSUPPORTED_MEDIA_TYPE),
    ] {
        let request = Request::post(format!("https://{HOST}/"))
            .header("x-agent-uplink-packed", way)
            .body(body("this is not packed at all"))
            .unwrap();
        http.http.ready().await.unwrap();
        let answer = http.http.send_request(request).await.unwrap();
        assert_eq!(answer.status(), status, "{way}");
    }
    ask(&mut http, "and it goes on").await.unwrap();
    // Nor a length that a service could read as another one.
    let before = home.requests();
    for lengths in [
        &["+5"][..],
        &["5, 5"],
        &[" 5"],
        &["0x5"],
        &[""],
        &["5", "6"],
    ] {
        let mut request =
            Request::post(format!("https://{HOST}/")).header("x-agent-uplink-packed", "zstd");
        for length in lengths {
            request = request.header("x-agent-uplink-length", *length);
        }
        http.http.ready().await.unwrap();
        let request = request.body(body("12345")).unwrap();
        let answer = http.http.send_request(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{lengths:?}");
    }
    assert_eq!(home.requests(), before, "the service saw none of them");
}

/// The app's first TLS bytes come with its request, and the machine's answer
/// to them right behind the one to that.
#[tokio::test]
async fn the_first_message_can_come_with_the_request() {
    let home = Home::new().await;
    let key = home.approved().await;
    let machine = home.machine.fingerprint();
    for as_it_should in [true, false] {
        let (app, mut near) = duplex(1 << 16);
        let opening = {
            let key = AppKey::from_pkcs8(&key.to_pkcs8().unwrap()).unwrap();
            tokio::spawn(async move { app::connect(app, machine, &key, None, None).await })
        };
        // Whole in one piece, as TLS writes it.
        let mut first = vec![0; 1 << 14];
        let length = near.read(&mut first).await.unwrap();
        let mut said = URL_SAFE_NO_PAD.encode(&first[..length]);
        if !as_it_should {
            said.replace_range(..4, "AAAA");
        }
        let mut request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
        request.headers_mut().insert(FIRST, said.parse().unwrap());
        let (relay, end) = duplex(1 << 16);
        home.serve(end);
        let opened: (_, handshake::client::Response) =
            tokio_tungstenite::client_async(request, relay)
                .await
                .unwrap();
        let (socket, answer) = opened;
        let read = answer
            .headers()
            .get(FIRST)
            .is_some_and(|it| it == FIRST_READ);
        assert_eq!(read, as_it_should);
        let mut far = link::stream(socket);
        if !read {
            far.write_all(&first[..length]).await.unwrap();
            far.flush().await.unwrap();
        }
        tokio::spawn(async move { tokio::io::copy_bidirectional(&mut near, &mut far).await });
        let mut http = opening.await.unwrap().unwrap();
        assert!(ask(&mut http, "sooner").await.unwrap().ends_with("sooner"));
    }
}
