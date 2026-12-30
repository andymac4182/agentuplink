use super::*;

const RPC: &str = "call,c=1,in=256,out=1024,wait=1";
const BULK: &str = "bulk,k=32,dir=down,bytes=65536,pause-ms=8";

fn trial(isolated: bool, mode: &str) -> (Options, String, String) {
    let limits = tunnel_transport::PeerTransportLimits::default();
    let mut options = Options::default();
    for (key, value) in [
        ("peer-measure", "1"),
        ("measure", "1"),
        ("mode", mode),
        ("isolation", if isolated { "1" } else { "0" }),
        ("peer", "[::1]:9123"),
        ("conns", "1"),
        ("workers", "1"),
        ("streams", "32"),
        ("rpc-slots", "1"),
        ("bulk-slots", "31"),
        ("queue-slots", "33"),
    ] {
        options.0.insert(key.to_owned(), value.to_owned());
    }
    options.0.insert(
        "conn-window".into(),
        limits.max_connection_body_bytes.to_string(),
    );
    let variant = if isolated { "isolated" } else { "unisolated" };
    let tags = format!(",warm=0,dur=3,min-samples=1,repeat=0,match=trial-1,variant={variant}");
    (options, format!("{RPC}{tags}"), format!("{BULK}{tags}"))
}

#[test]
fn single_and_mixed_trials_share_one_link_and_the_same_resource_limits() {
    assert!(
        Settings::from_options(&Options::default(), &[])
            .unwrap()
            .is_none()
    );
    for mode in ["http2", "h3"] {
        for isolated in [false, true] {
            let (options, call, bulk) = trial(isolated, mode);
            for phase in [
                call.clone(),
                bulk.clone(),
                format!("{call}+{bulk}"),
                format!("{bulk}+{call}"),
            ] {
                let settings = Settings::from_options(&options, &[phase]).unwrap().unwrap();
                assert_eq!(settings.isolation, isolated);
                assert_eq!(settings.classes, IsolationLimits::new(1, 31));
                assert_eq!(
                    settings.limits,
                    AdmissionLimits::new(
                        1,
                        32,
                        33,
                        tunnel_transport::PeerTransportLimits::default().max_connection_body_bytes
                    )
                );
                settings.directory().unwrap();
            }
        }
    }
}

#[test]
fn invalid_or_implicit_controls_are_rejected_before_runtime_start() {
    let (options, call, _) = trial(true, "http2");
    for key in options
        .0
        .keys()
        .filter(|key| !matches!(key.as_str(), "mode" | "peer-measure"))
    {
        let mut altered = options.clone();
        altered.0.remove(key);
        assert!(
            Settings::from_options(&altered, std::slice::from_ref(&call)).is_err(),
            "{key}"
        );
    }
    for (key, value) in [
        ("workers", "0"),
        ("workers", "33"),
        ("workers", "NaN"),
        ("peer-measure", "2"),
        ("measure", "0"),
        ("mode", "h1"),
        ("adapter", "standalone"),
        ("isolation", "2"),
        ("conns", "2"),
        ("peer", "127.0.0.1:1,127.0.0.1:2"),
        ("peer", "localhost"),
        ("streams", "31"),
        ("rpc-slots", "0"),
        ("queue-slots", "65537"),
        ("conn-window", "1"),
    ] {
        let mut altered = options.clone();
        altered.0.insert(key.into(), value.into());
        assert!(
            Settings::from_options(&altered, std::slice::from_ref(&call)).is_err(),
            "{key}={value}"
        );
    }
}

#[test]
fn a_mixed_pair_cannot_change_workload_labels_or_hide_overflow() {
    let (options, call, bulk) = trial(true, "h3");
    let parse = |phases: &[String]| Settings::from_options(&options, phases);
    assert!(parse(&[call.clone(), bulk.clone()]).is_err());
    let max_body = tunnel_transport::PeerTransportLimits::default().max_stream_body_bytes;
    let upload = bulk
        .replace("dir=down", "dir=up")
        .replace("pause-ms=8", "pause-ms=0");
    assert!(parse(&[format!("{call}+{upload}")]).is_ok());
    assert!(parse(&[upload.replace("65536", &(max_body - ENVELOPE).to_string())]).is_ok());
    for invalid in [
        call.clone(),
        bulk.replace("trial-1", "trial-2"),
        bulk.replace("repeat=0", "repeat=1"),
        bulk.replace("dur=3", "dur=4"),
        bulk.replace("warm=0", "warm=1"),
        bulk.replace("variant=isolated", "variant=unisolated"),
        bulk.replace("dir=down", "dir=up"),
        bulk.replace("k=32", "k=4096"),
        bulk.replace("k=32", "k=18446744073709551615"),
        bulk.replace("pause-ms=8", "pause-ms=60000"),
        format!("{bulk},k=1"),
        format!("{bulk},extra=1"),
        upload.replace("65536", &(max_body - ENVELOPE + 1).to_string()),
    ] {
        assert!(parse(&[format!("{call}+{invalid}")]).is_err(), "{invalid}");
    }
}
