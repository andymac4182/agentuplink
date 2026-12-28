//! Vector set operations in RESP2, including binary arguments and raw results.
use super::*;

const ELEMENTS: [&str; 5] = ["north", "south", "east", "west", "middle"];

async fn clear_attributes(l: &Lane, key: &[u8]) {
    assert_eq!(raw(l, &[b"VSETATTR", key, b"north", b""]).await, Ok(Int(1)));
    assert_eq!(raw(l, &[b"VGETATTR", key, b"north"]).await, Ok(Bulk(None)));
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn points() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for (member, (x, y)) in ELEMENTS
        .into_iter()
        .zip([(1, 1), (-1, -1), (1, -1), (-1, 1), (1, 0)])
    {
        assert_eq!(
            run(&l, &format!("VADD v VALUES 2 {x} {y} {member}")).await,
            Int(1)
        );
        let got = array(run(&l, &format!("VEMB v {member}")).await);
        assert_eq!(got.len(), 2);
        close(&got[0], f64::from(x), 0.001);
        close(&got[1], f64::from(y), 0.001);
    }
    check(
        &l,
        &[
            ("VCARD v", Int(5)),
            ("VDIM v", Int(2)),
            ("VADD v VALUES 2 0 0 zero", Int(1)),
            ("VCARD v", Int(6)),
            ("VREM v zero", Int(1)),
            ("VCARD v", Int(5)),
            (r#"VSETATTR v north {"item":"tree","n":12}"#, Int(1)),
            ("VGETATTR v north", bulk(r#"{"item":"tree","n":12}"#)),
        ],
    )
    .await;
    clear_attributes(&l, b"v").await;
    server.close().unwrap();
}

fn binary(floats: &[f32]) -> Vec<u8> {
    floats.iter().flat_map(|x| x.to_le_bytes()).collect()
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn similarity() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for (member, vector, kind, n) in [
        ("north", "1 1", "A", 10),
        ("south", "-1 -1", "A", 31),
        ("east", "1 -1", "B", 40),
        ("west", "-1 1", "A", 22),
        ("middle", "1 0", "B", 7),
    ] {
        let line =
            format!(r#"VADD v VALUES 2 {vector} {member} SETATTR {{"kind":"{kind}","n":{n}}}"#);
        assert_eq!(run(&l, &line).await, Int(1));
    }
    assert_eq!(array(run(&l, "VSIM v ELE north").await)[0], bulk("north"));
    let binary = binary(&[0.875, 0.125]);
    let expected = list(&["middle", "north", "east", "west", "south"]);
    assert_eq!(
        raw(&l, &[b"VSIM", b"v", b"FP32", &binary]).await,
        Ok(expected.clone())
    );
    for coords in [
        format!("{} {}", 0.875f32, 0.125f32),
        format!("{} {}", 0.875f64, 0.125f64),
        "0.875 0.125".to_owned(),
    ] {
        assert_eq!(
            run(&l, &format!("VSIM v VALUES 2 {coords}")).await,
            expected
        );
    }
    let scores = array(run(&l, "VSIM v ELE north WITHSCORES COUNT 4").await);
    assert_eq!(scores.len(), 8);
    assert_eq!(&scores[..2], &[bulk("north"), bulk("1")]);
    for (filter, names) in [
        (r#".kind == "A""#, vec!["north", "west", "south"]),
        (r#".kind == "A" && .n > 15"#, vec!["west", "south"]),
    ] {
        assert_eq!(
            raw(
                &l,
                &[
                    b"VSIM",
                    b"v",
                    b"ELE",
                    b"north",
                    b"FILTER",
                    filter.as_bytes()
                ]
            )
            .await,
            Ok(list(&names))
        );
    }
    let mut cmd = args("VSIM v ELE north WITHSCORES COUNT 10 EF 100 FILTER");
    cmd.push(br#".kind == "A""#.to_vec());
    cmd.extend(args("FILTER-EF 10 TRUTH NOTHREAD"));
    let got = array(l.query_before(&cmd, end()).await.unwrap());
    assert_eq!(got.len(), 6);
    for (pair, (name, score)) in
        got.as_chunks::<2>()
            .0
            .iter()
            .zip([("north", 1.), ("west", 0.5), ("south", 0.)])
    {
        assert_eq!(pair[0], bulk(name));
        close(&pair[1], score, 0.001);
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn projection_and_graph() {
    let server = Redis::start().await;
    let l = server.lane().await;
    let kind = Simple(b"int8".to_vec());
    for (name, point) in ELEMENTS.into_iter().zip([
        [1., 2., 3., 4.],
        [-2., 1., 0., 0.5],
        [0., 0., 1., 2.],
        [9., 4., 1., 2.],
        [1., 3., 1., -2.],
    ]) {
        let mut cmd = args("VADD r REDUCE 3 FP32");
        cmd.push(binary(&point));
        cmd.push(name.as_bytes().to_vec());
        cmd.extend(args("CAS Q8 EF 300 M 4"));
        if name == "north" {
            cmd.extend(args(r#"SETATTR {"row":1}"#));
        }
        assert_eq!(l.query_before(&cmd, end()).await, Ok(Int(1)));
        assert_eq!(array(run(&l, &format!("VEMB r {name}")).await).len(), 3);
        let raw = array(run(&l, &format!("VEMB r {name} RAW")).await);
        assert_eq!(raw.len(), 4);
        assert_eq!(raw[0], kind);
        assert!(matches!(&raw[1],Bulk(Some(v)) if v.len()==3));
    }
    let info = run(&l, "VINFO r").await;
    for (key, want) in [
        ("quant-type", kind),
        ("hnsw-m", Int(4)),
        ("vector-dim", Int(3)),
        ("projection-input-dim", Int(4)),
        ("size", Int(5)),
        ("attributes-count", Int(1)),
    ] {
        assert_eq!(
            find_field(&info, &Simple(key.as_bytes().to_vec())),
            Some(&want)
        );
    }
    let links = array(run(&l, "VLINKS r north").await);
    let scored = array(run(&l, "VLINKS r north WITHSCORES").await);
    assert!(!links.is_empty());
    assert_eq!(links.len(), scored.len());
    for (layer, with_scores) in links.into_iter().zip(scored) {
        let names = array(layer);
        let pairs = array(with_scores);
        assert_eq!(pairs.len(), 2 * names.len());
        for (pair, member) in pairs.as_chunks::<2>().0.iter().zip(names) {
            assert_eq!(pair[0], member);
            assert!(number(&pair[1]).is_finite());
        }
    }
    let names = ELEMENTS.map(bulk);
    assert!(names.contains(&run(&l, "VRANDMEMBER r").await));
    for (count, want) in [(2, 2), (6, 5)] {
        let chosen = array(run(&l, &format!("VRANDMEMBER r {count}")).await);
        assert_eq!(chosen.len(), want);
        for (index, member) in chosen.iter().enumerate() {
            assert!(names.contains(member));
            assert!(!chosen[..index].contains(member));
        }
    }
    assert_eq!(run(&l, "VGETATTR r north").await, bulk(r#"{"row":1}"#));
    clear_attributes(&l, b"r").await;
    assert_eq!(
        run(
            &l,
            r#"VADD alt REDUCE 5 VALUES 6 1 0 3 0 5 1 x CAS Q8 EF 300 M 16 SETATTR {"row":2}"#
        )
        .await,
        Int(1)
    );
    assert_eq!(run(&l, "VDIM alt").await, Int(5));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn missing() {
    let server = Redis::start().await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("VCARD absent", Int(0)),
            ("VADD v VALUES 2 1 1 north", Int(1)),
            ("VINFO absent", NullArray),
            ("VRANDMEMBER absent", Bulk(None)),
            ("VRANDMEMBER absent 1", Array(vec![])),
            ("VRANDMEMBER absent 0", Array(vec![])),
            ("VSIM absent ELE north", Array(vec![])),
            ("VSIM absent VALUES 2 1 1", Array(vec![])),
        ],
    )
    .await;
    for pair in ["absent north", "v absent"] {
        for verb in ["VEMB", "VLINKS", "VGETATTR"] {
            assert_eq!(run(&l, &format!("{verb} {pair}")).await, Bulk(None));
        }
        assert_eq!(run(&l, &format!("VREM {pair}")).await, Int(0));
        assert_eq!(
            run(&l, &format!(r#"VSETATTR {pair} {{"kind":"x"}}"#)).await,
            Int(0)
        );
    }
    error_line(&l, "VDIM absent", "ERR key does not exist").await;
    expect_error(&l, "VADD v VALUES 3 1 1 1 wrong", "ERR").await;
    expect_error(&l, "VSIM v ELE absent", "ERR").await;
    assert_eq!(run(&l, "VCARD v").await, Int(1));
    server.close().unwrap();
}
