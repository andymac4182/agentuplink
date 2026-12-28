use super::*;

// Expected hashes and distances recorded independently using redis-cli.
// Keep the third location outside the search circle around either other point.
const SUN: i64 = 3_266_985_731_727_642;
const BAY: i64 = 3_266_877_604_838_096;

fn coordinate(value: &Value, lon: f64, lat: f64) {
    let Array(coords) = value else {
        panic!("expected coordinates")
    };
    assert_eq!(coords.len(), 2);
    close(&coords[0], lon, 0.00001);
    close(&coords[1], lat, 0.00001);
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn locations() {
    let server = Redis::start().await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("GEOADD one 153.02 -27.47 sun", Int(1)),
            ("GEOADD g 153.02 -27.47 sun 153.4 -28 bay", Int(2)),
            ("GEODIST g sun unknown m", Bulk(None)),
            ("GEOHASH g sun", list(&["r7hgdp1z8m0"])),
            ("GEOHASH g sun bay", list(&["r7hgdp1z8m0", "r7j0dwy2pj0"])),
            ("GEOHASH g miss", Array(vec![Bulk(None)])),
            ("GEOPOS g miss", Array(vec![NullArray])),
        ],
    )
    .await;
    close(&run(&l, "GEODIST g sun bay m").await, 69818.2066, 0.01);
    close(&run(&l, "GEODIST g sun bay km").await, 69.8182, 0.001);
    let single = array(run(&l, "GEOPOS one sun").await);
    assert_eq!(single.len(), 1);
    coordinate(&single[0], 153.02, -27.47);
    let multiple = array(run(&l, "GEOPOS g sun bay").await);
    assert_eq!(multiple.len(), 2);
    assert_eq!(multiple[0], single[0]);
    coordinate(&multiple[1], 153.4, -28.);
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn radius() {
    let server = Redis::start().await;
    let l = server.lane().await;
    assert_eq!(
        run(&l, "GEOADD g 153.02 -27.47 sun 153.4 -28 bay 152 -28 hill").await,
        Int(3)
    );
    let query = "GEORADIUS g 153 -27.5 100 km";
    let mut names: Vec<_> = array(run(&l, query).await).into_iter().map(bytes).collect();
    names.sort();
    assert_eq!(names, [b"bay", b"sun"]);
    let distances = array(run(&l, &format!("{query} WITHDIST COUNT 2 ASC")).await);
    assert_eq!(distances.len(), 2);
    for (item, (name, distance)) in distances.into_iter().zip([("sun", 3.8768), ("bay", 68.14)]) {
        let row = array(item);
        assert_eq!(row.len(), 2);
        assert_eq!(row[0], bulk(name));
        close(&row[1], distance, 0.001);
    }
    let mut farthest = array(run(&l, &format!("{query} WITHCOORD COUNT 1 DESC")).await);
    assert_eq!(farthest.len(), 1);
    let row = array(farthest.pop().unwrap());
    assert_eq!(row.len(), 2);
    assert_eq!(row[0], bulk("bay"));
    coordinate(&row[1], 153.4, -28.);
    let hashes = Array(vec![
        Array(vec![bulk("sun"), Int(SUN)]),
        Array(vec![bulk("bay"), Int(BAY)]),
    ]);
    check(
        &l,
        &[
            (&format!("{query} WITHHASH ASC"), hashes),
            ("GEORADIUS g 153 -27.5 100000 m COUNT 1 ASC", list(&["sun"])),
            (&format!("{query} COUNT 1 ASC STORE near"), Int(1)),
            (
                "ZRANGE near 0 -1 WITHSCORES",
                list(&["sun", &SUN.to_string()]),
            ),
            (&format!("{query} COUNT 2 STOREDIST distances"), Int(2)),
            ("ZRANGE distances 0 -1", list(&["sun", "bay"])),
            ("GEORADIUSBYMEMBER g bay 100 km ASC", list(&["bay", "sun"])),
        ],
    )
    .await;
    close(&run(&l, "ZSCORE distances sun").await, 3.8768, 0.001);
    close(&run(&l, "ZSCORE distances bay").await, 68.14, 0.001);
    let items = array(
        run(
            &l,
            "GEORADIUSBYMEMBER g bay 100 km WITHCOORD WITHDIST WITHHASH ASC",
        )
        .await,
    );
    assert_eq!(items.len(), 2);
    for (item, (name, dist, hash, lon, lat)) in items.into_iter().zip([
        ("bay", 0., BAY, 153.4, -28.),
        ("sun", 69.8182, SUN, 153.02, -27.47),
    ]) {
        let row = array(item);
        assert_eq!(row.len(), 4);
        assert_eq!(row[0], bulk(name));
        close(&row[1], dist, 0.001);
        assert_eq!(row[2], Int(hash));
        coordinate(&row[3], lon, lat);
    }
    server.close().unwrap();
}
