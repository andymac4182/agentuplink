// Use the existing local duplex fixture. Virtual time keeps the
// simulated network delay out of wall-clock measurements.
#[tokio::test(start_paused = true)]
#[ignore = "manual resource measurement"]
async fn profile_lane() {
    use std::io::Write;
    let (connection, redis) = connect(Over::RedisRs, Duration::from_millis(1)).await;
    let width: usize = std::env::var("LANE_WIDTH").unwrap().parse().unwrap();
    let batch = || async {
        match width {
            1 => assert_eq!(echo(&connection, "a").await.unwrap(), "a"),
            4 => {
                let (a, b, c, d) = tokio::join!(
                    echo(&connection, "a"),
                    echo(&connection, "b"),
                    echo(&connection, "c"),
                    echo(&connection, "d")
                );
                assert_eq!(
                    [a.unwrap(), b.unwrap(), c.unwrap(), d.unwrap()],
                    ["a", "b", "c", "d"]
                );
            }
            _ => panic!("expected 1 or 4"),
        }
    };
    for _ in 0..64 {
        batch().await;
    }
    let barrier = |tag| {
        println!("{tag}");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        assert!(std::io::stdin().read_line(&mut line).unwrap() > 0);
    };
    barrier("ready");
    let start = std::time::Instant::now();
    for _ in 0..32768 / width {
        batch().await;
    }
    println!("elapsed {}", start.elapsed().as_nanos());
    barrier("finished");
    drop(connection);
    let turns = redis.await.unwrap();
    assert_eq!(turns.iter().sum::<usize>(), 32768 + 64 * width);
}
