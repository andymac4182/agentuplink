//! Standalone FT.CREATE, including the modifier matrices exercised by redis-rs.
//! Options here are explicit command arguments. No production schema builder.
use super::*;

async fn rejection(l: &Lane, fields: Vec<Vec<u8>>, code: &str, detail: &str) {
    let Err(error) = l.0.run(request(&[fields]), end()).await else {
        panic!("expected Search error")
    };
    assert_eq!(error.sent(), transport::Sent::Answered);
    let server = error.server().unwrap();
    assert_eq!(server.code(), Some(code));
    assert!(
        std::str::from_utf8(server.line().text())
            .unwrap()
            .contains(detail)
    );
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn create() {
    let server = Redis::modules(&["rejson", "redisearch"]).await;
    let l = server.lane().await;
    for name in ["", "articles"] {
        let mut request = args("FT.CREATE");
        request.push(name.as_bytes().to_vec());
        request.extend(args("SCHEMA heading TEXT"));
        assert_eq!(l.query_before(&request, end()).await, Ok(ok()));
        rejection(&l, request, "SEARCH_INDEX_EXISTS", "already exists").await;
    }
    for (i,schema) in [
        "ON HASH PREFIX 1 note: SCHEMA label TEXT WEIGHT 2.0 cost NUMERIC quality TAG SEPARATOR ,",
        "ON HASH PREFIX 1 post: SCHEMA label TEXT SORTABLE published NUMERIC SORTABLE kind TAG SORTABLE",
        "ON JSON SCHEMA $.name AS name TEXT $.labels AS labels TAG",
        "ON HASH PREFIX 1 log: LANGUAGE ENGLISH SCHEMA label TEXT cost NUMERIC",
        "SCHEMA code AS first TEXT code AS second TEXT",
        "SCHEMA label TEXT WEIGHT 2.0 extra TEXT",
    ].iter().enumerate() {
        assert_eq!(run(&l,&format!("FT.CREATE idx{i} {schema}")).await,ok());
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn pipeline_create() {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    for i in 0..10 {
        assert_eq!(
            run(
                &l,
                &format!("FT.CREATE individual{i} ON HASH SCHEMA heading TEXT")
            )
            .await,
            ok()
        );
    }
    assert_eq!(
        group(
            &l,
            &["FT.CREATE packed ON HASH SCHEMA heading TEXT", "GET absent"]
        )
        .await,
        [ok(), Bulk(None)]
    );
    assert_eq!(
        run(&l, "FT.SEARCH packed * NOCONTENT").await,
        Array(vec![Int(0)])
    );
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn filter() {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    let mut create = args("FT.CREATE selection ON HASH PREFIX 1 doc: FILTER");
    create.push(br#"@tier == "active""#.to_vec());
    create.extend(args("SCHEMA heading TEXT"));
    assert_eq!(l.query_before(&create, end()).await, Ok(ok()));
    check(
        &l,
        &[
            ("HSET doc:1 tier active heading article", Int(2)),
            ("HSET doc:2 tier hidden heading story", Int(2)),
            ("HSET outside:3 tier active heading unrelated", Int(2)),
        ],
    )
    .await;
    eventually(
        &l,
        "FT.SEARCH selection * NOCONTENT",
        Array(vec![Int(1), bulk("doc:1")]),
    )
    .await;
    assert_eq!(
        run(&l, "FT.SEARCH selection story NOCONTENT").await,
        Array(vec![Int(0)])
    );
    server.close().unwrap();
}

// Run each option alone, then the cumulative prefixes, then each alternative
// alone and with the complete prefix. Mutually exclusive flags never combine
// in a positive case.
fn selections<'a>(flags: &[&'a str], alternatives: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut result = Vec::new();
    for (idx, &option) in flags.iter().enumerate() {
        result.push(vec![option]);
        result.push(flags[..=idx].to_vec());
    }
    for &alternative in alternatives {
        result.push(vec![alternative]);
        let mut all = flags.to_vec();
        all.push(alternative);
        result.push(all);
    }
    result
}

fn options(index: &str, settings: &[&str]) -> Vec<Vec<u8>> {
    let mut fields = args(&format!("FT.CREATE {index}"));
    for setting in settings {
        match *setting {
            "PREFIX 1 doc:" if settings.contains(&"PREFIX 2 tag: log:") => {}
            "PREFIX 2 tag: log:" if settings.contains(&"PREFIX 1 doc:") => {
                fields.extend(args("PREFIX 3 doc: tag: log:"))
            }
            "STOPWORDS 1 red" if settings.contains(&"STOPWORDS 2 blue green") => {}
            "STOPWORDS 2 blue green" if settings.contains(&"STOPWORDS 1 red") => {
                fields.extend(args("STOPWORDS 3 red blue green"))
            }
            "FILTER" => fields.extend([b"FILTER".to_vec(), br#"@tier == "active""#.to_vec()]),
            other => fields.extend(args(other)),
        }
    }
    fields.extend(args("SCHEMA heading TEXT"));
    fields
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn index_options() {
    let server = Redis::modules(&["rejson", "redisearch"]).await;
    let l = server.lane().await;
    let flags = [
        "ON HASH",
        "PREFIX 1 doc:",
        "PREFIX 2 tag: log:",
        "LANGUAGE ENGLISH",
        "SCORE 1.0",
        "NOOFFSETS",
        "STOPWORDS 1 red",
        "STOPWORDS 2 blue green",
        "SKIPINITIALSCAN",
        "FILTER",
        "LANGUAGE_FIELD lang",
        "SCORE_FIELD ranking",
        "TEMPORARY 1",
        "NOHL",
        "NOFREQS",
    ];
    let settings = selections(&flags, &["MAXTEXTFIELDS", "NOFIELDS"]);
    assert_eq!(settings.len(), 34);
    for (i, selected) in settings.iter().enumerate() {
        let request = options(&format!("options{i}"), selected);
        assert_eq!(
            l.query_before(&request, end()).await,
            Ok(ok()),
            "option combination {i}"
        );
    }
    let both = options(
        "bad",
        &[
            "ON JSON",
            "PREFIX 1 doc:",
            "FILTER",
            "LANGUAGE ENGLISH",
            "LANGUAGE_FIELD lang",
            "SCORE 0.5",
            "SCORE_FIELD rank",
            "MAXTEXTFIELDS",
            "NOOFFSETS",
            "TEMPORARY 3600",
            "NOHL",
            "NOFIELDS",
            "NOFREQS",
            "STOPWORDS 1 red",
            "SKIPINITIALSCAN",
        ],
    );
    rejection(
        &l,
        both,
        "SEARCH_QUERY_BAD",
        "MAXTEXTFIELDS cannot be used with NOFIELDS",
    )
    .await;
    server.close().unwrap();
}

// Drop every index immediately. At most eight definitions per request,
// independent of how many combinations the matrix covers.
async fn schemas(l: &Lane, definitions: &[String]) {
    for (batch, items) in definitions.chunks(8).enumerate() {
        let mut commands = Vec::new();
        for (offset, schema) in items.iter().enumerate() {
            let name = format!("case{}", batch * 8 + offset);
            commands.push(args(&format!("FT.CREATE {name} SCHEMA {schema}")));
            commands.push(args(&format!("FT.DROPINDEX {name}")));
        }
        let replies = pipeline(l, &commands).await.unwrap();
        assert_eq!(replies.len(), commands.len());
        for (i, reply) in replies.into_iter().enumerate() {
            assert_eq!(reply, ok(), "case {} command {}", batch * 8 + i / 2, i % 2);
        }
    }
}

async fn fields(kind: &str, flags: &[&str]) {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    let mut schemas_to_check = vec![format!("field {kind}")];
    for selected in selections(flags, &["INDEXMISSING", "NOINDEX"]) {
        let mut tokens = vec!["field"];
        if selected.contains(&"alias") {
            tokens.push("AS label");
        }
        tokens.push(kind);
        // Follow the grammar accepted by Redis. UNF is a modifier of
        // SORTABLE, and a later sort option replaces the earlier one.
        for option in [
            "INDEXMISSING",
            "NOSTEM",
            "WEIGHT 1.0",
            "PHONETIC dm:en",
            "SEPARATOR ,",
            "CASESENSITIVE",
            "WITHSUFFIXTRIE",
            "INDEXEMPTY",
            "SORTABLE",
            "SORTABLE UNF",
            "NOINDEX",
        ] {
            if selected.contains(&option)
                && !(option == "SORTABLE" && selected.contains(&"SORTABLE UNF"))
            {
                tokens.push(option);
            }
        }
        schemas_to_check.push(tokens.join(" "));
    }
    schemas(&l, &schemas_to_check).await;
    let conflict = args(&format!(
        "FT.CREATE bad SCHEMA field {kind} INDEXMISSING NOINDEX"
    ));
    rejection(
        &l,
        conflict,
        "SEARCH_PARSE_ARGS",
        "cannot be defined with both `NOINDEX` and `INDEXMISSING` `field`",
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn text() {
    fields(
        "TEXT",
        &[
            "alias",
            "SORTABLE",
            "NOSTEM",
            "WEIGHT 1.0",
            "WITHSUFFIXTRIE",
            "SORTABLE UNF",
            "PHONETIC dm:en",
            "INDEXEMPTY",
        ],
    )
    .await;
}
#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn tag() {
    fields(
        "TAG",
        &[
            "alias",
            "SORTABLE",
            "SEPARATOR ,",
            "CASESENSITIVE",
            "SORTABLE UNF",
            "WITHSUFFIXTRIE",
            "INDEXEMPTY",
        ],
    )
    .await;
}
#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn numbers_and_geo() {
    for kind in ["NUMERIC", "GEO"] {
        fields(kind, &["alias", "SORTABLE", "SORTABLE UNF"]).await;
    }
    for kind in ["GEOSHAPE SPHERICAL", "GEOSHAPE FLAT"] {
        fields(kind, &["alias"]).await;
    }
}

mod vector;
