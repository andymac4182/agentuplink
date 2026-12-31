//! The ordinary script and the new one on the same catalog at the same instant.
//!
//! Each case damages a few fields of a working catalog, runs the ordinary
//! script and the one with the quick body in front of it inside one script,
//! with one clock, and compares the replies and the errors.
use super::super::service_owners::{DEVICE_ONCE_SOURCE, DEVICE_SOURCE};
use super::super::{REDIS_OPERATION_TIMEOUT, command, recovery::RecoveryConnection};
use super::CONSUMER_DEVICE;
use redis_transport::{Decode, Value};

const TENANT: &str = "00000001-0000-4000-8000-000000000001";
const USER: &str = "00000002-0000-4000-8000-000000000001";
const DEVICE: &str = "00000003-0000-4000-8000-000000000001";
const SERVICE: &str = "00000004-0000-4000-8000-000000000001";
const OTHER: &str = "00000005-0000-4000-8000-000000000001";
const OPERATION: &str = "http:forward";
const AT: i64 = 1_800_000_000_000_000;
const HOUR: i64 = 3_600_000_000;

/// What a damaged field may hold.
const ODD: &[&str] = &[
    "",
    "0",
    "1",
    "2",
    "-1",
    "true",
    "x",
    " 1",
    "1e3",
    "nan",
    "inf",
    "007",
    "1800000000000000",
    "1799999999999999",
    "1800000000000001",
    "1800000002000000",
    "1700000000000000",
    "99999999999999999999",
    "{}",
    "null",
    "[]",
    "\"x\"",
    r#"{"operations":[]}"#,
    r#"{"operations":["other"]}"#,
    r#"{"operations":"http:forward"}"#,
    r#"{"operations":{"1":"http:forward"}}"#,
    r#"{"operations":[["http:forward"]]}"#,
    "{\"operations\":[\"http:forward\"",
    OTHER,
    TENANT,
    "00000001-0000-4000-8000-00000000000A",
    "00000001-0000-4000-8000-0000000000001",
];

/// Tenants that a person can be in besides their own.
const ODD_TENANTS: &[&str] = &[OTHER, "x", "", "00000001-0000-4000-8000-00000000000A"];

/// A small generator, so that a failing case can be run again.
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % limit as u64).expect("small")
    }

    fn one<'a, T: ?Sized>(&mut self, of: &[&'a T]) -> &'a T {
        of[self.below(of.len())]
    }
}

/// When the relay began the read: now, or up to and past the five seconds
/// that an answer lasts.
fn started(dice: &mut Dice, plain: bool) -> String {
    let ago = if plain {
        0
    } else {
        *dice.one(&[&0, &0, &0, &0, &4_999_999, &5_000_000, &6_000_000])
    };
    (AT - ago).to_string()
}

struct Names {
    base: String,
}

impl Names {
    fn key(&self, rest: &str) -> String {
        format!("{}{rest}", self.base)
    }

    /// Every hash an allowed call reads, with its fields.
    fn hashes(&self) -> Vec<(String, Vec<(&'static str, String)>)> {
        let route = format!("{TENANT}:{DEVICE}");
        let later = (AT + HOUR).to_string();
        let text = |value: &str| value.to_owned();
        vec![
            (self.key("identity"), vec![("user_id", text(USER))]),
            (
                self.key(&format!("tenant:{TENANT}")),
                vec![("active", text("1"))],
            ),
            (
                self.key(&format!("membership:{TENANT}:{USER}")),
                vec![("active", text("1"))],
            ),
            (
                self.key(&format!("device:{route}")),
                vec![
                    ("active", text("1")),
                    ("owner_user_id", text(USER)),
                    ("display_name", text("exit one")),
                    ("last_seen_at_us", AT.to_string()),
                    ("device_version", text("4")),
                    ("owner_epoch", text("2")),
                ],
            ),
            (
                self.key(&format!("service:{route}:{SERVICE}")),
                vec![
                    ("active", text("1")),
                    ("service_type", text("http-forward")),
                    ("display_name", text("web")),
                    ("capabilities", text("{}")),
                    ("version", text("1")),
                ],
            ),
            (
                self.key(&format!("grant:{TENANT}:{USER}:{DEVICE}:{SERVICE}")),
                vec![
                    ("active", text("1")),
                    ("expires_at_us", later.clone()),
                    ("revision", text("7")),
                    (
                        "permissions",
                        format!(r#"{{"operations":["other","{OPERATION}"]}}"#),
                    ),
                    ("constraints", text("{}")),
                ],
            ),
            (
                self.key(&format!("coord:owner:{route}")),
                vec![
                    ("node_id", text("relay-a")),
                    ("boot_id", text("boot")),
                    ("session_id", text("session")),
                    ("owner_epoch", text("3")),
                    ("lease_expires_at_us", later),
                ],
            ),
        ]
    }

    fn strings(&self) -> Vec<(String, String)> {
        vec![
            (self.key("incarnation"), "incarnation".into()),
            (self.key("run"), "run".into()),
        ]
    }

    fn sets(&self) -> Vec<(String, &'static str)> {
        vec![
            (self.key(&format!("idx:user_tenants:{USER}")), TENANT),
            (self.key(&format!("idx:devices:{TENANT}")), DEVICE),
            (
                self.key(&format!("idx:services:{TENANT}:{DEVICE}")),
                SERVICE,
            ),
        ]
    }

    /// A working catalog, in place of whatever the last case left.
    fn write(&self, pipe: &mut command::Pipeline) {
        for (key, fields) in self.hashes() {
            pipe.cmd("DEL").arg(&key).ignore();
            let mut args = vec![key];
            for (field, value) in fields {
                args.push(field.to_owned());
                args.push(value);
            }
            pipe.cmd("HSET").arg(&args).ignore();
        }
        for (key, value) in self.strings() {
            pipe.cmd("SET").arg(&key).arg(value).ignore();
        }
        for (key, member) in self.sets() {
            pipe.cmd("DEL").arg(&key).ignore();
            pipe.cmd("SADD").arg(&key).arg(member).ignore();
        }
        pipe.cmd("DEL")
            .arg(self.key(&format!("tenant:{OTHER}")))
            .ignore();
        pipe.cmd("DEL")
            .arg(self.key(&format!("membership:{OTHER}:{USER}")))
            .ignore();
    }

    /// Damage one thing and say what.
    fn damage(&self, dice: &mut Dice, pipe: &mut command::Pipeline) -> String {
        let (hashes, strings, sets) = (self.hashes(), self.strings(), self.sets());
        match dice.below(12) {
            0..=6 => {
                let (key, fields) = &hashes[dice.below(hashes.len())];
                let field = fields[dice.below(fields.len())].0;
                if dice.below(4) == 0 {
                    pipe.cmd("HDEL").arg(key).arg(field).ignore();
                    format!("{key} without {field}")
                } else {
                    let value = dice.one(ODD);
                    pipe.cmd("HSET").arg(key).arg(field).arg(value).ignore();
                    format!("{key} {field} = {value}")
                }
            }
            7 => {
                let (key, _) = &strings[dice.below(strings.len())];
                if dice.below(2) == 0 {
                    pipe.cmd("DEL").arg(key).ignore();
                    format!("no {key}")
                } else {
                    pipe.cmd("SET").arg(key).arg("x").ignore();
                    format!("{key} = x")
                }
            }
            8 => {
                let (key, member) = &sets[dice.below(sets.len())];
                pipe.cmd("SREM").arg(key).arg(*member).ignore();
                format!("{key} without {member}")
            }
            9 => {
                // One key gone, or of a type that no script can read.
                let keys: Vec<&String> = hashes
                    .iter()
                    .map(|(key, _)| key)
                    .chain(strings.iter().map(|(key, _)| key))
                    .chain(sets.iter().map(|(key, _)| key))
                    .collect();
                let key = keys[dice.below(keys.len())];
                pipe.cmd("DEL").arg(key).ignore();
                if dice.below(3) == 0 {
                    return format!("no {key}");
                }
                pipe.cmd("RPUSH").arg(key).arg("x").ignore();
                format!("{key} is a list")
            }
            10 => {
                let tenant = dice.one(ODD_TENANTS);
                pipe.cmd("SADD")
                    .arg(self.key(&format!("idx:user_tenants:{USER}")))
                    .arg(tenant)
                    .ignore();
                let active = dice.one(&["1", "0"]);
                pipe.cmd("HSET")
                    .arg(self.key(&format!("tenant:{tenant}")))
                    .arg("active")
                    .arg(active)
                    .ignore();
                pipe.cmd("HSET")
                    .arg(self.key(&format!("membership:{tenant}:{USER}")))
                    .arg("active")
                    .arg("1")
                    .ignore();
                format!("tenant {tenant:?} too, active {active}")
            }
            _ => {
                pipe.cmd("HSET")
                    .arg(self.key(&format!("device:{TENANT}:{DEVICE}")))
                    .arg("note")
                    .arg("kept")
                    .ignore();
                "nothing that is read".into()
            }
        }
    }

    fn consumer_call(&self, dice: &mut Dice, at: &str, plain: bool) -> (Vec<String>, Vec<String>) {
        let owner = plain || dice.below(4) != 0;
        let mut keys = vec![self.key("identity")];
        let tenant = if plain {
            ""
        } else {
            dice.one(&["", "", TENANT, TENANT, OTHER])
        };
        let device = if plain {
            DEVICE
        } else {
            dice.one(&[DEVICE, DEVICE, DEVICE, DEVICE, DEVICE, DEVICE, OTHER])
        };
        let service = if plain {
            SERVICE
        } else {
            dice.one(&[SERVICE, SERVICE, SERVICE, SERVICE, SERVICE, SERVICE, OTHER])
        };
        let start = started(dice, plain);
        let mut args: Vec<String> = [
            &self.base, tenant, "", "", "", "0", at, "1000", "32000", "2000000", "5000000", device,
        ]
        .map(ToOwned::to_owned)
        .to_vec();
        args.extend([at, &start, "2000000", "5000000", service].map(ToOwned::to_owned));
        if owner {
            keys.extend([self.key("incarnation"), self.key("run")]);
            args.push(self.key("coord:owner:"));
            args.extend(["incarnation", "run", OPERATION].map(ToOwned::to_owned));
        }
        (keys, args)
    }
}

/// The ordinary answer, the new one and the quick body's own, each as
/// `[1, reply]` or `[0, error]`.  All three see one clock.
fn side_by_side(ordinary: &str, new: &str, quick: &str) -> String {
    let mut source = String::from(
        "local clock = redis.call('TIME')\nclock = {ARGV[#ARGV - 1], ARGV[#ARGV]}\n\
         ARGV[#ARGV] = nil ARGV[#ARGV] = nil\n",
    );
    for (name, body) in [("ordinary", ordinary), ("new", new), ("quick", quick)] {
        source.push_str(&format!("local function {name}(KEYS, ARGV)\n"));
        source.push_str(&body.replace("redis.call('TIME')", "clock"));
        source.push_str("end\n");
    }
    source.push_str(
        r#"
local function run(one)
  local ok, reply = pcall(one, KEYS, ARGV)
  if ok then return {1, reply or 'nothing'} end
  if type(reply) == 'table' then reply = reply.err end
  return {0, (string.gsub(tostring(reply), '^user_script:%d+:', ''))}
end
return {run(ordinary), run(new), run(quick)}
"#,
    );
    source
}

#[derive(Debug, Eq, PartialEq)]
enum ObservedValue {
    Status(Vec<u8>),
    Integer(i64),
    Bulk(Vec<u8>),
    Null,
    NullArray,
    Array(Vec<ObservedValue>),
    Error(String),
}

fn observed(value: Value<'_>) -> ObservedValue {
    match value {
        Value::Status(bytes) => ObservedValue::Status(bytes.to_vec()),
        Value::Integer(number) => ObservedValue::Integer(number),
        Value::Bulk(bytes) => ObservedValue::Bulk(bytes.to_vec()),
        Value::Null => ObservedValue::Null,
        Value::NullArray => ObservedValue::NullArray,
        Value::Array(values) => ObservedValue::Array(values.map(observed).collect()),
        Value::Error(error) => ObservedValue::Error(error.code().unwrap_or("OTHER").to_owned()),
    }
}

async fn run_pipeline(
    connection: &mut RecoveryConnection,
    pipeline: command::Pipeline,
) -> Result<(), crate::CatalogError> {
    let Some((request, ignored)) = pipeline.request() else {
        return Ok(());
    };
    let reply = connection
        .run(request, super::super::REDIS_OPERATION_TIMEOUT)
        .await?;
    let mut values = reply.values();
    for _ in ignored {
        let value = values.next().ok_or_else(|| {
            crate::CatalogError::Serialization("once-test pipeline reply shape".into())
        })?;
        command::decode::<()>(value).map_err(crate::CatalogError::from)?;
    }
    if values.next().is_some() {
        return Err(crate::CatalogError::Serialization(
            "once-test pipeline reply shape".into(),
        ));
    }
    Ok(())
}

fn outcome(values: Vec<Value<'_>>) -> (i64, ObservedValue) {
    let [status, reply]: [Value<'_>; 2] = values
        .try_into()
        .expect("the side-by-side script returns status and reply");
    (
        command::decode(status).expect("integer answer status"),
        observed(reply),
    )
}

/// What the quick body leaves out of a listing: other services of the device,
/// and with them the highest revision.  No case here has another service, so
/// nothing needs to be left out of the comparison.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn each_key_once_answers_as_the_ordinary_scripts_do() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL");
    let mut connection = super::super::recovery::open_test_connection(&url)
        .await
        .expect("connect");
    let names = Names {
        base: format!("tunnel-catalog:once-{}:", uuid::Uuid::new_v4().simple()),
    };
    let script = side_by_side(&DEVICE_SOURCE, &DEVICE_ONCE_SOURCE, CONSUMER_DEVICE);
    let single: Vec<(String, &str, Option<&str>)> = names
        .hashes()
        .iter()
        .flat_map(|(key, fields)| {
            fields.iter().flat_map(move |(field, _)| {
                let values = ODD.iter().map(|value| Some(*value)).chain([None]);
                values.map(move |value| (key.clone(), *field, value))
            })
        })
        .collect();
    let cases: usize = std::env::var("ONCE_CASES")
        .map_or(single.len() + 3_000, |cases| cases.parse().expect("number"));
    // Answered by the quick body, refused by the ordinary script, failed.
    let mut seen = [0_usize; 3];
    for case in 0..cases {
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15 ^ (case as u64 + 1));
        for _ in 0..4 {
            dice.below(2);
        }
        let mut pipe = command::pipeline();
        names.write(&mut pipe);
        run_pipeline(&mut connection, pipe).await.expect("write");
        let mut damage = Vec::new();
        if let Some((key, field, value)) = single.get(case) {
            // First every field alone with every value, and without one.
            let mut pipe = command::pipeline();
            match value {
                Some(value) => {
                    pipe.cmd("HSET").arg(key).arg(*field).arg(*value).ignore();
                }
                None => {
                    pipe.cmd("HDEL").arg(key).arg(*field).ignore();
                }
            }
            run_pipeline(&mut connection, pipe).await.expect("damage");
            damage.push(format!("{key} {field} = {value:?}"));
        } else {
            for _ in 0..[0, 1, 1, 1, 2, 2, 3, 4][dice.below(8)] {
                let mut pipe = command::pipeline();
                damage.push(names.damage(&mut dice, &mut pipe));
                // Refused where an earlier damage left a key of another type.
                let _ = run_pipeline(&mut connection, pipe).await;
            }
        }
        // Redis's clock beside the caller's, up to both limits and past them.
        let plain = case < single.len();
        let ahead = if plain {
            0
        } else {
            *dice.one(&[
                &0,
                &0,
                &0,
                &1,
                &-1,
                &900_000,
                &-900_000,
                &-2_000_000,
                &-2_000_001,
                &5_000_000,
                &5_000_001,
            ])
        };
        let now: i64 = AT + ahead;
        let clock = [now.div_euclid(1_000_000), now.rem_euclid(1_000_000)].map(|n| n.to_string());
        let at = AT.to_string();
        let (keys, args) = names.consumer_call(&mut dice, &at, plain);
        let mut call_args = args.clone();
        call_args.extend(clock);
        let request = super::super::eval_command(&script, &keys, &call_args).request();
        let reply = connection
            .run(request, REDIS_OPERATION_TIMEOUT)
            .await
            .expect("three answers");
        let responses: Vec<Vec<Value<'_>>> =
            Decode::decode(reply.value()).expect("three side-by-side answers");
        let [ordinary, new, quick]: [Vec<Value<'_>>; 3] =
            responses.try_into().expect("three side-by-side answers");
        let (ordinary_status, ordinary_reply) = outcome(ordinary);
        let (new_status, new_reply) = outcome(new);
        let (quick_status, quick_reply) = outcome(quick);
        let about = format!("case {case}, clock {ahead}: {damage:?} {args:?}");
        assert_eq!(
            (new_status, &new_reply),
            (ordinary_status, &ordinary_reply),
            "{about}"
        );
        let left = quick_status == 1 && quick_reply == ObservedValue::Bulk(b"nothing".to_vec());
        if !left {
            // What the quick body says, or trips over, the ordinary script
            // says too.
            assert_eq!(
                (quick_status, quick_reply),
                (ordinary_status, ordinary_reply),
                "{about}"
            );
        }
        seen[match (ordinary_status, left) {
            (1, false) => 0,
            (1, true) => 1,
            _ => 2,
        }] += 1;
    }
    let mut pipe = command::pipeline();
    for (key, _) in names.hashes() {
        pipe.cmd("DEL").arg(key).ignore();
    }
    for (key, _) in names.strings() {
        pipe.cmd("DEL").arg(key).ignore();
    }
    for (key, _) in names.sets() {
        pipe.cmd("DEL").arg(key).ignore();
    }
    for tenant in ODD_TENANTS {
        pipe.cmd("DEL")
            .arg(names.key(&format!("tenant:{tenant}")))
            .ignore();
        pipe.cmd("DEL")
            .arg(names.key(&format!("membership:{tenant}:{USER}")))
            .ignore();
    }
    run_pipeline(&mut connection, pipe).await.expect("clean");
    println!("quick, left to the ordinary script, failed: {seen:?}");
    // The comparison is worth something only if every way was taken often.
    assert!(seen.iter().all(|count| *count >= cases / 100));
}
