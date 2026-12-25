//! `/openapi.json`: every operation this server has, with its shapes.
//!
//! The API is T3 Code's contract, whose own document is kept beside this file
//! (`scripts/t3-connect/contract.ts` writes it).  What differs here is changed
//! below, and [`tunnel_public::signin::OPENAPI`] adds the sign-in.

use std::sync::LazyLock;

use serde::Serialize;
use serde_json::{Map, Value, json};

const CONTRACT: &str = include_str!("contract.openapi.json");

/// These answer 501 `not_supported`.
const UNSUPPORTED: [&str; 3] = [
    "/v1/client/t3chat-link-requests",
    "/v1/mobile/observe/{projectId}/v1/{signal}",
    "/v1/webhooks/clerk",
];

#[derive(Serialize)]
pub(crate) struct Document {
    #[serde(flatten)]
    shared: &'static Map<String, Value>,
    servers: Value,
}

pub(crate) fn document(relay_url: &str) -> Document {
    static SHARED: LazyLock<Map<String, Value>> = LazyLock::new(shared);
    Document {
        shared: &SHARED,
        servers: json!([{ "url": relay_url }]),
    }
}

fn object(text: &str) -> Map<String, Value> {
    serde_json::from_str(text).expect("the API documents in this build are JSON objects")
}

fn refusal(description: &str) -> Value {
    json!({
        "description": description,
        "content": { "application/json": { "schema": {
            "type": "object",
            "properties": { "error": { "type": "string" } },
            "required": ["error"],
        } } },
    })
}

/// What is the same for every tenant.
fn shared() -> Map<String, Value> {
    let mut document = Value::Object(object(CONTRACT));
    document["info"] = json!({
        "title": "T3 Connect server on Agent Uplink",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "T3 Code's relay contract, and the sign-in its apps use here.",
    });
    let bearer = "The access token of a sign-in at this server, or a Clerk session where the tenant uses Clerk.";
    document["components"]["securitySchemes"]["clientBearer"]["description"] = bearer.into();
    let exchange = &mut document["paths"]["/v1/client/dpop-token"]["post"];
    exchange["summary"] = "Exchange a sign-in for a DPoP access token".into();
    exchange["description"] = "Send the proof in the DPoP header and the access token of the sign-in in subject_token. The token in the answer works only with the proof's key.".into();
    // T3's gateway takes these from anyone; here a linked machine sends them.
    let recover = "/v1/environments/{environmentId}/tunnel";
    let unauthorized = document["paths"][recover]["post"]["responses"]["401"].clone();
    let alert = &mut document["paths"]["/v1/sealed-push/messages"]["post"];
    alert["security"] = json!([{ "environmentBearer": [] }]);
    alert["responses"]["401"] = unauthorized;
    alert["responses"]["404"] = refusal("This tenant names no push gateway");
    if let Some(hooks) =
        document["paths"]["/v1/hooks/{endpointKey}/{hookId}/{token}"].as_object_mut()
    {
        for hook in hooks.values_mut() {
            hook["summary"] = "Pass a webhook to a machine".into();
            hook["responses"] = json!({
                "202": { "description": "Kept until the machine is back" },
                "default": { "description": "The machine's own answer, or the relay's where it gives none" },
            });
        }
    }
    for path in UNSUPPORTED {
        document["paths"][path]["post"]["responses"] =
            json!({ "501": refusal("Not supported by this server") });
    }
    let sign_in = object(tunnel_public::signin::OPENAPI);
    if let (Some(paths), Some(more)) = (
        document["paths"].as_object_mut(),
        sign_in["paths"].as_object(),
    ) {
        paths.extend(more.clone());
    }
    if let (Some(tags), Some(more)) = (document["tags"].as_array_mut(), sign_in["tags"].as_array())
    {
        tags.extend(more.iter().cloned());
    }
    match document {
        Value::Object(document) => document,
        _ => Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// `METHOD /path`, with every parameter written as `{}`.
    fn operation(method: &str, path: &str) -> String {
        let path = path.split(['{', '}']).enumerate();
        let path: String = path
            .map(|(at, part)| if at % 2 == 0 { part } else { "{}" })
            .collect();
        format!("{} {path}", method.to_uppercase())
    }

    fn documented() -> Vec<(String, String, Value)> {
        let document = shared();
        let paths = document["paths"].as_object().expect("paths");
        paths
            .iter()
            .flat_map(|(path, methods)| {
                let methods = methods.as_object().expect("methods");
                methods
                    .iter()
                    .map(|(method, about)| (method.clone(), path.clone(), about.clone()))
            })
            .collect()
    }

    /// The routes a source file adds, read from its text: axum does not list them.
    fn routes(source: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for route in source.split(".route(").skip(1) {
            let mut quoted = route.split('"');
            let before = quoted.next().expect("text before the path");
            assert!(
                before.trim().is_empty(),
                "a path that is not text: {before}"
            );
            let path = quoted.next().expect("a path");
            let handlers = quoted.next().unwrap_or_default();
            for method in ["get", "post", "put", "patch", "delete"] {
                let has = |opening: char| handlers.contains(&format!("{opening}{method}("));
                if has(' ') || has('.') || has('\n') {
                    found.insert(operation(method, path));
                }
            }
        }
        found
    }

    #[test]
    fn every_route_is_documented_and_no_other() {
        let source = include_str!("api.rs");
        let start = source.find("fn router(").expect("the router");
        let end = start + source[start..].find("// Webhooks have").expect("its end");
        let mut served = routes(&source[start..end]);
        assert!(served.remove("GET /openapi.json"));
        // One route takes every webhook.
        for method in ["get", "post", "put", "patch"] {
            served.insert(operation(method, "/v1/hooks/{key}/{hook}/{token}"));
        }
        let documented: BTreeSet<_> = documented()
            .into_iter()
            .filter(|(_, _, about)| about["tags"] != json!(["signIn"]))
            .map(|(method, path, _)| operation(&method, &path))
            .collect();
        assert_eq!(documented, served);
    }

    #[test]
    fn every_reference_leads_somewhere() {
        fn walk(value: &Value, references: &mut BTreeSet<String>) {
            match value {
                Value::Object(members) => {
                    if let Some(Value::String(reference)) = members.get("$ref") {
                        references.insert(reference.clone());
                    }
                    members.values().for_each(|value| walk(value, references));
                }
                Value::Array(items) => items.iter().for_each(|value| walk(value, references)),
                _ => {}
            }
        }
        let document = Value::Object(shared());
        let mut references = BTreeSet::new();
        walk(&document, &mut references);
        assert!(!references.is_empty());
        for reference in references {
            let place = reference
                .strip_prefix('#')
                .expect("a reference in the document");
            assert!(document.pointer(place).is_some(), "{reference}");
        }
        for (method, path, about) in documented() {
            for scheme in about["security"].as_array().into_iter().flatten() {
                for name in scheme.as_object().expect("a scheme").keys() {
                    let known = &document["components"]["securitySchemes"][name];
                    assert!(known.is_object(), "{method} {path}: {name}");
                }
            }
        }
    }

    #[test]
    fn the_page_for_people_names_every_operation() {
        let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/t3-connect-api.md");
        let page = std::fs::read_to_string(page).expect("docs/t3-connect-api.md");
        for (method, path, _) in documented() {
            let name = format!("`{} {path}`", method.to_uppercase());
            assert!(page.contains(&name), "docs/t3-connect-api.md lacks {name}");
        }
    }
}
