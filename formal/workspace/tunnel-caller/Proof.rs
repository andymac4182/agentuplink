#[allow(dead_code)]
#[path = "../../../crates/tunnel-caller/src/service_route.rs"]
mod service_route;

use service_route::{ServiceRoute, ServiceSuffix};

#[kani::proof]
fn service_route_selects_exact_suffix_tag() {
    let route = match kani::any::<u8>() % 4 {
        0 => ServiceRoute::Mcp,
        1 => ServiceRoute::Acp,
        2 => ServiceRoute::Files,
        _ => ServiceRoute::Computer,
    };
    let expected = match route {
        ServiceRoute::Mcp => ServiceSuffix::HttpMcp,
        ServiceRoute::Acp => ServiceSuffix::HttpAcp,
        ServiceRoute::Files => ServiceSuffix::Files,
        ServiceRoute::Computer => ServiceSuffix::HttpComputer,
    };

    assert_eq!(route.suffix(), expected);
    kani::cover!(matches!(route, ServiceRoute::Mcp));
    kani::cover!(matches!(route, ServiceRoute::Acp));
    kani::cover!(matches!(route, ServiceRoute::Files));
    kani::cover!(matches!(route, ServiceRoute::Computer));
}
