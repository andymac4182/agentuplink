fn main() {
    let _ = tunnel_exit_node::ConnectionTransport::Masque;
    let _ = tunnel_exit_node::ConnectionTransport::MasqueH2;
    let _ = tunnel_exit_node::ConnectionTransport::Auto;
    let _ = tunnel_masque::connect;
    let _ = tunnel_masque::connect_h2;
    let _ = tunnel_masque::Role::Data;
    let _: Option<tunnel_masque::Socket> = None;
}
