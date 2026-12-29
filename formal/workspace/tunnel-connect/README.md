# CONNECT request form

Lean specifies which HTTP upgrade requests may choose a connection form and
proves the method, header and token requirements. Kani compiles the production
classifier and exhausts all supplied method, carrier and token flags. It
checks that only the matching capsule token can select capsules, WebSocket
wins when a legacy request advertises both protocols, and a refused request
does not become a classic CONNECT through the upgrade classifier.

The Rust request tests exercise the adapter that reads the method, URI,
headers and extended protocol from HTTP request parts. This suite models the
choice after their extraction. Target parsing and authorization have their
own tests.
