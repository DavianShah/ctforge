//! CTFORGE binary entry point.

use ctforge::SCHEMA_VERSION;

fn main() {
    println!(
        "ctforge {} (schema {SCHEMA_VERSION})",
        env!("CARGO_PKG_VERSION")
    );
}
