mod certs;
mod config;
mod util;

fn main() {
    println!("edge {}", env!("CARGO_PKG_VERSION"));
}
