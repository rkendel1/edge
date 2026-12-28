mod acme;
mod admin;
mod api;
mod backup;
mod certs;
mod cli;
mod compress;
mod config;
mod dns;
mod doctor;
mod envagent;
mod envcli;
mod envdiscover;
mod envfile;
mod files;
mod http_util;
mod log;
mod manage;
mod ops;
mod proxy;
mod resolver;
mod server;
mod ui;
mod urlpath;
mod util;
mod vars;
mod vars_connect;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = cli::main(args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
