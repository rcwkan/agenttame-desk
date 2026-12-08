//! `tamehub`: AgentTame Hub server and policy signer (see `tame::cc`). Serves agent endpoints
//! (`GET /v1/bundle`, `POST /v1/logs`, `GET /v1/skills/<sha256>`) and the AgentTame Hub web UI at `/`.
//!
//!   tamehub keygen <key.pk8>                                     new P-256 signing key; prints the public key (hex)
//!   tamehub publish --key <key.pk8> --policy <dir> --bundles <dir> [--ttl-days 30]
//!   tamehub check --policy <dir>                                  its data is valid and it compiles; prints its rules (JSON)
//!   tamehub eval --policy <dir>                                   red-team evaluation of a policy folder (JSON)
//!   tamehub skills index                                          the trusted sources' skills, each at its newest commit (JSON)
//!   tamehub skills fetch --source <id> --commit <sha> --path <skill folder> --bundles <dir>
//!                                                              one of them as a library package in <dir>; prints its entry
//!   tamehub skills check --package <file>                         every text file of a skill package checked: its risk (JSON)
//!   tamehub serve (--bundles <dir> --evidence <file.jsonl> | --data <dir>) [--listen <addr>]
//!              [--web] [--admin-user <user>] [--admin-password <pass>] [--auth-token <token>]
//!   tamehub user --data <dir> set <user> --password <pass> [--role admin|viewer]
//!   tamehub user --data <dir> remove <user>
//!   tamehub user --data <dir> list

use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env_truthy(name: &str) -> bool {
    matches!(env_nonempty(name).as_deref(), Some("1" | "true" | "TRUE" | "yes" | "YES"))
}

fn usage() -> String {
    "usage: tamehub keygen <key.pk8> | publish --key K --policy DIR --bundles DIR [--ttl-days N] | check --policy DIR | eval --policy DIR | \
     skills index | skills fetch --source ID --commit SHA --path FOLDER --bundles DIR | skills check --package FILE | \
     serve (--bundles DIR --evidence FILE | --data DIR) [--listen ADDR] [--web] [--admin-user USER] [--admin-password PASS] [--auth-token TOKEN] | \
     user --data DIR (set USER --password PASS [--role admin|viewer] | remove USER | list)"
        .into()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let need = |name: &str| flag(name).ok_or_else(|| format!("missing {name}"));
    let has = |name: &str| args.iter().any(|a| a == name);
    let result = match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => tame::hub::keygen(Path::new(&args[1])).map(|public_key| println!("{public_key}")),
        Some("publish") => (|| {
            let ttl_days = flag("--ttl-days").map_or(Ok(30), |d| d.parse::<u64>().map_err(|e| e.to_string()))?;
            let (revision, sha256) =
                tame::hub::publish(Path::new(&need("--key")?), Path::new(&need("--policy")?), Path::new(&need("--bundles")?), ttl_days)?;
            eprintln!("tamehub: published revision {revision} (sha256 {sha256})");
            Ok(())
        })(),
        Some("check") => (|| {
            println!("{}", tame::hub::check_policy(Path::new(&need("--policy")?))?);
            Ok(())
        })(),
        Some("eval") => (|| {
            let report = tame::hub::evaluate_policy(Path::new(&need("--policy")?))?;
            println!("{}", serde_json::to_string(&report).map_err(|e| e.to_string())?);
            Ok(())
        })(),
        Some("skills") if args.get(1).is_some_and(|a| a == "index") => {
            println!("{}", tame::skills::trusted_index(&tame::skills::download_for_index));
            Ok(())
        }
        Some("skills") if args.get(1).is_some_and(|a| a == "check") => (|| {
            let package = std::fs::read(need("--package")?).map_err(|e| e.to_string())?;
            println!("{}", tame::scanners::check_package(&package)?);
            Ok(())
        })(),
        Some("skills") if args.get(1).is_some_and(|a| a == "fetch") => (|| {
            let entry = tame::hub::import_from_source(Path::new(&need("--bundles")?), &need("--source")?, &need("--commit")?, &need("--path")?)?;
            println!("{entry}");
            Ok(())
        })(),
        Some("serve") => (|| {
            let admin_password = flag("--admin-password").or_else(|| env_nonempty("TAMEHUB_ADMIN_PASSWORD"));
            let auth_token = flag("--auth-token").or_else(|| env_nonempty("TAMEHUB_AUTH_TOKEN"));
            let admin_user = flag("--admin-user").or_else(|| env_nonempty("TAMEHUB_ADMIN_USER")).unwrap_or_else(|| "admin".into());
            let web_mode = has("--web") || env_truthy("TAMEHUB_WEB") || admin_password.is_some() || auth_token.is_some();
            let require_device_auth = has("--require-device-auth") || env_truthy("TAMEHUB_REQUIRE_DEVICE_AUTH");
            let listen = flag("--listen").unwrap_or_else(|| if web_mode { "0.0.0.0:8480" } else { "127.0.0.1:8480" }.into());
            let (bundles, evidence, setup) = match flag("--data") {
                Some(dir) => {
                    let setup = tame::hub::init(Path::new(&dir))?;
                    (setup.bundles(), setup.evidence(), Some(setup))
                }
                None => (need("--bundles")?.into(), need("--evidence")?.into(), None),
            };
            let has_data = setup.is_some();
            let opts = tame::hub::WebAuthOptions { web_mode, admin_user, admin_password, auth_token, require_device_auth };
            let listener = TcpListener::bind(&listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
            let server = tame::hub::Server::with_options(listener, bundles, evidence, setup, opts)?;
            eprintln!("tamehub: listening on http://{}", server.addr());
            if server.web_mode() {
                eprintln!("tamehub: console in web deployment mode at {} (authentication required)", server.console());
                if let Some((user, pass)) = server.initial_credentials() {
                    eprintln!("tamehub: generated initial admin credentials — username: {user} password: {pass}");
                }
                if !has_data {
                    eprintln!("tamehub: note: started without --data; web user changes will not persist across restarts");
                }
            } else {
                eprintln!("tamehub: console at {} (loopback only; the #t= key is this run's own)", server.console_url());
            }
            server.run();
            Ok(())
        })(),
        Some("user") => (|| {
            let dir = need("--data")?;
            let mut pos = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                let a = args[i].as_str();
                if matches!(a, "--data" | "--password" | "--role") {
                    i += 2;
                } else {
                    pos.push(a);
                    i += 1;
                }
            }
            match pos.as_slice() {
                ["set", username] => {
                    let password = need("--password")?;
                    let role = match flag("--role") {
                        Some(r) => tame::hub::Role::parse(&r)?,
                        None => tame::hub::Role::Viewer,
                    };
                    tame::hub::set_user(Path::new(&dir), username, &password, role)?;
                    eprintln!("tamehub: saved user {username} (role {})", role.as_str());
                    Ok(())
                }
                ["remove", username] => {
                    if tame::hub::remove_user(Path::new(&dir), username)? {
                        eprintln!("tamehub: removed user {username}");
                        Ok(())
                    } else {
                        Err(format!("user {username:?} not found"))
                    }
                }
                ["list"] => {
                    let users = tame::hub::list_users(Path::new(&dir))?;
                    for (username, role) in users {
                        println!("{username}\t{}", role.as_str());
                    }
                    Ok(())
                }
                _ => Err(usage()),
            }
        })(),
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tamehub: {e}");
            ExitCode::FAILURE
        }
    }
}
