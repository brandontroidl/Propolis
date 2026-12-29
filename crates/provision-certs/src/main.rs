use std::path::Path;
use std::process::ExitCode;

use provision_certs::SensorTlsOutcome;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--sensor-tls") {
        return sensor_tls(&args[2..]);
    }
    match args.get(1).map(String::as_str) {
        Some("--add-collector") => return change_collectors(&args[2..], Change::Add),
        Some("--revoke-collector") => return change_collectors(&args[2..], Change::Revoke),
        _ => {}
    }
    legacy(&args)
}

#[derive(Clone, Copy, PartialEq)]
enum Change {
    Add,
    Revoke,
}

/// Issue or revoke collectors under the CA already in the directory.
fn change_collectors(args: &[String], change: Change) -> ExitCode {
    let flag = match change {
        Change::Add => "--add-collector",
        Change::Revoke => "--revoke-collector",
    };
    let [out_dir, ids @ ..] = args else {
        eprintln!("usage: provision-certs {flag} <ca-dir> <collector-id>...");
        return ExitCode::FAILURE;
    };
    if ids.is_empty() {
        eprintln!("usage: provision-certs {flag} <ca-dir> <collector-id>...");
        return ExitCode::FAILURE;
    }
    let out = Path::new(out_dir);
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let result = match change {
        Change::Add => provision_certs::add_collectors(out, &ids),
        Change::Revoke => provision_certs::revoke_collectors(out, &ids),
    };
    if let Err(err) = result {
        eprintln!("{flag} failed: {err}");
        return ExitCode::FAILURE;
    }
    match change {
        Change::Add => {
            for id in &ids {
                println!("wrote {}", out.join(format!("{id}.crt")).display());
                println!("wrote {}", out.join(format!("{id}.key")).display());
            }
        }
        Change::Revoke => {
            println!("wrote {}", out.join("ca.crl").display());
            println!(
                "revoked {}: takes effect when this ca.crl is installed on the gateway's host and the gateway restarted",
                ids.join(" ")
            );
        }
    }
    ExitCode::SUCCESS
}

fn sensor_tls(args: &[String]) -> ExitCode {
    let [out_dir, sensors @ ..] = args else {
        eprintln!("usage: provision-certs --sensor-tls <out-dir> <sensor>...");
        return ExitCode::FAILURE;
    };
    if sensors.is_empty() {
        eprintln!("usage: provision-certs --sensor-tls <out-dir> <sensor>...");
        return ExitCode::FAILURE;
    }
    let out = Path::new(out_dir);
    // The directory's mode and owner are deploy/provision.sh's decision; creating it here would
    // silently create it with the process umask instead.
    if !out.is_dir() {
        eprintln!("output dir {out_dir} does not exist (deploy/provision.sh creates it)");
        return ExitCode::FAILURE;
    }
    for sensor in sensors {
        match provision_certs::provision_sensor_tls(out, sensor) {
            Ok(outcome) => {
                let verb = match outcome {
                    SensorTlsOutcome::Minted => "minted",
                    SensorTlsOutcome::Kept => "kept",
                };
                println!("{verb} {}", out.join(format!("{sensor}.crt")).display());
                println!("{verb} {}", out.join(format!("{sensor}.key")).display());
            }
            Err(err) => {
                eprintln!("provisioning {sensor} failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

fn legacy(args: &[String]) -> ExitCode {
    let [_, out_dir, gateway_dns, collector_ids @ ..] = args else {
        eprintln!("usage: provision-certs <out-dir> <gateway-dns> <collector-id>...");
        return ExitCode::FAILURE;
    };
    if collector_ids.is_empty() {
        eprintln!("usage: provision-certs <out-dir> <gateway-dns> <collector-id>...");
        return ExitCode::FAILURE;
    }

    let out = Path::new(out_dir);
    if let Err(err) = std::fs::create_dir_all(out) {
        eprintln!("failed to create output dir {out_dir}: {err}");
        return ExitCode::FAILURE;
    }

    let ids: Vec<&str> = collector_ids.iter().map(String::as_str).collect();
    if let Err(err) = provision_certs::provision_collectors(out, gateway_dns, &ids) {
        eprintln!("provisioning failed: {err}");
        return ExitCode::FAILURE;
    }

    let mut files = vec![
        "ca.crt".to_string(),
        "ca.key".to_string(),
        "ca.crl".to_string(),
        "gateway.crt".to_string(),
        "gateway.key".to_string(),
    ];
    for collector_id in &ids {
        files.push(format!("{collector_id}.crt"));
        files.push(format!("{collector_id}.key"));
    }
    for file in files {
        println!("wrote {}", out.join(&file).display());
    }

    ExitCode::SUCCESS
}
