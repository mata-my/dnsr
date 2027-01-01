//! Offline deterministic resolution simulator CLI command (`dnsr simulate`).

use dnsr_server::{
    CompareMode, SimulationRequest, compare_all_views_with_mode_for_deployment, compile_deployment,
    load_config, simulate_query_for_deployment,
};

use crate::args::SimulateArgs;
use crate::run::{EXIT_OK, QueryOutcome};

/// Executes `dnsr simulate` offline against `--config` with zero network I/O.
pub fn execute_simulate(args: &SimulateArgs) -> Result<QueryOutcome, String> {
    let cfg = load_config(&args.config).map_err(|err| err.to_string())?;
    let deployment = compile_deployment(cfg, 0).map_err(|err| err.to_string())?;

    if args.compare_views {
        let mode = if args.compare_mode == "effective" {
            CompareMode::Effective
        } else {
            CompareMode::Namespaces
        };
        let req = SimulationRequest {
            client_ip: args.client_ip,
            destination_ip: args.destination_ip,
            qname: args.qname.clone(),
            qtype: args.qtype,
            transport: args.transport.clone(),
            rd: args.rd,
            tsig_key: args.tsig_key.clone(),
        };
        let rows = compare_all_views_with_mode_for_deployment(&deployment, &req, mode);
        let output = if args.json {
            sonic_rs::to_string_pretty(&rows).map_err(|err| err.to_string())?
        } else {
            let mut lines = Vec::with_capacity(rows.len().saturating_add(1));
            if mode == CompareMode::Effective {
                lines.push(format!(
                    "{:<16} {:<10} {:<18} {:<10} {}",
                    "VIEW", "STATE", "MODE", "RCODE", "ANSWERS"
                ));
                for row in rows {
                    let state = if row.selected {
                        "selected"
                    } else if row.shadowed {
                        "shadowed"
                    } else {
                        "skip"
                    };
                    lines.push(format!(
                        "{:<16} {:<10} {:<18} {:<10} {}",
                        row.view_name,
                        state,
                        row.resolution_mode,
                        row.rcode,
                        row.answers.join(", ")
                    ));
                }
            } else {
                lines.push(format!(
                    "{:<16} {:<18} {:<10} {}",
                    "VIEW", "MODE", "RCODE", "ANSWERS"
                ));
                for row in rows {
                    lines.push(format!(
                        "{:<16} {:<18} {:<10} {}",
                        row.view_name,
                        row.resolution_mode,
                        row.rcode,
                        row.answers.join(", ")
                    ));
                }
            }
            lines.join("\n")
        };
        return Ok(QueryOutcome {
            exit_code: EXIT_OK,
            output,
        });
    }

    let result = simulate_query_for_deployment(
        &deployment,
        &SimulationRequest {
            client_ip: args.client_ip,
            destination_ip: args.destination_ip,
            qname: args.qname.clone(),
            qtype: args.qtype,
            transport: args.transport.clone(),
            rd: args.rd,
            tsig_key: args.tsig_key.clone(),
        },
    );

    let output = if args.json {
        sonic_rs::to_string_pretty(&result).map_err(|err| err.to_string())?
    } else {
        let mut lines = vec![
            format!(
                "view: {}",
                result.matched_view.as_deref().unwrap_or("<none>")
            ),
            format!("mode: {}", result.resolution_mode),
            format!("rcode: {}", result.rcode),
            format!(
                "zone: {}",
                result.selected_zone.as_deref().unwrap_or("<none>")
            ),
            format!("answers: {}", result.answers.join(", ")),
        ];
        if let Some(ref grp) = result.resolver_group {
            lines.push(format!("resolver_group: {grp}"));
        }
        if let Some(ref part) = result.cache_partition {
            lines.push(format!("cache_partition: {part}"));
        }
        if !result.applied_policy_sets.is_empty() {
            lines.push(format!(
                "policy_sets: {}",
                result.applied_policy_sets.join(", ")
            ));
        }
        for step in &result.trace {
            lines.push(format!("trace: {step}"));
        }
        lines.join("\n")
    };

    Ok(QueryOutcome {
        exit_code: EXIT_OK,
        output,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use sonic_rs::{JsonContainerTrait, JsonValueTrait};

    use super::*;
    use crate::args::{CliCommand, parse_args};

    #[test]
    fn cli_simulate_compare_views_json_emits_valid_sonic_rs() {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-cli-sim-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.zone"),
            "$TTL 300\n@ IN SOA ns1.sim.example. hm.sim.example. 1 3600 600 86400 300\n@ IN NS ns1.sim.example.\nns1 IN A 10.0.0.1\nwww IN A 10.0.0.10\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b.zone"),
            "$TTL 300\n@ IN SOA ns1.sim.example. hm.sim.example. 1 3600 600 86400 300\n@ IN NS ns1.sim.example.\nns1 IN A 203.0.113.1\nwww IN A 203.0.113.10\n",
        )
        .unwrap();
        let cfg_path = dir.join("dnsr.toml");
        std::fs::write(
            &cfg_path,
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:5353\"]\n\
             [[views]]\n\
             name = \"internal\"\n\
             match_clients = [\"10.0.0.0/8\"]\n\
             [[views.zones]]\n\
             origin = \"sim.example.\"\n\
             file = \"a.zone\"\n\
             [[views]]\n\
             name = \"external\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"sim.example.\"\n\
             file = \"b.zone\"\n",
        )
        .unwrap();

        let cmd = parse_args(vec![
            String::from("simulate"),
            String::from("--config"),
            cfg_path.display().to_string(),
            String::from("--qname"),
            String::from("www.sim.example."),
            String::from("--compare-views"),
            String::from("--json"),
        ])
        .unwrap();
        assert!(matches!(cmd, CliCommand::Simulate(_)));
        let CliCommand::Simulate(args) = cmd else {
            return;
        };
        let outcome = execute_simulate(&args).unwrap();
        assert_eq!(outcome.exit_code, EXIT_OK);
        let parsed: sonic_rs::Value = sonic_rs::from_str(&outcome.output).unwrap();
        let rows = parsed.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.first()
                .and_then(|r| r.get("view_name"))
                .and_then(|v| v.as_str()),
            Some("internal")
        );
        assert_eq!(
            rows.get(1)
                .and_then(|r| r.get("view_name"))
                .and_then(|v| v.as_str()),
            Some("external")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
