mod chain_spec;
mod cli;
mod rpc;
mod service;

use std::path::PathBuf;

use clap::Parser;
use cli::{Cli, Commands};
use sc_cli::{Result, SubstrateCli};

impl SubstrateCli for Cli {
    fn impl_name() -> String {
        "FLChain Node".into()
    }

    fn impl_version() -> String {
        env!("CARGO_PKG_VERSION").into()
    }

    fn description() -> String {
        "FLChain federated learning blockchain node".into()
    }

    fn author() -> String {
        env!("CARGO_PKG_AUTHORS").into()
    }

    fn support_url() -> String {
        "https://github.com/PatrickEleeve/Syngrad/issues".into()
    }

    fn copyright_start_year() -> i32 {
        2026
    }

    fn load_spec(&self, id: &str) -> std::result::Result<Box<dyn sc_service::ChainSpec>, String> {
        match id {
            "" | "dev" => Ok(Box::new(chain_spec::development_config()?)),
            "local" | "local_testnet" => Ok(Box::new(chain_spec::local_testnet_config()?)),
            "testnet" | "public_testnet" => Ok(Box::new(chain_spec::public_testnet_config()?)),
            path => Ok(Box::new(chain_spec::ChainSpec::from_json_file(
                PathBuf::from(path),
            )?)),
        }
    }
}

#[allow(clippy::result_large_err)]
fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.subcommand {
        Some(Commands::BuildSpec(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.sync_run(|config| cmd.run(config.chain_spec, config.network))
        }
        Some(Commands::CheckBlock(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let partial = service::new_partial(&config)?;
                Ok((
                    cmd.run(partial.client, partial.import_queue),
                    partial.task_manager,
                ))
            })
        }
        Some(Commands::ExportBlocks(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let database = config.database.clone();
                let partial = service::new_partial(&config)?;
                Ok((cmd.run(partial.client, database), partial.task_manager))
            })
        }
        Some(Commands::ExportState(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let chain_spec = config.chain_spec.cloned_box();
                let partial = service::new_partial(&config)?;
                Ok((cmd.run(partial.client, chain_spec), partial.task_manager))
            })
        }
        Some(Commands::ImportBlocks(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let partial = service::new_partial(&config)?;
                Ok((
                    cmd.run(partial.client, partial.import_queue),
                    partial.task_manager,
                ))
            })
        }
        Some(Commands::Key(cmd)) => cmd.run(&cli),
        Some(Commands::PurgeChain(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.sync_run(|config| cmd.run(config.database))
        }
        Some(Commands::Revert(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let partial = service::new_partial(&config)?;
                let aux_revert = Box::new(|client, _, blocks| {
                    sc_consensus_grandpa::revert(client, blocks)?;
                    Ok(())
                });
                Ok((
                    cmd.run::<service::Block, _, _>(
                        partial.client,
                        partial.backend,
                        Some(aux_revert),
                    ),
                    partial.task_manager,
                ))
            })
        }
        None => {
            let runner = cli.create_runner(&cli.run)?;
            Ok(runner.run_node_until_exit(|config| async move { service::new_full(config) })?)
        }
    }
}
