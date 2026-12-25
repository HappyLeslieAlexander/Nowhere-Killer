// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! nowhere-killer: passive detection of Nowhere Protocol (NW3) tunnels.

mod detect;
mod flow;
mod packet;
mod quic;
mod report;
mod tls;

use std::error::Error;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use pcap::{Capture, Device, Error as PcapError};

use detect::Confidence;
use flow::{decode_and_push, FlowTracker};
use packet::{Defragmenter, LinkType};
use report::Reporter;

#[derive(Parser)]
#[command(
    name = "nowhere-killer",
    version,
    about = "Passive DPI detector for Nowhere Protocol (NW3) TLS/QUIC tunnels",
    long_about = "Detects Nowhere Protocol traffic from pcap/pcapng or a live interface.\n\
                  Native carriers are identified by the mandatory ALPN \"nw3\". Morph TCP is\n\
                  identified by its authenticated 64-byte prelude shape and 64+12 write split;\n\
                  Morph QUIC is identified by the fixed 12-byte nonce overhead on Initial/Retry\n\
                  datagrams (1212/120 bytes)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyze a pcap or pcapng file.
    Scan(ScanArgs),
    /// Capture and inspect live traffic using libpcap.
    Live(LiveArgs),
    /// List capture interfaces visible to libpcap.
    Interfaces,
}

#[derive(Args)]
struct CommonArgs {
    #[arg(
        long,
        default_value = "high",
        value_parser = parse_confidence,
        help = "Minimum confidence to report: low, medium or high"
    )]
    min_confidence: Confidence,
    #[arg(
        long,
        help = "Emit one JSON object per finding (summary goes to stderr)"
    )]
    json: bool,
    #[arg(
        long,
        default_value_t = 65_536,
        help = "Maximum concurrently tracked flows"
    )]
    max_flows: usize,
}

#[derive(Args)]
struct ScanArgs {
    /// pcap or pcapng input file.
    path: PathBuf,
    #[arg(short = 'f', long, help = "Optional BPF capture filter")]
    filter: Option<String>,
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long, help = "Stop after this many packets")]
    count: Option<u64>,
}

#[derive(Args)]
struct LiveArgs {
    /// Interface name, for example en0, eth0, any or lo0.
    interface: String,
    #[arg(
        short = 'f',
        long,
        default_value = "tcp or udp",
        help = "BPF capture filter"
    )]
    filter: String,
    #[arg(long, help = "Stop after this many seconds")]
    duration: Option<u64>,
    #[arg(long, help = "Stop after this many packets")]
    count: Option<u64>,
    #[command(flatten)]
    common: CommonArgs,
}

fn parse_confidence(value: &str) -> Result<Confidence, String> {
    Confidence::parse(value).ok_or_else(|| "expected low, medium or high".to_owned())
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("nowhere-killer: {error}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    match cli.command {
        Command::Interfaces => list_interfaces(),
        Command::Scan(args) => run_scan(args),
        Command::Live(args) => run_live(args),
    }
}

fn list_interfaces() -> Result<(), Box<dyn Error>> {
    for device in Device::list()? {
        let description = device.desc.as_deref().unwrap_or("(no description)");
        let addresses = device
            .addresses
            .iter()
            .map(|address| address.addr.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if addresses.is_empty() {
            println!("{}\t{}", device.name, description);
        } else {
            println!("{}\t{}\t{}", device.name, description, addresses);
        }
    }
    Ok(())
}

fn run_scan(args: ScanArgs) -> Result<(), Box<dyn Error>> {
    let mut capture = Capture::from_file(&args.path)?;
    if let Some(filter) = args
        .filter
        .as_deref()
        .filter(|filter| !filter.trim().is_empty())
    {
        capture.filter(filter, true)?;
    }
    let linktype = capture.get_datalink();
    let link = LinkType::from_pcap(linktype.0).ok_or_else(|| {
        format!(
            "unsupported pcap link type {} ({})",
            linktype.0,
            linktype.get_name().unwrap_or_default()
        )
    })?;
    capture_loop(
        &mut capture,
        link,
        args.common,
        None,
        args.count.filter(|count| *count > 0),
    )
}

fn run_live(args: LiveArgs) -> Result<(), Box<dyn Error>> {
    let mut capture = Capture::from_device(args.interface.as_str())?
        .promisc(true)
        .snaplen(65_535)
        .timeout(200)
        .immediate_mode(true)
        .buffer_size(16 * 1024 * 1024)
        .open()?;
    if !args.filter.trim().is_empty() {
        capture.filter(&args.filter, true)?;
    }
    let linktype = capture.get_datalink();
    let link = LinkType::from_pcap(linktype.0).ok_or_else(|| {
        format!(
            "unsupported pcap link type {} ({})",
            linktype.0,
            linktype.get_name().unwrap_or_default()
        )
    })?;
    capture_loop(
        &mut capture,
        link,
        args.common,
        args.duration.filter(|duration| *duration > 0),
        args.count.filter(|count| *count > 0),
    )
}

fn capture_loop<T: pcap::Activated>(
    capture: &mut Capture<T>,
    link: LinkType,
    common: CommonArgs,
    duration: Option<u64>,
    count: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    let mut reporter = Reporter::new(common.min_confidence, common.json);
    let mut tracker = FlowTracker::new(common.max_flows);
    let mut defrag = Defragmenter::new();
    let started = Instant::now();
    let duration = duration.map(Duration::from_secs);
    let mut packets = 0u64;
    let mut truncated_packets = 0u64;

    loop {
        if let Some(limit) = count {
            if packets >= limit {
                break;
            }
        }
        if let Some(duration) = duration {
            if started.elapsed() >= duration {
                break;
            }
        }
        match capture.next_packet() {
            Ok(packet) => {
                packets += 1;
                truncated_packets += u64::from(packet.header.caplen < packet.header.len);
                let ts =
                    packet.header.ts.tv_sec as f64 + packet.header.ts.tv_usec as f64 / 1_000_000.0;
                if let Some(event) =
                    decode_and_push(&mut tracker, link, packet.data, ts, &mut defrag)
                {
                    reporter.report(event)?;
                }
            }
            Err(PcapError::TimeoutExpired) => continue,
            Err(PcapError::NoMorePackets) => break,
            Err(error) => {
                return Err(Box::new(error));
            }
        }
    }

    for event in tracker.finish() {
        reporter.report(event)?;
    }
    reporter.finish(packets, truncated_packets, tracker.len())?;
    Ok(())
}
