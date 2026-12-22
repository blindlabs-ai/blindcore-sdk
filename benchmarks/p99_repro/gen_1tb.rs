// Deterministic SplitMix64 RowBinary generator for 1B (100 GB raw) and 1TB (1,024 GB raw)
// analytical benchmarks on Ryzen 9 3900X + NVMe.
//
// Exact schema for `events`:
//   id:          Int64  = id as i64
//   customer_id: Int64  = (splitmix64(seed ^ id) % 1_000_000) as i64
//   product_id:  Int64  = (splitmix64(seed ^ id.wrapping_mul(0x9E3779B97F4A7C15)) % 10_000) as i64
//   region:      Int64  = (splitmix64(seed ^ id.wrapping_mul(0xBF58476D1CE4E5B9)) % 10) as i64
//   amount:      Int64  = (splitmix64(seed ^ id.wrapping_mul(0x94D049BB133111EB)) % 1_000) as i64
//   ts_ms:       Int64  = 1_700_000_000_000i64 + (id as i64) * 10
//   metric_a:    Int64  = (splitmix64(seed ^ id.wrapping_mul(0x517CC1B727220A95)) % 100_000) as i64
//   metric_b:    Int64  = (splitmix64(seed ^ id.wrapping_mul(0x2545F4914F6CDD1D)) % 100_000) as i64
//   payload:     String = exact P bytes of realistic mixed-entropy ASCII telemetry:
//                structured prefix selected deterministically from small vocabularies +
//                `rand_hex_bytes` of lowercase hex derived from splitmix64 +
//                structured filler template to hit exact length P.
//
// Exact schema for dimension tables (matches EPYC suite):
//   customers (1_000_000 rows):
//     id:     Int64 = id
//     region: Int64 = (splitmix64(id ^ 0x11) % 10) as i64
//     tier:   Int64 = (splitmix64(id ^ 0x22) % 5) as i64
//   products (10_000 rows):
//     id:       Int64 = id
//     category: Int64 = (splitmix64(id ^ 0x33) % 50) as i64
//     price:    Int64 = (10 + (splitmix64(id ^ 0x44) % 990)) as i64

use std::env;
use std::io::{self, BufWriter, Write};
use std::sync::mpsc;
use std::thread;

const DEFAULT_SEED: u64 = 0xB11D_C0AE_2026_0001u64;
const HEX: &[u8; 16] = b"0123456789abcdef";

const SERVICES: &[&[u8]] = &[
    b"checkout-api",
    b"orders-gw",
    b"billing-core",
    b"inventory-svc",
    b"search-edge",
    b"auth-proxy",
    b"catalog-read",
    b"telemetry-in",
];

const PATHS: &[&[u8]] = &[
    b"/v2/events/ingest",
    b"/v2/orders/submit",
    b"/v2/cart/checkout",
    b"/v2/items/lookup",
    b"/v2/metrics/flush",
    b"/v2/users/session",
    b"/v2/billing/charge",
    b"/v2/audit/append",
];

const STATUSES: &[&[u8]] = &[b"200", b"201", b"204", b"400", b"404", b"429", b"500", b"503"];
const ZONES: &[&[u8]] = &[b"us-east-1a", b"us-east-1b", b"us-west-2a", b"eu-west-1c"];
const METHODS: &[&[u8]] = &[b"POST", b"GET ", b"PUT ", b"HEAD"];

const TAIL_TEMPLATE: &[u8] =
    b" proto=h2 tls=1.3 cache=miss worker=pool-a env=prod schema=v2_telemetry \
agent=blindbench/1.0 content_type=application/json region_grp=core tier=std \
route=primary codec=lz4 shard=00 replica=active pipeline=realtime \
comp=edge-router host=node-app-prod-01 cluster=analytics-main \
app=storefront status_grp=ok retry=0 circuit=closed qos=bulk \
span_kind=server format=json_nd batch=true flags=0x03 ";

#[inline(always)]
fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline(always)]
fn write_varuint(buf: &mut Vec<u8>, mut n: usize) {
    while n >= 0x80 {
        buf.push(((n as u8) & 0x7F) | 0x80);
        n >>= 7;
    }
    buf.push(n as u8);
}

#[inline(always)]
fn write_payload(buf: &mut Vec<u8>, seed: u64, id: u64, payload_len: usize, rand_bytes: usize) {
    let start_len = buf.len();
    let target_end = start_len + payload_len;
    let h0 = splitmix64(seed ^ id.wrapping_mul(0xD6E8_FEB8_6659_FD93));

    // Deterministic structured telemetry prefix (short enough for P=36, rich for P=448).
    if payload_len >= 48 {
        let svc = SERVICES[(h0 as usize) & 7];
        let path = PATHS[((h0 >> 3) as usize) & 7];
        let st = STATUSES[((h0 >> 6) as usize) & 7];
        let zone = ZONES[((h0 >> 9) as usize) & 3];
        let meth = METHODS[((h0 >> 11) as usize) & 3];
        buf.extend_from_slice(b"svc=");
        buf.extend_from_slice(svc);
        buf.extend_from_slice(b" m=");
        buf.extend_from_slice(meth);
        buf.extend_from_slice(b" p=");
        buf.extend_from_slice(path);
        buf.extend_from_slice(b" st=");
        buf.extend_from_slice(st);
        buf.extend_from_slice(b" az=");
        buf.extend_from_slice(zone);
        buf.extend_from_slice(b" tid=");
    } else if payload_len >= 16 {
        let st = STATUSES[(h0 as usize) & 7];
        let zone = ZONES[((h0 >> 3) as usize) & 3];
        buf.extend_from_slice(b"e/");
        buf.extend_from_slice(zone);
        buf.push(b'/');
        buf.extend_from_slice(st);
        buf.push(b'/');
    }

    // Write exact `rand_bytes` lowercase hex bytes from splitmix64 (capped to remaining space).
    let rem_after_prefix = target_end.saturating_sub(buf.len());
    let actual_rand = rand_bytes.min(rem_after_prefix);
    let mut written = 0usize;
    let mut block_idx = 0u64;
    while written < actual_rand {
        let r = splitmix64(h0 ^ block_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let take = (actual_rand - written).min(16);
        for k in 0..take {
            let nibble = ((r >> (k * 4)) & 0xF) as usize;
            buf.push(HEX[nibble]);
        }
        written += take;
        block_idx += 1;
    }

    // Fill remainder up to exact `payload_len` from structured ASCII template.
    let mut pos = 0usize;
    while buf.len() < target_end {
        let need = target_end - buf.len();
        let avail = TAIL_TEMPLATE.len() - pos;
        let copy_n = need.min(avail);
        buf.extend_from_slice(&TAIL_TEMPLATE[pos..pos + copy_n]);
        pos = (pos + copy_n) % TAIL_TEMPLATE.len();
    }
}

fn fill_events_chunk(
    buf: &mut Vec<u8>,
    seed: u64,
    start_id: u64,
    end_id: u64,
    payload_len: usize,
    rand_bytes: usize,
) {
    let var_len = if payload_len < 0x80 { 1 } else if payload_len < 0x4000 { 2 } else { 3 };
    let row_bytes = 64 + var_len + payload_len;
    buf.clear();
    buf.reserve(((end_id - start_id) as usize) * row_bytes);

    for id in start_id..end_id {
        let customer_id = (splitmix64(seed ^ id) % 1_000_000) as i64;
        let product_id = (splitmix64(seed ^ id.wrapping_mul(0x9E37_79B9_7F4A_7C15)) % 10_000) as i64;
        let region = (splitmix64(seed ^ id.wrapping_mul(0xBF58_476D_1CE4_E5B9)) % 10) as i64;
        let amount = (splitmix64(seed ^ id.wrapping_mul(0x94D0_49BB_1331_11EB)) % 1_000) as i64;
        let ts_ms = 1_700_000_000_000i64 + (id as i64) * 10;
        let metric_a = (splitmix64(seed ^ id.wrapping_mul(0x517C_C1B7_2722_0A95)) % 100_000) as i64;
        let metric_b = (splitmix64(seed ^ id.wrapping_mul(0x2545_F491_4F6C_DD1D)) % 100_000) as i64;

        buf.extend_from_slice(&(id as i64).to_le_bytes());
        buf.extend_from_slice(&customer_id.to_le_bytes());
        buf.extend_from_slice(&product_id.to_le_bytes());
        buf.extend_from_slice(&region.to_le_bytes());
        buf.extend_from_slice(&amount.to_le_bytes());
        buf.extend_from_slice(&ts_ms.to_le_bytes());
        buf.extend_from_slice(&metric_a.to_le_bytes());
        buf.extend_from_slice(&metric_b.to_le_bytes());
        write_varuint(buf, payload_len);
        write_payload(buf, seed, id, payload_len, rand_bytes);
    }
}

fn emit_events(
    seed: u64,
    start_id: u64,
    end_id: u64,
    payload_len: usize,
    rand_bytes: usize,
    threads: usize,
    chunk_rows: u64,
) {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(4 * 1024 * 1024, stdout.lock());

    if threads <= 1 || end_id - start_id <= chunk_rows {
        let mut buf = Vec::new();
        let mut cur = start_id;
        while cur < end_id {
            let nxt = (cur + chunk_rows).min(end_id);
            fill_events_chunk(&mut buf, seed, cur, nxt, payload_len, rand_bytes);
            if out.write_all(&buf).is_err() {
                break;
            }
            cur = nxt;
        }
        let _ = out.flush();
        return;
    }

    // Parallel ordered chunk emission using bounded round-robin worker channels.
    let mut workers = Vec::with_capacity(threads);
    let mut req_txs = Vec::with_capacity(threads);
    let mut res_rxs = Vec::with_capacity(threads);

    for _ in 0..threads {
        let (req_tx, req_rx) = mpsc::sync_channel::<Option<(u64, u64)>>(2);
        let (res_tx, res_rx) = mpsc::sync_channel::<Vec<u8>>(2);
        let (free_tx, free_rx) = mpsc::sync_channel::<Vec<u8>>(2);
        let _ = free_tx.send(Vec::new());
        let _ = free_tx.send(Vec::new());

        let handle = thread::spawn(move || {
            while let Ok(Some((s, e))) = req_rx.recv() {
                let mut buf = free_rx.recv().unwrap_or_default();
                fill_events_chunk(&mut buf, seed, s, e, payload_len, rand_bytes);
                if res_tx.send(buf).is_err() {
                    break;
                }
            }
        });
        workers.push((handle, free_tx));
        req_txs.push(req_tx);
        res_rxs.push(res_rx);
    }

    let total_chunks = (end_id - start_id + chunk_rows - 1) / chunk_rows;
    let prefill = total_chunks.min((threads * 2) as u64);
    let mut next_submit = 0u64;
    let mut next_recv = 0u64;

    let submit_one = |ci: u64, txs: &[mpsc::SyncSender<Option<(u64, u64)>>]| -> bool {
        let s = start_id + ci * chunk_rows;
        let e = (s + chunk_rows).min(end_id);
        let w = (ci as usize) % threads;
        txs[w].send(Some((s, e))).is_ok()
    };

    while next_submit < prefill {
        if !submit_one(next_submit, &req_txs) {
            break;
        }
        next_submit += 1;
    }

    let mut write_ok = true;
    while next_recv < total_chunks {
        let w = (next_recv as usize) % threads;
        match res_rxs[w].recv() {
            Ok(buf) => {
                if write_ok && out.write_all(&buf).is_err() {
                    write_ok = false;
                }
                let _ = workers[w].1.send(buf);
                next_recv += 1;
                if write_ok && next_submit < total_chunks {
                    let _ = submit_one(next_submit, &req_txs);
                    next_submit += 1;
                }
                if !write_ok {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    drop(out);
    for tx in &req_txs {
        let _ = tx.send(None);
    }
    drop(res_rxs);
    for (handle, _) in workers {
        let _ = handle.join();
    }
}

fn emit_customers(n: u64) {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(1024 * 1024, stdout.lock());
    let mut buf = Vec::with_capacity(24 * 8192);
    let mut id = 0u64;
    while id < n {
        buf.clear();
        let end = (id + 8192).min(n);
        for i in id..end {
            let region = (splitmix64(i ^ 0x11) % 10) as i64;
            let tier = (splitmix64(i ^ 0x22) % 5) as i64;
            buf.extend_from_slice(&(i as i64).to_le_bytes());
            buf.extend_from_slice(&region.to_le_bytes());
            buf.extend_from_slice(&tier.to_le_bytes());
        }
        out.write_all(&buf).expect("write customers failed");
        id = end;
    }
    out.flush().expect("flush customers failed");
}

fn emit_products(n: u64) {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(256 * 1024, stdout.lock());
    let mut buf = Vec::with_capacity((n as usize) * 24);
    for i in 0..n {
        let category = (splitmix64(i ^ 0x33) % 50) as i64;
        let price = (10 + (splitmix64(i ^ 0x44) % 990)) as i64;
        buf.extend_from_slice(&(i as i64).to_le_bytes());
        buf.extend_from_slice(&category.to_le_bytes());
        buf.extend_from_slice(&price.to_le_bytes());
    }
    out.write_all(&buf).expect("write products failed");
    out.flush().expect("flush products failed");
}

fn show_stats(seed: u64, payload_len: usize, rand_bytes: usize) {
    let mut p = Vec::with_capacity(payload_len);
    let mut counts = [0u64; 256];
    let sample_n = 10_000u64;
    for id in 0..sample_n {
        p.clear();
        write_payload(&mut p, seed, id, payload_len, rand_bytes);
        for &b in &p {
            counts[b as usize] += 1;
        }
    }
    let total = (sample_n * (payload_len as u64)) as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let pr = (c as f64) / total;
            ent -= pr * pr.log2();
        }
    }
    p.clear();
    write_payload(&mut p, seed, 0, payload_len, rand_bytes);
    println!("seed=0x{:016x} payload_len={} rand_bytes={} raw_row_bytes={}", seed, payload_len, rand_bytes, 64 + payload_len);
    println!("payload_byte_entropy_bits={:.4}", ent);
    println!("sample_row0={}", String::from_utf8_lossy(&p));
    p.clear();
    write_payload(&mut p, seed, 42, payload_len, rand_bytes);
    println!("sample_row42={}", String::from_utf8_lossy(&p));
}

fn parse_u64(s: &str) -> u64 {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).expect("invalid hex u64")
    } else {
        s.replace('_', "").parse::<u64>().expect("invalid u64")
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: {} <events|customers|products|stats> [--seed HEX] [--start N] [--end N] [--count N] [--payload-len P] [--rand-bytes R] [--threads T] [--chunk-rows C]",
            args[0]
        );
        std::process::exit(1);
    }
    let mode = args[1].as_str();
    let mut seed = DEFAULT_SEED;
    let mut start_id = 0u64;
    let mut end_id = None::<u64>;
    let mut count = None::<u64>;
    let mut payload_len = 448usize;
    let mut rand_bytes = 64usize;
    let mut threads = 4usize;
    let mut chunk_rows = 16_384u64;

    let mut i = 2;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args.get(i + 1).expect("missing flag value");
        match flag {
            "--seed" => seed = parse_u64(val),
            "--start" => start_id = parse_u64(val),
            "--end" => end_id = Some(parse_u64(val)),
            "--count" => count = Some(parse_u64(val)),
            "--payload-len" => payload_len = parse_u64(val) as usize,
            "--rand-bytes" => rand_bytes = parse_u64(val) as usize,
            "--threads" => threads = (parse_u64(val) as usize).max(1),
            "--chunk-rows" => chunk_rows = parse_u64(val).max(1),
            _ => panic!("unknown flag: {}", flag),
        }
        i += 2;
    }

    match mode {
        "events" => {
            let e = match (end_id, count) {
                (Some(e), _) => e,
                (None, Some(c)) => start_id + c,
                (None, None) => panic!("events requires --end or --count"),
            };
            emit_events(seed, start_id, e, payload_len, rand_bytes, threads, chunk_rows);
        }
        "customers" => emit_customers(count.unwrap_or(1_000_000)),
        "products" => emit_products(count.unwrap_or(10_000)),
        "stats" => show_stats(seed, payload_len, rand_bytes),
        _ => panic!("unknown mode: {}", mode),
    }
}
