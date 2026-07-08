//! Micro-benchmarks for the hot protocol-parsing paths.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use socks5::protocol::{Address, Reply, ReplyCode};

fn bench_address_roundtrip(c: &mut Criterion) {
    let addr = Address::Domain("example.com".to_string(), 443);
    c.bench_function("address_encode_domain", |b| {
        b.iter(|| {
            let bytes = black_box(&addr).to_bytes();
            black_box(bytes);
        })
    });

    let encoded = addr.to_bytes();
    c.bench_function("address_parse_domain", |b| {
        b.iter(|| {
            let parsed = Address::parse(black_box(&encoded)).unwrap();
            black_box(parsed);
        })
    });
}

fn bench_reply_encode(c: &mut Criterion) {
    let sa: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
    let reply = Reply::success(Address::Socket(sa));
    c.bench_function("reply_encode", |b| {
        b.iter(|| {
            let bytes = black_box(&reply).encode();
            black_box(bytes);
        })
    });

    c.bench_function("reply_error_encode", |b| {
        b.iter(|| {
            let bytes = Reply::error(black_box(ReplyCode::HostUnreachable)).encode();
            black_box(bytes);
        })
    });
}

criterion_group!(benches, bench_address_roundtrip, bench_reply_encode);
criterion_main!(benches);
