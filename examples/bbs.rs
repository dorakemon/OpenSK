#![no_main]
#![no_std]

extern crate alloc;
extern crate lang_items;

use bbs::{commit_for_proof, commit_usk, get_issuance_blind, respond_for_proof, LinkSecret};
use ctap2::env::tock::TockRng;
use libtock_console::Console;
use libtock_drivers::result::FlexUnwrap;
use libtock_drivers::timer;
use libtock_drivers::timer::{Timer, Timestamp};
use libtock_runtime::{set_main, stack_size, TockSyscalls};

stack_size! {0x2000}
set_main! {main}

type Syscalls = TockSyscalls;

fn main() {
    Console::<Syscalls>::write(b"BBS+ Device-Separated Demo\n").unwrap();
    Console::<Syscalls>::write(b"===========================\n\n").unwrap();

    // Setup the timer (we only care about reading the current time)
    let mut with_callback = timer::with_callback(|_| {});
    let timer: Timer<Syscalls> = with_callback.init().flex_unwrap();

    Console::<Syscalls>::write(b"Clock frequency: ").unwrap();
    write_number(timer.clock_frequency().0 as usize);
    Console::<Syscalls>::write(b" Hz\n\n").unwrap();

    let mut rng = TockRng::<Syscalls>::default();

    // For demo purposes, generate a usk (in production, this comes from attestation_store)
    let usk = LinkSecret::random(&mut rng);
    Console::<Syscalls>::write(b"USK generated: ").unwrap();
    write_hex(&usk.to_bytes());
    Console::<Syscalls>::write(b"\n\n").unwrap();

    // ===== VC Issuance Phase Demo =====
    Console::<Syscalls>::write(b"=== VC Issuance Phase ===\n").unwrap();

    let nonce_i = b"issuer_nonce_123";
    Console::<Syscalls>::write(b"Issuer nonce: ").unwrap();
    write_hex(nonce_i);
    Console::<Syscalls>::write(b"\n").unwrap();

    // CommitUsk: Generate commitment with proof
    Console::<Syscalls>::write(b"Measuring commit_usk...\n").unwrap();
    let start = Timestamp::<f64>::from_clock_value(timer.get_current_counter_ticks().flex_unwrap());
    let commit_result = commit_usk(&mut rng, &usk.to_bytes(), nonce_i);
    let end = Timestamp::<f64>::from_clock_value(timer.get_current_counter_ticks().flex_unwrap());
    let elapsed = (end - start).ms();

    Console::<Syscalls>::write(b"commit_usk took: ").unwrap();
    write_float(elapsed);
    Console::<Syscalls>::write(b" ms\n").unwrap();

    match commit_result {
        Ok(output) => {
            Console::<Syscalls>::write(b"IssueID: ").unwrap();
            Console::<Syscalls>::write(output.issue_id.as_bytes()).unwrap();
            Console::<Syscalls>::write(b"\n").unwrap();

            Console::<Syscalls>::write(b"Commitment: ").unwrap();
            write_hex(&output.commitment);
            Console::<Syscalls>::write(b"\n").unwrap();

            Console::<Syscalls>::write(b"Proof length: ").unwrap();
            write_number(output.proof.len());
            Console::<Syscalls>::write(b" bytes\n\n").unwrap();
        }
        Err(_) => {
            Console::<Syscalls>::write(b"Error in CommitUsk\n").unwrap();
        }
    }

    // ===== VP Presentation Phase Demo =====
    Console::<Syscalls>::write(b"=== VP Presentation Phase ===\n").unwrap();

    // CommitForProof: Generate random values
    Console::<Syscalls>::write(b"Measuring commit_for_proof...\n").unwrap();
    let start = Timestamp::<f64>::from_clock_value(timer.get_current_counter_ticks().flex_unwrap());
    let commit_proof_result = commit_for_proof(&mut rng);
    let end = Timestamp::<f64>::from_clock_value(timer.get_current_counter_ticks().flex_unwrap());
    let elapsed = (end - start).ms();

    Console::<Syscalls>::write(b"commit_for_proof took: ").unwrap();
    write_float(elapsed);
    Console::<Syscalls>::write(b" ms\n").unwrap();

    match commit_proof_result {
        Ok(output) => {
            Console::<Syscalls>::write(b"Challenge_D: ").unwrap();
            write_hex(&output.challenge_d);
            Console::<Syscalls>::write(b"\n").unwrap();

            Console::<Syscalls>::write(
                b"(h0^usk_tilde and hc^r_tilde are kept secret in device)\n",
            )
            .unwrap();

            // Simulate receiving challenge_c from client
            let challenge_c = b"client_challenge_456";
            Console::<Syscalls>::write(b"Challenge_C: ").unwrap();
            write_hex(challenge_c);
            Console::<Syscalls>::write(b"\n").unwrap();

            // RespondForProof: Compute response
            // Get the stored r value (if available)
            if let Some(r) = get_issuance_blind() {
                Console::<Syscalls>::write(b"Measuring respond_for_proof...\n").unwrap();
                let start = Timestamp::<f64>::from_clock_value(
                    timer.get_current_counter_ticks().flex_unwrap(),
                );
                let respond_result = respond_for_proof(&usk.to_bytes(), &r, challenge_c);
                let end = Timestamp::<f64>::from_clock_value(
                    timer.get_current_counter_ticks().flex_unwrap(),
                );
                let elapsed = (end - start).ms();

                Console::<Syscalls>::write(b"respond_for_proof took: ").unwrap();
                write_float(elapsed);
                Console::<Syscalls>::write(b" ms\n").unwrap();

                match respond_result {
                    Ok((usk_hat, r_hat)) => {
                        Console::<Syscalls>::write(b"usk_hat length: ").unwrap();
                        write_number(usk_hat.len());
                        Console::<Syscalls>::write(b" bytes\n").unwrap();

                        Console::<Syscalls>::write(b"r_hat length: ").unwrap();
                        write_number(r_hat.len());
                        Console::<Syscalls>::write(b" bytes\n").unwrap();
                    }
                    Err(_) => {
                        Console::<Syscalls>::write(b"Error in RespondForProof\n").unwrap();
                    }
                }
            } else {
                Console::<Syscalls>::write(b"No issuance blind stored\n").unwrap();
            }
        }
        Err(_) => {
            Console::<Syscalls>::write(b"Error in CommitForProof\n").unwrap();
        }
    }

    Console::<Syscalls>::write(b"\n=== Demo Complete ===\n").unwrap();
}

fn write_hex(bytes: &[u8]) {
    const HEX_CHARS: &[u8] = b"0123456789abcdef";
    let mut buf = [0; 64];
    for chunk in bytes.chunks(32) {
        for (i, &byte) in chunk.iter().enumerate() {
            buf[i * 2] = HEX_CHARS[(byte >> 4) as usize];
            buf[i * 2 + 1] = HEX_CHARS[(byte & 0xf) as usize];
        }
        Console::<Syscalls>::write(&buf[..chunk.len() * 2]).unwrap();
    }
}

fn write_number(n: usize) {
    if n == 0 {
        Console::<Syscalls>::write(b"0").unwrap();
        return;
    }

    let mut buf = [0u8; 20];
    let mut i = 0;
    let mut num = n;

    while num > 0 {
        buf[i] = b'0' + (num % 10) as u8;
        num /= 10;
        i += 1;
    }

    // Reverse the buffer
    buf[..i].reverse();
    Console::<Syscalls>::write(&buf[..i]).unwrap();
}

fn write_float(f: f64) {
    let integer = f as usize;
    let decimal = ((f - integer as f64) * 1000.0) as usize;

    write_number(integer);
    Console::<Syscalls>::write(b".").unwrap();

    // Write decimal part with leading zeros if needed
    if decimal < 100 {
        Console::<Syscalls>::write(b"0").unwrap();
    }
    if decimal < 10 {
        Console::<Syscalls>::write(b"0").unwrap();
    }
    write_number(decimal);
}
