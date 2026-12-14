//! Investigation, not to be merged: how long a disk sync and a signature
//! take on this machine. Run with `--nocapture` to see the times.

use std::{
    io::Write,
    time::{Duration, Instant},
};

use cheesecloth_core::{Domain, Identity};

const TRIES: usize = 20;

/// Runs `f` `TRIES` times and prints the shortest, the median and the
/// longest time.
fn time(what: &str, mut f: impl FnMut()) {
    let mut times: Vec<Duration> = (0..TRIES)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    times.sort();
    println!(
        "{what}: min {:?}, median {:?}, max {:?}",
        times[0],
        times[TRIES / 2],
        times[TRIES - 1]
    );
}

#[test]
fn disk_syncs_and_signatures() {
    let dir = tempfile::tempdir().unwrap();
    println!("temporary directory: {}", dir.path().display());
    let path = dir.path().join("probe");
    // About the size of a small cluster's acceptor state.
    let bytes = vec![7u8; 16 * 1024];

    time("write 16 KiB", || std::fs::write(&path, &bytes).unwrap());
    time("write 16 KiB and sync the file", || {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&bytes).unwrap();
        f.sync_all().unwrap();
    });
    time("fs::write_private (write, sync, rename)", || {
        cheesecloth_core::fs::write_private(&path, &bytes).unwrap()
    });

    let id = Identity::generate();
    let mut sealed = id.seal(Domain::Command, &bytes);
    time("sign 16 KiB (ML-DSA-65 and P-384)", || {
        sealed = id.seal(Domain::Command, &bytes);
    });
    time("check the signature", || {
        sealed.open(Domain::Command, id.public_key()).unwrap();
    });
}
