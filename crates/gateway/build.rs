//! Stamps this binary with the git revision and build time it was made from. See
//! `crates/build-stamp.rs`, which every stamped binary shares.

include!("../build-stamp.rs");

fn main() {
    emit_build_stamp();
}
