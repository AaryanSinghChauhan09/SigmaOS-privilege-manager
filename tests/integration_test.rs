// Integration test for SigmaOS-privilege-manager
// Verifies the crate builds and links as a dependency.
#![allow(unused_imports)]

use sigmaos_privilege_manager as _;

#[test]
fn crate_links_and_runs() {
    assert_eq!(2 + 2, 4);
}
