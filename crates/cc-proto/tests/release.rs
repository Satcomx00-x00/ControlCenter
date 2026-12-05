//! The release signature check, against a fixture signed with the real key.

use cc_proto::release::{agent_comment, verify};

const DATA: &[u8] = include_bytes!("fixtures/fixture.bin");
const SIG: &str = include_str!("fixtures/fixture.bin.minisig");

#[test]
fn accepts_the_signed_file_for_its_version_and_target() {
    verify(DATA, SIG, &agent_comment("9.9.9", "test-target")).unwrap();
}

#[test]
fn rejects_another_version_or_target() {
    assert!(verify(DATA, SIG, &agent_comment("9.9.8", "test-target")).is_err());
    assert!(verify(DATA, SIG, &agent_comment("9.9.9", "x86_64-pc-windows-msvc")).is_err());
}

#[test]
fn rejects_modified_data() {
    let mut data = DATA.to_vec();
    data[0] ^= 1;
    assert!(verify(&data, SIG, &agent_comment("9.9.9", "test-target")).is_err());
}

#[test]
fn rejects_an_edited_trusted_comment() {
    // The comment is covered by the global signature: editing it must fail.
    let forged = SIG.replace("cc-agent 9.9.9 test-target", "cc-agent 9.9.8 test-target");
    assert!(verify(DATA, &forged, &agent_comment("9.9.8", "test-target")).is_err());
}
