use xbuild::{CLibrary, CompileAttrs, Result};

// SPHINCS-family signer (SLH-DSA) with pluggable hash backends, and the
// benchmark entry point the firmware's benchmark app reaches through a
// syscall (and an smcall on secmon models).
//
// A signer runs in the kernel and in secmon, each built with its own
// profile (slh_config.h: secmon "min", the kernel "no128f", the emulator
// every set); the kernel hands secmon what it lacks. The HASH-peripheral
// backends only where the secure world is: secmon, the kernel of a model
// without secmon. The coreapp gets the header and the syscall stub.
pub fn def_module(lib: &mut CLibrary) -> Result<()> {
    lib.add_include("slh/inc");
    lib.add_define("USE_SLH_BENCH", Some("1"));

    if !cfg!(feature = "secure_mode") && !cfg!(feature = "kernel_mode") {
        return Ok(());
    }

    if cfg!(feature = "slh_profile_min") {
        lib.add_define("SLH_PROFILE_MIN", None);
    } else if cfg!(feature = "slh_profile_no128f") {
        lib.add_define("SLH_PROFILE_NO_128F", None);
    }

    // Same flags as the crypto library.
    let attrs = CompileAttrs::new()
        .with_flag("-ftrivial-auto-var-init=zero")
        .with_flag("-ffreestanding");

    lib.add_sources_in_dir_with_attrs(
        "slh",
        [
            "slh_hash.c",
            "slh_hash_sha2.c",
            "slh_hash_keccak.c",
            "slh_wots.c",
            "slh_sign.c",
            "bench/slh_bench.c",
            "bench/slh_secure_bench.c",
        ],
        Some(attrs.clone()),
    );

    // SHA-2 on the STM32U5 HASH peripheral, C driver and Thumb-2 digests.
    if cfg!(feature = "secure_mode")
        && cfg!(feature = "hash_processor")
        && cfg!(feature = "mcu_stm32u5")
        && cfg!(not(feature = "emulator"))
    {
        lib.add_define("SLH_HASH_SHA2_HW", Some("1"));
        lib.add_sources_in_dir("slh", ["stm32u5/slh_hw_chain_thumb2.S"]);
        lib.add_sources_in_dir_with_attrs("slh", ["stm32u5/slh_hash_sha2_hw.c"], Some(attrs));
    }

    Ok(())
}
