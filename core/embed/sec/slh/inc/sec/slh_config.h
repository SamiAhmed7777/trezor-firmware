/*
 * This file is part of the Trezor project, https://trezor.io/
 *
 * Copyright (c) SatoshiLabs
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

// Compile-time limits of the signer and the parameter sets built, by
// profile (sec/slh/build.rs sets it per project). Stack frames and the
// per-key state are sized by these limits, so a smaller profile needs
// less RAM:
//
//   (default)            every parameter set: n <= 32, d <= 22, k <= 33,
//                        tree heights <= 24, WOTS chains <= 53
//   SLH_PROFILE_NO_128F  without SLH-DSA-128f and EIP-8504: n <= 20,
//                        d <= 7, k <= 18, heights <= 18, chains <= 53
//   SLH_PROFILE_MIN      SLH-DSA-128s and the SHRINCS fallback only:
//                        n = 16, d <= 7, k <= 14, heights <= 13,
//                        chains <= 35

#if defined(SLH_PROFILE_MIN)
#define SLH_MAX_N 16
#define SLH_MAX_D 7
#define SLH_MAX_K 14
#define SLH_MAX_TREE_H 13
#define SLH_MAX_WOTS_LEN 35
#define SLH_HAVE_128F 0
#define SLH_HAVE_DRAFTS 0  // Bonsai, leanSPHINCS, SHRIMPS
#define SLH_HAVE_EIP8504 0
// With the HASH peripheral, no SHAKE: the kernel's profile has it. The
// software SHA-2 backends stay, so the same code can be timed in both
// worlds (secmon's stack in SRAM2, the kernel's in SRAM5 on T3W1).
#if SLH_HASH_SHA2_HW
#define SLH_HASH_KECCAK 0
#endif
#elif defined(SLH_PROFILE_NO_128F)
#define SLH_MAX_N 20
#define SLH_MAX_D 7
#define SLH_MAX_K 18
#define SLH_MAX_TREE_H 18
#define SLH_MAX_WOTS_LEN 53
#define SLH_HAVE_128F 0
#define SLH_HAVE_DRAFTS 1
#define SLH_HAVE_EIP8504 0
#else
#define SLH_MAX_N 32
#define SLH_MAX_D 22
#define SLH_MAX_K 33
#define SLH_MAX_TREE_H 24
#define SLH_MAX_WOTS_LEN 53
#define SLH_HAVE_128F 1
#define SLH_HAVE_DRAFTS 1
#define SLH_HAVE_EIP8504 1
#endif

// The default profile also keeps the measurement scaffolding: the HASH
// driver's intermediate backends (sha2-hw .. sha2-hw-opt4) and the cycle
// profile of slh_sign (slh_profile.h).
#if !defined(SLH_PROFILE_MIN) && !defined(SLH_PROFILE_NO_128F)
#define SLH_HW_STEPS 1
#define SLH_PROFILING 1
#else
#define SLH_HW_STEPS 0
#define SLH_PROFILING 0
#endif
