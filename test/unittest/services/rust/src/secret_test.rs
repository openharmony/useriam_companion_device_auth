/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::common::constants::SHARE_KEY_LEN;
use crate::common::secret::{probe, zeroize, zeroize_vec, SecretBox32, SecretVec};
use crate::traits::log_trace::RustFileId;
use core::hint::black_box;

#[test]
fn zeroize_clears_buffer_test() {
    let mut buf = [0xFFu8; 32];
    zeroize(&mut buf);
    assert!(buf.iter().all(|&byte| byte == 0));
    black_box(&buf);
}

#[test]
fn zeroize_vec_clears_spare_capacity_test() {
    const LIVE_LEN: usize = 16;
    const FILL: u8 = 0xAA;

    let mut buf = vec![FILL; 64];
    buf.truncate(LIVE_LEN);
    zeroize_vec(&mut buf);

    assert_eq!(buf.len(), LIVE_LEN);
    assert!(buf.iter().all(|&byte| byte == 0));
    // SAFETY: zeroize_vec has just written an initialized zero into every spare slot.
    let spare_zeroed = buf.spare_capacity_mut().iter().all(|slot| unsafe { slot.assume_init() == 0 });
    assert!(spare_zeroed);
}

#[test]
fn secret_vec_zeroize_test() {
    // Explicit zeroization lets the test inspect the buffer before Drop frees it.
    let mut secret = SecretVec::from(vec![0xAA; 128]);
    secret.as_mut_slice().fill(0x5A);
    black_box(&secret);
    secret.zeroize();
    assert_eq!(secret.len(), 128);
    assert!(secret.iter().all(|&byte| byte == 0));
}

#[test]
fn secret_box_zeroize_test() {
    let mut key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    black_box(&key);
    key.zeroize();
    assert_eq!(key.len(), SHARE_KEY_LEN);
    assert!(key.iter().all(|&byte| byte == 0));
}

// The probe verifies Drop wipes without reading freed memory; these cases also
// fail if Drop is removed.
#[test]
fn secret_box_drop_wipes_test() {
    let key = SecretBox32::new([0x42; SHARE_KEY_LEN]);
    probe::take();
    drop(key);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_vec_drop_wipes_test() {
    let secret = SecretVec::from(vec![0x5A; 128]);
    probe::take();
    drop(secret);
    assert_eq!(probe::take(), 1);
}

#[test]
fn secret_box_from_slice_checks_length_test() {
    assert!(SecretBox32::from_slice(&[0u8; 31]).is_err());
    assert!(SecretBox32::from_slice(&[0u8; 33]).is_err());
    assert!(SecretBox32::from_slice(&[7u8; SHARE_KEY_LEN]).is_ok());
}

#[test]
fn secret_box_zeroed_test() {
    let secret = SecretBox32::zeroed();
    assert_eq!(secret.len(), SHARE_KEY_LEN);
    assert!(secret.iter().all(|&byte| byte == 0));
}

#[test]
fn secret_vec_truncate_test() {
    // Shrinking keeps the head and wipes the released tail (counted through the probe).
    let mut secret = SecretVec::from(vec![0x5A; 16]);
    probe::take();
    secret.truncate(4);
    assert_eq!(probe::take(), 1);
    assert_eq!(secret.len(), 4);
    assert!(secret.iter().all(|&byte| byte == 0x5A));

    // A length at or above the current one neither grows the buffer nor wipes anything.
    secret.truncate(9);
    assert_eq!(secret.len(), 4);
    secret.truncate(4);
    assert_eq!(probe::take(), 0);
    assert!(secret.iter().all(|&byte| byte == 0x5A));
}

// The secret file must not fall back to "unknown" in logs.
#[test]
fn secret_file_id_has_name_test() {
    assert_eq!(crate::traits::log_trace::file_id_to_name(RustFileId::Secret as u16), "secret.rs");
}

#[test]
fn secret_types_support_clone_and_eq_test() {
    // assert_eq! would need Debug, which secret types deliberately lack.
    let key = SecretBox32::new([1u8; SHARE_KEY_LEN]);
    assert!(key == key.clone());
    assert!(key != SecretBox32::new([2u8; SHARE_KEY_LEN]));

    let secret = SecretVec::from(vec![2u8; 16]);
    assert!(secret == secret.clone());
    assert!(secret != SecretVec::from(vec![3u8; 16]));
}
