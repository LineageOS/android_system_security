// Copyright 2021, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! This module holds functionality for retrieving and distributing entropy to
//! IKeyMintDevice instances.

use crate::security_level_manager;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    IKeyMintDevice::IKeyMintDevice, SecurityLevel::SecurityLevel,
};
use anyhow::{Context, Result};
use binder::Strong;
use log::error;
use std::collections::HashMap;
use std::time::{Duration, Instant};

static ENTROPY_SIZE: usize = 64;
static MIN_FEED_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct FeederInfo {
    last_feed: HashMap<SecurityLevel, Instant>,
}

/// Register the entropy feeder as an idle callback.
pub fn register_feeder() {
    crate::globals::ASYNC_TASK.add_idle(|shelf| {
        let info = shelf.get_mut::<FeederInfo>();
        let now = Instant::now();
        let km_devs = crate::globals::get_keymint_devices();

        let devices_to_feed: Vec<(&Strong<dyn IKeyMintDevice>, SecurityLevel)> = km_devs
            .iter()
            .filter_map(|(device, security_level)| {
                let feed_interval_passed = match info.last_feed.get(security_level) {
                    None => true,
                    Some(last) => now.duration_since(*last) > MIN_FEED_INTERVAL,
                };
                if feed_interval_passed
                    && security_level_manager::was_operation_performed(*security_level)
                {
                    Some((device, *security_level))
                } else {
                    None
                }
            })
            .collect();

        if devices_to_feed.is_empty() {
            return;
        }

        let data = match get_entropy(devices_to_feed.len() * ENTROPY_SIZE) {
            Ok(data) => data,
            Err(e) => {
                error!(
                    "Failed to retrieve {}*{} bytes of entropy: {:?}",
                    devices_to_feed.len(),
                    ENTROPY_SIZE,
                    e
                );
                return;
            }
        };

        for (i, (km_dev, security_level)) in devices_to_feed.iter().enumerate() {
            let offset = i * ENTROPY_SIZE;
            let sub_data = &data[offset..(offset + ENTROPY_SIZE)];
            match km_dev.addRngEntropy(sub_data) {
                Err(e) => {
                    error!("Failed to feed entropy to KeyMint device: {e:?}");
                }
                _ => {
                    security_level_manager::reset(*security_level);
                    info.last_feed.insert(*security_level, now);
                }
            }
        }
    });
}

fn get_entropy(size: usize) -> Result<Vec<u8>> {
    keystore2_crypto::generate_random_data(size).context("Retrieving entropy for KeyMint device")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_entropy_size() {
        for size in &[0, 1, 4, 8, 256, 4096] {
            let data = get_entropy(*size).expect("failed to get entropy");
            assert_eq!(data.len(), *size);
        }
    }
    #[test]
    fn test_entropy_uniqueness() {
        let count = 10;
        let mut seen = HashSet::new();
        for _i in 0..count {
            let data = get_entropy(16).expect("failed to get entropy");
            seen.insert(data);
        }
        assert_eq!(seen.len(), count);
    }
}
