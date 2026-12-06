// Copyright 2020, The Android Open Source Project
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

//! This is the implementation for the remote provisioning AIDL interface between
//! the network providers for remote provisioning and the system. This interface
//! allows the caller to prompt the Remote Provisioning HAL to generate keys and
//! CBOR blobs that can be ferried to a provisioning server that will return
//! certificate chains signed by some root authority and stored in a keystore SQLite
//! DB.

use crate::error::{wrapped_rkpd_error_to_ks_error, Error};
use crate::globals::get_remotely_provisioned_component_name;
use crate::ks_err;
use crate::metrics_store::log_rkp_error_stats;
use crate::utils::AppUid;
use crate::watchdog_helper::watchdog as wd;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    Algorithm::Algorithm, AttestationKey::AttestationKey, KeyParameter::KeyParameter,
    KeyParameterValue::KeyParameterValue, SecurityLevel::SecurityLevel, Tag::Tag,
};
use android_security_metrics::aidl::android::security::metrics::RkpError::RkpError as MetricsRkpError;
use android_security_rkp_aidl::aidl::android::security::rkp::RemotelyProvisionedKey::RemotelyProvisionedKey;
use android_system_keystore2::aidl::android::system::keystore2::{
    Domain::Domain, KeyDescriptor::KeyDescriptor, ResponseCode::ResponseCode,
};
use anyhow::{Context, Result};
use keystore2_crypto::parse_subject_from_certificate;
use log::{error, warn};
use static_assertions::const_assert;

/// Contains helper functions to check if remote provisioning is enabled on the system and, if so,
/// to assign and retrieve attestation keys and certificate chains.
#[derive(Default)]
pub struct RemProvState {
    security_level: SecurityLevel,
}

impl RemProvState {
    /// Creates a RemProvState struct.
    pub fn new(security_level: SecurityLevel) -> Self {
        Self { security_level }
    }

    fn is_rkp_only(&self) -> bool {
        let default_value = false;

        let property_name = match self.security_level {
            SecurityLevel::STRONGBOX => "remote_provisioning.strongbox.rkp_only",
            SecurityLevel::TRUSTED_ENVIRONMENT => "remote_provisioning.tee.rkp_only",
            _ => return default_value,
        };

        rustutils::android::system_properties::read_bool(property_name, default_value)
            .unwrap_or(default_value)
    }

    fn is_rkp_enabled(&self) -> bool {
        let property_name = "remote_provisioning.hostname";
        match rustutils::android::system_properties::read(property_name) {
            Ok(Some(value)) => !value.is_empty(),
            _ => false,
        }
    }

    fn is_asymmetric_key(&self, params: &[KeyParameter]) -> bool {
        // Force a compilation failure if the number of Algorithm AIDL enum
        // variants changes. Since the enum backing is i32, we can't have an
        // exhaustive match, so we instead expect a certain number of variants.
        // When variants are added (or removed), enum_values().len() will change
        // and the below assertion will fail at compile time. This isn't perfect
        // since the compilation failure can be resolved by simply updating the
        // value of EXPECTED_VARIANTS without updating the "match" statement
        // below, but it's a good first line of defense.
        const EXPECTED_VARIANTS: usize = 7; // RSA, EC, ML_DSA, ML_KEM, AES, TRIPLE_DES, HMAC
        const ACTUAL_VARIANTS: usize = Algorithm::enum_values().len();

        // If this fails, it means one or more Algorithm AIDL enum variants must
        // be added to (or removed from) the "match" statement below.
        const_assert!(ACTUAL_VARIANTS == EXPECTED_VARIANTS);

        params.iter().any(|kp| {
            if kp.tag == Tag::ALGORITHM {
                if let KeyParameterValue::Algorithm(algorithm) = &kp.value {
                    return match algorithm {
                        &Algorithm::RSA
                        | &Algorithm::EC
                        | &Algorithm::ML_DSA
                        | &Algorithm::ML_KEM => true,
                        &Algorithm::AES | &Algorithm::TRIPLE_DES | &Algorithm::HMAC => false,
                        _ => panic!("Unsupported algorithm: {algorithm:?}"),
                    };
                }
            }
            false
        })
    }

    /// Fetches attestation key and corresponding certificates from RKPD.
    pub fn get_rkpd_attestation_key_and_certs(
        &self,
        key: &KeyDescriptor,
        caller_uid: AppUid,
        params: &[KeyParameter],
    ) -> Result<Option<(AttestationKey, Vec<u8>)>> {
        if !self.is_asymmetric_key(params) || key.domain != Domain::APP {
            Ok(None)
        } else if !self.is_rkp_enabled() {
            if self.is_rkp_only() {
                error!("RKP not enabled on an RKP-only device.");
                Err(Error::Rc(ResponseCode::OUT_OF_KEYS_PERMANENT_ERROR))
                    .context("RKP is not enabled on an RKP-only device. Enable RKP on the device by setting the system property.")
            } else {
                Ok(None)
            }
        } else {
            match get_rkpd_attestation_key(&self.security_level, caller_uid) {
                Err(e) => {
                    if self.is_rkp_only() {
                        let ks_error = wrapped_rkpd_error_to_ks_error(&e);
                        match &ks_error {
                            Error::Rc(ResponseCode::BACKEND_BUSY) => {}
                            _ => error!("Failed to get rkpd key: {e:?}"),
                        }
                        return Err(ks_error).context(format!("{e:?}"));
                    }
                    warn!("Failed to get rkpd key: {e:?}");
                    log_rkp_error_stats(
                        MetricsRkpError::FALL_BACK_DURING_HYBRID,
                        &self.security_level,
                    );
                    Ok(None)
                }
                Ok(rkpd_key) => Ok(Some((
                    AttestationKey {
                        keyBlob: rkpd_key.keyBlob,
                        attestKeyParams: vec![],
                        // Batch certificate is at the beginning of the concatenated certificate
                        // chain, and the helper function only looks at the first cert.
                        issuerSubjectName: parse_subject_from_certificate(
                            &rkpd_key.encodedCertChain,
                        )
                        .context(ks_err!("Failed to parse subject."))?,
                    },
                    rkpd_key.encodedCertChain,
                ))),
            }
        }
    }
}

fn get_rkpd_attestation_key(
    security_level: &SecurityLevel,
    caller_uid: AppUid,
) -> Result<RemotelyProvisionedKey> {
    // Depending on the Android release, RKP may not have been mandatory for the
    // TEE or StrongBox KM instances. In such cases, lookup failure for the IRPC
    // HAL service is WAI and should not cause a failure. The error should be caught
    // by the calling function and allow for natural fallback to the factory key.
    let rpc_name = get_remotely_provisioned_component_name(security_level)
        .context(ks_err!("Trying to get IRPC name."))?;
    let _wd = wd::watch_millis("Calling get_rkpd_attestation_key()", 1000);
    rkpd_client::get_rkpd_attestation_key(&rpc_name, caller_uid.0 as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_asymmetric_key() {
        let state = RemProvState::default();
        // Iterate through all defined Algorithm AIDL enum values and ensure
        // that is_asymmetric_key() returns true for asymmetric algorithms and
        // false for symmetric algorithms.
        for algorithm in Algorithm::enum_values() {
            let params = vec![KeyParameter {
                tag: Tag::ALGORITHM,
                value: KeyParameterValue::Algorithm(algorithm),
            }];
            let result = state.is_asymmetric_key(&params);
            match algorithm {
                Algorithm::RSA | Algorithm::EC | Algorithm::ML_DSA | Algorithm::ML_KEM => {
                    assert!(result, "Expected true for {:?}", algorithm);
                }
                Algorithm::AES | Algorithm::TRIPLE_DES | Algorithm::HMAC => {
                    assert!(!result, "Expected false for {:?}", algorithm);
                }
                _ => {
                    panic!("Unhandled algorithm in test: {:?}", algorithm);
                }
            }
        }
    }
}
