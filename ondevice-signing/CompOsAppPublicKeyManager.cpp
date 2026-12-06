/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "CompOsAppPublicKeyManager.h"

#include <cstring>
#include <span>

#include <android-base/logging.h>
#include <android-base/result.h>
#include <verified_dex2oat/key_cache.h>

#include "CertUtils.h"

namespace {

ACompOs_KeyCache_Status verify_cb(void* user_data, const uint8_t* data, size_t len,
                                  const uint8_t* sig, size_t sig_len) {
    SigningKey* key = static_cast<SigningKey*>(user_data);

    auto pubkey = key->getPublicKey();
    if (!pubkey.has_value()) {
        return ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_RETRIEVE_PUBLIC_KEY;
    }

    auto res = verifySignature(std::span<const uint8_t>(data, len),
                               std::span<const uint8_t>(sig, sig_len), pubkey.value());
    if (res.ok()) {
        return ACOMPOS_KEY_CACHE_STATUS_SUCCESS;
    }
    return ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_VALIDATE_KEY_CACHE;
}

ACompOs_KeyCache_Status sign_cb(void* user_data, const uint8_t* data, size_t len, uint8_t* out_sig,
                                size_t* out_sig_len) {
    SigningKey* key = static_cast<SigningKey*>(user_data);
    std::string data_str(reinterpret_cast<const char*>(data), len);

    auto res = key->sign(data_str);
    if (!res.has_value()) {
        return ACOMPOS_KEY_CACHE_STATUS_SIGNING_FAILURE;
    }

    if (res.value().size() > *out_sig_len) {
        return ACOMPOS_KEY_CACHE_STATUS_SIGNING_FAILURE;
    }

    std::memcpy(out_sig, res.value().data(), res.value().size());
    *out_sig_len = res.value().size();
    return ACOMPOS_KEY_CACHE_STATUS_SUCCESS;
}

}  // namespace

android::base::Result<void> validateCompOsAppPublicKey(
        SigningKey& signingKey, ACompOs_KeyCache_OdsignMetrics* outMetrics) {
    auto status = ACompOs_KeyCache_validate(
            ACOMPOS_KEY_CACHE_TYPE_VERIFIED_DEX2OAT, verify_cb, &signingKey, outMetrics);

    if (status == ACOMPOS_KEY_CACHE_STATUS_SUCCESS) {
        return {};
    }

    return Errorf("Failed to validate CompOS key cache: status %d", static_cast<int>(status));
}

android::base::Result<void> regenerateCompOsAppPublicKey(
        SigningKey& signingKey, ACompOs_KeyCache_OdsignMetrics* outMetrics) {
    auto status = ACompOs_KeyCache_regenerate(
            ACOMPOS_KEY_CACHE_TYPE_VERIFIED_DEX2OAT, sign_cb, &signingKey, outMetrics);

    if (status == ACOMPOS_KEY_CACHE_STATUS_SUCCESS) {
        return {};
    }

    return Errorf("Failed to regenerate CompOS key cache: status %d", static_cast<int>(status));
}
