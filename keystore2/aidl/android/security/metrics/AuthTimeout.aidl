/*
 * Copyright 2026, The Android Open Source Project
 *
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

package android.security.metrics;

/**
 * Authentication timeout interval, as defined and documented in
 * stats/enums/system/security/keystore2/enums.proto.
 * @hide
 */
@Backing(type="int")
enum AuthTimeout {
    AUTH_TIMEOUT_UNSPECIFIED = 0,
    AUTH_TIMEOUT_NONE = 1,
    AUTH_TIMEOUT_PER_OP = 2,
    AUTH_TIMEOUT_WITHIN_ONE_SEC = 3,
    AUTH_TIMEOUT_WITHIN_TEN_SEC = 4,
    AUTH_TIMEOUT_WITHIN_ONE_MIN = 5,
    AUTH_TIMEOUT_WITHIN_FIVE_MIN = 6,
    AUTH_TIMEOUT_WITHIN_ONE_HOUR = 7,
    AUTH_TIMEOUT_WITHIN_ONE_DAY = 8,
    AUTH_TIMEOUT_OVER_ONE_DAY = 9,
}
