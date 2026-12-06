/*
 * Copyright (C) 2022 The Android Open Source Project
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
#include "StatsReporter.h"

#include <android-base/logging.h>
#include <sys/stat.h>

#include <filesystem>
#include <fstream>

// Keep these constants in sync with those in OdsignStatsLogger.java.
constexpr const char* kOdsignMetricsFile = "/data/misc/odsign/metrics/odsign-metrics.txt";
constexpr const char* kComposMetricName = "comp_os_artifacts_check_record";
constexpr const char* kComposKeyCacheMetricName = "comp_os_key_cache_record";
constexpr const char* kOdsignMetricName = "odsign_record";

namespace {
// Converts key cache status code to statsd enum value.
int32_t toStatsdKeyCacheStatus(ACompOs_KeyCache_Status status) {
    using namespace art::metrics::statsd;

    switch (status) {
    case ACOMPOS_KEY_CACHE_STATUS_SUCCESS:
        return COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_SUCCESS;
    case ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_RETRIEVE_PUBLIC_KEY:
        return
        COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_UNABLE_TO_RETRIEVE_PUBLIC_KEY;
    case ACOMPOS_KEY_CACHE_STATUS_SIGNING_FAILURE:
        return COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_SIGNING_FAILURE;
    case ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_START_VM:
        return COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_UNABLE_TO_START_VM;
    case ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_VALIDATE_KEY_CACHE:
        return
        COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_UNABLE_TO_VALIDATE_KEY_CACHE;
    case ACOMPOS_KEY_CACHE_STATUS_UNABLE_TO_SET_SYSTEM_PROPERTY:
        return
        COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_UNABLE_TO_SET_SYSTEM_PROPERTY;
    case ACOMPOS_KEY_CACHE_STATUS_FAILURE:
        return COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_FAILURE;
    default:
        return COMP_OS_KEY_CACHE_REPORTED__KEY_VALIDATION_STATUS__STATUS_UNSPECIFIED;
    }
}
}  // namespace

StatsReporter::~StatsReporter() {
    if (comp_os_artifacts_check_record_ == nullptr && comp_os_key_cache_record_ == nullptr &&
        !odsign_record_enabled_) {
        LOG(INFO) << "Metrics report is empty";

        // Remove the metrics file if any old version of the file already exists
        if (std::filesystem::remove(kOdsignMetricsFile) != 0 &&
            !((errno = ENOENT) || errno == ENOTDIR)) {
            PLOG(ERROR) << "Could not remove already present file";
        }
        return;
    }

    std::ofstream odsign_metrics_file_;
    odsign_metrics_file_.open(kOdsignMetricsFile, std::ios::trunc);
    if (!odsign_metrics_file_) {
        PLOG(ERROR) << "Could not open file: " << kOdsignMetricsFile;
        return;
    }
    if (chmod(kOdsignMetricsFile, 0644) != 0) {
        PLOG(ERROR) << "Could not set correct file permissions for " << kOdsignMetricsFile;
        return;
    }

    if (comp_os_artifacts_check_record_ != nullptr) {
        odsign_metrics_file_ << kComposMetricName << ' '
                             << comp_os_artifacts_check_record_->current_artifacts_ok << ' '
                             << comp_os_artifacts_check_record_->comp_os_pending_artifacts_exists
                             << ' '
                             << comp_os_artifacts_check_record_->use_comp_os_generated_artifacts
                             << '\n';
    }

    // Log CompOS key cache metrics to file for OdsignStatsLogger.
    if (comp_os_key_cache_record_ != nullptr) {
        odsign_metrics_file_ << kComposKeyCacheMetricName << ' '
                             << comp_os_key_cache_record_->hashing_duration_ms << ' '
                             << comp_os_key_cache_record_->validation_duration_ms << ' '
                             << comp_os_key_cache_record_->retrieval_duration_ms << ' '
                             << comp_os_key_cache_record_->regeneration_duration_ms << ' '
                             << toStatsdKeyCacheStatus(comp_os_key_cache_record_->validation_status)
                             << ' '
                             << toStatsdKeyCacheStatus(
                                    comp_os_key_cache_record_->regeneration_status)
                             << '\n';
    }

    if (odsign_record_enabled_) {
        odsign_metrics_file_ << kOdsignMetricName << ' ' << odsign_record_.status << '\n';
    }

    odsign_metrics_file_.close();
    if (!odsign_metrics_file_) {
        PLOG(ERROR) << "Failed to close the file";
    }
}

StatsReporter::CompOsArtifactsCheckRecord* StatsReporter::GetOrCreateComposArtifactsCheckRecord() {
    if (comp_os_artifacts_check_record_ == nullptr) {
        comp_os_artifacts_check_record_ = std::make_unique<CompOsArtifactsCheckRecord>();
    }
    return comp_os_artifacts_check_record_.get();
}

StatsReporter::CompOsKeyCacheRecord* StatsReporter::GetOrCreateCompOsKeyCacheRecord() {
    if (comp_os_key_cache_record_ == nullptr) {
        comp_os_key_cache_record_ = std::make_unique<CompOsKeyCacheRecord>();
    }
    return comp_os_key_cache_record_.get();
}
