/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <memory>
#include <optional>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "fake_companion_device_auth.h"

#include "companion_device_auth_client.h"
#include "companion_device_auth_client_impl.h"
#include "status_monitor.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::UserIam::CompanionDeviceAuth;

namespace {
// Minimal payload wrapped by ContinuousAuthStatusCallbackWrapper<C>. operator== on the wrapper compares the payload,
// which is how CallbackHolder::RemoveCallback tells callbacks apart. Distinct values model distinct JS/ANI callbacks.
using TestCallback = int;

constexpr size_t INDEX_1 = 1;
constexpr size_t INDEX_2 = 2;
constexpr int32_t INT32_0 = 0;
constexpr int32_t TEST_USER_ID = 100;
constexpr TestCallback CALLBACK_1 = 1;
constexpr TestCallback CALLBACK_2 = 2;
constexpr TestCallback CALLBACK_3 = 3;
constexpr uint64_t TEMPLATE_ID_1 = 1001;
constexpr uint64_t TEMPLATE_ID_2 = 1002;

// StatusMonitor reaches the service through the process-wide CompanionDeviceAuthClient.
void SetClientProxy(const sptr<ICompanionDeviceAuth> &proxy)
{
    static_cast<CompanionDeviceAuthClientImpl &>(CompanionDeviceAuthClient::GetInstance()).SetProxy(proxy);
}

// Swaps the client's proxy for a null one while the object lives. The client holds the only strong reference to the
// fake proxy, so the fake is kept alive here: the swap would delete it otherwise.
class UnreachableProxy {
public:
    explicit UnreachableProxy(FakeCompanionDeviceAuth &proxy) : keepAlive_(&proxy)
    {
        sptr<ICompanionDeviceAuth> unreachable;
        SetClientProxy(unreachable);
    }

private:
    sptr<FakeCompanionDeviceAuth> keepAlive_;
};

// The service is reachable again but every subscribe fails: the return code of a later on() then tells whether the
// status monitor reached Subscribe at all (a missing call is not reported by the leaked fake proxy).
void RestoreProxyWithFailingSubscribe(FakeCompanionDeviceAuth &proxy)
{
    SetClientProxy(sptr<ICompanionDeviceAuth>(&proxy));
    ON_CALL(proxy, SubscribeTemplateStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(INT32_0)));
    ON_CALL(proxy, SubscribeAvailableDeviceStatus(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(INT32_0)));
    ON_CALL(proxy, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(INT32_0)));
}
} // namespace

// The *CallbackWrapper<C> notification methods are only defined (in the napi/ani sources) for the real C types.
// Constructing wrapper instances emits their vtable, so provide definitions for the test payload.
namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
template <>
void ContinuousAuthStatusCallbackWrapper<TestCallback>::OnContinuousAuthStatusChange(const bool isAuthPassed,
    const std::optional<int32_t> authTrustLevel)
{
}

template <>
void TemplateStatusCallbackWrapper<TestCallback>::OnTemplateStatusChange(
    const std::vector<ClientTemplateStatus> templateStatusList)
{
}

template <>
void AvailableDeviceStatusCallbackWrapper<TestCallback>::OnAvailableDeviceStatusChange(
    const std::vector<ClientDeviceStatus> deviceStatusList)
{
}
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

class StatusMonitorTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;

protected:
    FakeCompanionDeviceAuth *fakeProxy_ = nullptr;
};

void StatusMonitorTest::SetUp()
{
    fakeProxy_ = new (std::nothrow) FakeCompanionDeviceAuth();
    ASSERT_NE(fakeProxy_, nullptr);
    // Subscribe and unsubscribe succeed by default; a test flips one outcome through a later ON_CALL.
    ON_CALL(*fakeProxy_, SubscribeTemplateStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, SubscribeAvailableDeviceStatus(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeAvailableDeviceStatus(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, SubscribeContinuousAuthStatusChange(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_2>(INT32_0), Return(INT32_0)));
    ON_CALL(*fakeProxy_, UnsubscribeContinuousAuthStatusChange(_, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(INT32_0), Return(INT32_0)));
    SetClientProxy(sptr<ICompanionDeviceAuth>(fakeProxy_));
}

void StatusMonitorTest::TearDown()
{
    Mock::AllowLeak(fakeProxy_);
    fakeProxy_ = nullptr;
}

/**
 * @brief CheckUserId returns SUCCESS when the local user id is valid.
 */
HWTEST_F(StatusMonitorTest, CheckUserId_ValidUserReturnsSuccess, TestSize.Level0)
{
    ON_CALL(*fakeProxy_, CheckLocalUserIdValid(TEST_USER_ID, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(true), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    int32_t ret = StatusMonitor<TestCallback, TestCallback, TestCallback>::CheckUserId(TEST_USER_ID);

    EXPECT_EQ(ret, SUCCESS);
}

/**
 * @brief CheckUserId returns GENERAL_ERROR when the local user id is invalid.
 */
HWTEST_F(StatusMonitorTest, CheckUserId_InvalidUserReturnsGeneralError, TestSize.Level0)
{
    ON_CALL(*fakeProxy_, CheckLocalUserIdValid(TEST_USER_ID, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(false), SetArgReferee<INDEX_2>(SUCCESS), Return(SUCCESS)));

    int32_t ret = StatusMonitor<TestCallback, TestCallback, TestCallback>::CheckUserId(TEST_USER_ID);

    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @brief CheckUserId returns GENERAL_ERROR when CheckLocalUserIdValid fails.
 */
HWTEST_F(StatusMonitorTest, CheckUserId_ClientFailureReturnsGeneralError, TestSize.Level0)
{
    ON_CALL(*fakeProxy_, CheckLocalUserIdValid(TEST_USER_ID, _, _))
        .WillByDefault(DoAll(SetArgReferee<INDEX_1>(false), SetArgReferee<INDEX_2>(GENERAL_ERROR), Return(SUCCESS)));

    int32_t ret = StatusMonitor<TestCallback, TestCallback, TestCallback>::CheckUserId(TEST_USER_ID);

    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @brief Regression: off(callback) must not abort on the first templateId bucket that does not hold it.
 *
 * Map {t1:[cb1], t2:[cb2]}, off(cb2): t1 is iterated first and does not contain cb2, which is normal while
 * searching. The old code did `return ret` on that not-found bucket, so cb2 stayed registered and the call
 * returned GENERAL_ERROR. The fix keeps scanning and only fails if no bucket holds the callback.
 */
HWTEST_F(StatusMonitorTest, OffContinuousAuthChange_RemovesCallbackFromLaterBucket, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    auto cb2 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb1), SUCCESS);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_2, cb2), SUCCESS);
    ASSERT_EQ(monitor.continuousAuthStatusCallbackMap_.size(), 2u);

    int32_t ret = monitor.OffContinuousAuthChange(cb2);

    EXPECT_EQ(ret, SUCCESS);
    // cb2 removed and its now-empty bucket erased; cb1 untouched in its own bucket.
    EXPECT_EQ(monitor.continuousAuthStatusCallbackMap_.count(std::optional<uint64_t>(TEMPLATE_ID_2)), 0u);
    EXPECT_EQ(monitor.continuousAuthStatusCallbackMap_.count(std::optional<uint64_t>(TEMPLATE_ID_1)), 1u);
}

/**
 * @brief off(callback) returns GENERAL_ERROR when the callback was never registered under any templateId.
 */
HWTEST_F(StatusMonitorTest, OffContinuousAuthChange_NotRegisteredReturnsError, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    auto unregistered = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb1), SUCCESS);

    int32_t ret = monitor.OffContinuousAuthChange(unregistered);

    EXPECT_EQ(ret, GENERAL_ERROR);
    // The registered callback is untouched.
    EXPECT_EQ(monitor.continuousAuthStatusCallbackMap_.count(std::optional<uint64_t>(TEMPLATE_ID_1)), 1u);
}

/**
 * @brief off(callback) keeps the bucket when other callbacks remain under the same templateId (no unsubscribe).
 */
HWTEST_F(StatusMonitorTest, OffContinuousAuthChange_KeepsBucketWhenOthersRemain, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    auto cb2 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb1), SUCCESS);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb2), SUCCESS);

    int32_t ret = monitor.OffContinuousAuthChange(cb1);

    EXPECT_EQ(ret, SUCCESS);
    // Bucket retained with cb2 still registered.
    EXPECT_EQ(monitor.continuousAuthStatusCallbackMap_.count(std::optional<uint64_t>(TEMPLATE_ID_1)), 1u);
}

/**
 * @brief Regression: off(callback) whose unsubscribe cannot reach the service must still drop the callback locally.
 *        Otherwise the holder stays non-empty and the next on() takes the add-only path without subscribing.
 */
HWTEST_F(StatusMonitorTest, OffTemplateChange_UnreachableDropsThenOnSubscribesAgain, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    ASSERT_EQ(monitor.OnTemplateChange(cb1), SUCCESS);

    // Act - the service is unreachable when the last callback is removed
    UnreachableProxy unreachable(*fakeProxy_);
    EXPECT_EQ(monitor.OffTemplateChange(cb1), SUCCESS);

    // Assert - on() reaches Subscribe again, hence it sees the service error
    RestoreProxyWithFailingSubscribe(*fakeProxy_);
    auto cb2 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    EXPECT_EQ(monitor.OnTemplateChange(cb2), GENERAL_ERROR);
}

/**
 * @brief Regression: the available device status counterpart of
 *        OffTemplateChange_UnreachableDropsThenOnSubscribesAgain.
 */
HWTEST_F(StatusMonitorTest, OffAvailableDeviceChange_UnreachableDropsThenOnSubscribesAgain, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<AvailableDeviceStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    ASSERT_EQ(monitor.OnAvailableDeviceChange(cb1), SUCCESS);

    UnreachableProxy unreachable(*fakeProxy_);
    EXPECT_EQ(monitor.OffAvailableDeviceChange(cb1), SUCCESS);

    RestoreProxyWithFailingSubscribe(*fakeProxy_);
    auto cb2 = std::make_shared<AvailableDeviceStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    EXPECT_EQ(monitor.OnAvailableDeviceChange(cb2), GENERAL_ERROR);
}

/**
 * @brief Regression: the bucket of a dropped callback is erased even though its unsubscribe was not delivered, so
 *        the next on() under the same templateId subscribes again.
 */
HWTEST_F(StatusMonitorTest, OffContinuousAuthChange_UnreachableDropsThenOnSubscribesAgain, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb1), SUCCESS);

    UnreachableProxy unreachable(*fakeProxy_);
    EXPECT_EQ(monitor.OffContinuousAuthChange(cb1), SUCCESS);

    EXPECT_TRUE(monitor.continuousAuthStatusCallbackMap_.empty());
    RestoreProxyWithFailingSubscribe(*fakeProxy_);
    auto cb2 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    EXPECT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb2), GENERAL_ERROR);
}

/**
 * @brief Regression: off() without a callback drops everything locally, so a repeated off-all is a no-op and the
 *        next on() subscribes again.
 */
HWTEST_F(StatusMonitorTest, OffTemplateChange_UnreachableDropsAllThenOnSubscribesAgain, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    ASSERT_EQ(monitor.OnTemplateChange(cb1), SUCCESS);

    UnreachableProxy unreachable(*fakeProxy_);
    EXPECT_EQ(monitor.OffTemplateChange(nullptr), SUCCESS);
    EXPECT_EQ(monitor.OffTemplateChange(nullptr), SUCCESS);

    RestoreProxyWithFailingSubscribe(*fakeProxy_);
    auto cb2 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    EXPECT_EQ(monitor.OnTemplateChange(cb2), GENERAL_ERROR);
}

/**
 * @brief Regression: off() without a callback drops every templateId bucket, not only the first one whose
 *        unsubscribe failed.
 */
HWTEST_F(StatusMonitorTest, OffContinuousAuthChange_UnreachableDropsEveryBucket, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    auto cb2 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_1, cb1), SUCCESS);
    ASSERT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_2, cb2), SUCCESS);

    UnreachableProxy unreachable(*fakeProxy_);
    EXPECT_EQ(monitor.OffContinuousAuthChange(nullptr), SUCCESS);

    EXPECT_TRUE(monitor.continuousAuthStatusCallbackMap_.empty());
    RestoreProxyWithFailingSubscribe(*fakeProxy_);
    auto cb3 = std::make_shared<ContinuousAuthStatusCallbackWrapper<TestCallback>>(CALLBACK_3);
    EXPECT_EQ(monitor.OnContinuousAuthChange(TEMPLATE_ID_2, cb3), GENERAL_ERROR);
}

/**
 * @brief The unsubscribe reaches the service only when the last callback leaves, and off() still reports success
 *        when that delivery fails: the callback was already dropped locally.
 */
HWTEST_F(StatusMonitorTest, OffTemplateChange_OnlyLastCallbackReachesUnsubscribe, TestSize.Level0)
{
    StatusMonitor<TestCallback, TestCallback, TestCallback> monitor(TEST_USER_ID);
    auto cb1 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_1);
    auto cb2 = std::make_shared<TemplateStatusCallbackWrapper<TestCallback>>(CALLBACK_2);
    ASSERT_EQ(monitor.OnTemplateChange(cb1), SUCCESS);
    ASSERT_EQ(monitor.OnTemplateChange(cb2), SUCCESS);

    bool delivered = false;
    ON_CALL(*fakeProxy_, UnsubscribeTemplateStatusChange(_, _))
        .WillByDefault(DoAll(Assign(&delivered, true), SetArgReferee<INDEX_1>(GENERAL_ERROR), Return(INT32_0)));

    EXPECT_EQ(monitor.OffTemplateChange(cb1), SUCCESS);
    EXPECT_FALSE(delivered);

    EXPECT_EQ(monitor.OffTemplateChange(cb2), SUCCESS);
    EXPECT_TRUE(delivered);
}
