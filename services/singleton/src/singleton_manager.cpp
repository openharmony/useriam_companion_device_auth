/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "singleton_manager.h"

#include <cstdlib>

#include "iam_check.h"
#include "iam_logger.h"

#include "task_runner_manager.h"

#define LOG_TAG "CDA_SA"
#define LOG_FILE_ID LOG_FILE_SINGLETON_MANAGER

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

SingletonManager &SingletonManager::GetInstance()
{
    static SingletonManager instance;
    return instance;
}

#ifdef ENABLE_TEST
void SingletonManager::Reset()
{
    if (requestManager_ != nullptr) {
        requestManager_->CancelAll();
    }
    companionManager_.reset();
    hostBindingManager_.reset();
    miscManager_.reset();
    securityAgent_.reset();
    crossDeviceCommManager_.reset();
    requestManager_.reset();
    requestFactory_.reset();
    incomingMessageHandlerRegistry_.reset();
    executorFactory_.reset();
    eventBus_.reset();
}
#endif // ENABLE_TEST

ICompanionManager &SingletonManager::GetCompanionManager()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (companionManager_ == nullptr) {
        IAM_LOGE("companion manager is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *companionManager_;
}

void SingletonManager::SetCompanionManager(std::shared_ptr<ICompanionManager> companionManager)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(companionManager != nullptr);
    if (companionManager_ != nullptr) {
        IAM_LOGE("companion manager is already set");
        return;
    }
    companionManager_ = companionManager;
}

IHostBindingManager &SingletonManager::GetHostBindingManager()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (hostBindingManager_ == nullptr) {
        IAM_LOGE("host binding manager is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *hostBindingManager_;
}

void SingletonManager::SetHostBindingManager(std::shared_ptr<IHostBindingManager> hostBindingManager)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(hostBindingManager != nullptr);
    if (hostBindingManager_ != nullptr) {
        IAM_LOGE("host binding manager is already set");
        return;
    }
    hostBindingManager_ = hostBindingManager;
}

IMiscManager &SingletonManager::GetMiscManager()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (miscManager_ == nullptr) {
        IAM_LOGE("misc manager is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *miscManager_;
}

void SingletonManager::SetMiscManager(std::shared_ptr<IMiscManager> miscManager)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(miscManager != nullptr);
    if (miscManager_ != nullptr) {
        IAM_LOGE("misc manager is already set");
        return;
    }
    miscManager_ = miscManager;
}

ISecurityAgent &SingletonManager::GetSecurityAgent()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (securityAgent_ == nullptr) {
        IAM_LOGE("security agent is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *securityAgent_;
}

void SingletonManager::SetSecurityAgent(std::shared_ptr<ISecurityAgent> securityAgent)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(securityAgent != nullptr);
    if (securityAgent_ != nullptr) {
        IAM_LOGE("security agent is already set");
        return;
    }
    securityAgent_ = securityAgent;
}

void SingletonManager::SetCrossDeviceCommManager(std::shared_ptr<ICrossDeviceCommManager> crossDeviceCommManager)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(crossDeviceCommManager != nullptr);
    if (crossDeviceCommManager_ != nullptr) {
        IAM_LOGE("cross device comm manager is already set");
        return;
    }
    crossDeviceCommManager_ = crossDeviceCommManager;
}

ICrossDeviceCommManager &SingletonManager::GetCrossDeviceCommManager()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (crossDeviceCommManager_ == nullptr) {
        IAM_LOGE("cross device comm manager is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *crossDeviceCommManager_;
}

IRequestManager &SingletonManager::GetRequestManager()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (requestManager_ == nullptr) {
        IAM_LOGE("request manager is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *requestManager_;
}

void SingletonManager::SetRequestManager(std::shared_ptr<IRequestManager> requestManager)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(requestManager != nullptr);
    if (requestManager_ != nullptr) {
        IAM_LOGE("request manager is already set");
        return;
    }
    requestManager_ = requestManager;
}

IRequestFactory &SingletonManager::GetRequestFactory()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (requestFactory_ == nullptr) {
        IAM_LOGE("request factory is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *requestFactory_;
}

void SingletonManager::SetRequestFactory(std::shared_ptr<IRequestFactory> requestFactory)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(requestFactory != nullptr);
    if (requestFactory_ != nullptr) {
        IAM_LOGE("request factory is already set");
        return;
    }
    requestFactory_ = requestFactory;
}

IncomingMessageHandlerRegistry &SingletonManager::GetIncomingMessageHandlerRegistry()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (incomingMessageHandlerRegistry_ == nullptr) {
        IAM_LOGE("incoming message handler registry is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *incomingMessageHandlerRegistry_;
}

void SingletonManager::SetIncomingMessageHandlerRegistry(std::shared_ptr<IncomingMessageHandlerRegistry> registry)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(registry != nullptr);
    if (incomingMessageHandlerRegistry_ != nullptr) {
        IAM_LOGE("incoming message handler registry is already set");
        return;
    }
    incomingMessageHandlerRegistry_ = registry;
}

IExecutorFactory &SingletonManager::GetExecutorFactory()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (executorFactory_ == nullptr) {
        IAM_LOGE("executor factory is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *executorFactory_;
}

void SingletonManager::SetExecutorFactory(std::shared_ptr<IExecutorFactory> executorFactory)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(executorFactory != nullptr);
    if (executorFactory_ != nullptr) {
        IAM_LOGE("executor factory is already set");
        return;
    }
    executorFactory_ = executorFactory;
}

IEventBus &SingletonManager::GetEventBus()
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    if (eventBus_ == nullptr) {
        IAM_LOGE("event bus is not initialized");
        AbortIfSingletonUninitialized();
    }
    return *eventBus_;
}

void SingletonManager::SetEventBus(std::shared_ptr<IEventBus> eventBus)
{
    CHECK_RUNNING_ON_RESIDENT_THREAD();
    ENSURE_OR_RETURN(eventBus != nullptr);
    if (eventBus_ != nullptr) {
        IAM_LOGE("event bus is already set");
        return;
    }
    eventBus_ = eventBus;
}

void SingletonManager::AbortIfSingletonUninitialized()
{
    IAM_LOGE("singleton is not initialized, abort");
    std::abort();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
