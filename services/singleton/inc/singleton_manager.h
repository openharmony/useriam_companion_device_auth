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

#ifndef COMPANION_DEVICE_AUTH_SINGLETON_MANAGER_H
#define COMPANION_DEVICE_AUTH_SINGLETON_MANAGER_H

#include <memory>

#include "nocopyable.h"

#include "companion_manager.h"
#include "cross_device_comm_manager.h"
#include "event_bus/event_bus.h"
#include "fwk_comm/executor_factory.h"
#include "host_binding_manager.h"
#include "incoming_message_handler_registry.h"
#include "misc_manager.h"
#include "request_factory.h"
#include "request_manager.h"
#include "security_agent.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

class SingletonManager : public NoCopyable {
public:
    static SingletonManager &GetInstance();

private:
    SingletonManager() = default;
    ~SingletonManager() = default;

public:
    ICompanionManager &GetCompanionManager();
    void SetCompanionManager(std::shared_ptr<ICompanionManager> companionManager);

    IHostBindingManager &GetHostBindingManager();
    void SetHostBindingManager(std::shared_ptr<IHostBindingManager> hostBindingManager);

    IMiscManager &GetMiscManager();
    void SetMiscManager(std::shared_ptr<IMiscManager> miscManager);

    ISecurityAgent &GetSecurityAgent();
    void SetSecurityAgent(std::shared_ptr<ISecurityAgent> securityAgent);

    ICrossDeviceCommManager &GetCrossDeviceCommManager();
    void SetCrossDeviceCommManager(std::shared_ptr<ICrossDeviceCommManager> crossDeviceCommManager);

    IRequestManager &GetRequestManager();
    void SetRequestManager(std::shared_ptr<IRequestManager> requestManager);
    IRequestFactory &GetRequestFactory();
    void SetRequestFactory(std::shared_ptr<IRequestFactory> requestFactory);

    IncomingMessageHandlerRegistry &GetIncomingMessageHandlerRegistry();
    void SetIncomingMessageHandlerRegistry(std::shared_ptr<IncomingMessageHandlerRegistry> registry);

    IExecutorFactory &GetExecutorFactory();
    void SetExecutorFactory(std::shared_ptr<IExecutorFactory> executorFactory);

    IEventBus &GetEventBus();
    void SetEventBus(std::shared_ptr<IEventBus> eventBus);

#ifdef ENABLE_TEST
    void Reset();
#endif

private:
    void AbortIfSingletonUninitialized();

    std::shared_ptr<ICompanionManager> companionManager_;
    std::shared_ptr<IHostBindingManager> hostBindingManager_;
    std::shared_ptr<IMiscManager> miscManager_;
    std::shared_ptr<ISecurityAgent> securityAgent_;
    std::shared_ptr<ICrossDeviceCommManager> crossDeviceCommManager_;
    std::shared_ptr<IRequestManager> requestManager_;
    std::shared_ptr<IRequestFactory> requestFactory_;
    std::shared_ptr<IncomingMessageHandlerRegistry> incomingMessageHandlerRegistry_;
    std::shared_ptr<IExecutorFactory> executorFactory_;
    std::shared_ptr<IEventBus> eventBus_;
};

inline ICompanionManager &GetCompanionManager()
{
    return SingletonManager::GetInstance().GetCompanionManager();
}

inline IHostBindingManager &GetHostBindingManager()
{
    return SingletonManager::GetInstance().GetHostBindingManager();
}

inline IMiscManager &GetMiscManager()
{
    return SingletonManager::GetInstance().GetMiscManager();
}

inline ISecurityAgent &GetSecurityAgent()
{
    return SingletonManager::GetInstance().GetSecurityAgent();
}

inline ICrossDeviceCommManager &GetCrossDeviceCommManager()
{
    return SingletonManager::GetInstance().GetCrossDeviceCommManager();
}

inline IRequestManager &GetRequestManager()
{
    return SingletonManager::GetInstance().GetRequestManager();
}

inline IRequestFactory &GetRequestFactory()
{
    return SingletonManager::GetInstance().GetRequestFactory();
}

inline IncomingMessageHandlerRegistry &GetIncomingMessageHandlerRegistry()
{
    return SingletonManager::GetInstance().GetIncomingMessageHandlerRegistry();
}

inline IExecutorFactory &GetExecutorFactory()
{
    return SingletonManager::GetInstance().GetExecutorFactory();
}

inline IEventBus &GetEventBus()
{
    return SingletonManager::GetInstance().GetEventBus();
}

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_SINGLETON_MANAGER_H
