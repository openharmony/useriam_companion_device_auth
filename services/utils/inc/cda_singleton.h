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

#ifndef COMPANION_DEVICE_AUTH_CDA_SINGLETON_H
#define COMPANION_DEVICE_AUTH_CDA_SINGLETON_H

#include "nocopyable.h"

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {

/**
 * @brief Meyers singleton helper: lazy, thread-safe (C++11 magic statics).
 *
 * T must be default-constructible. T need not declare its own GetInstance;
 * the inherited static is the access point. Pair with
 * DECLARE_CDA_SINGLETON(T); to enforce the single instance.
 */
template <typename T>
class CdaSingleton : public NoCopyable {
public:
    static T &GetInstance()
    {
        static T instance;
        return instance;
    }
};

/**
 * @brief Declares MyClass as a CdaSingleton instance.
 *
 * Makes ctor/dtor private and grants CdaSingleton<MyClass> access. Place at
 * the top of the class body, followed by `public:`; the call site supplies
 * the trailing semicolon. Define the dtor in exactly one .cpp of the flavor
 * being built (production or test/fake).
 */
#define DECLARE_CDA_SINGLETON(MyClass)  \
private:                                \
    friend class CdaSingleton<MyClass>; \
    MyClass();                          \
    ~MyClass();                         \
    MyClass(const MyClass &) = delete;  \
    MyClass &operator=(const MyClass &) = delete

} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS

#endif // COMPANION_DEVICE_AUTH_CDA_SINGLETON_H
