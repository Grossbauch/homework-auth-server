#include "auth.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace
{

template<class Action>
void expect_error(Action action)
{
    try
    {
        action();
    }
    catch (const std::runtime_error&)
    {
        return;
    }
    throw std::logic_error("expected operation to fail");
}

void test_sessions()
{
    auth::core::AuthStore store{"root", "secret"};
    expect_error([&] { store.Login("root", "wrong"); });
    expect_error([&] { store.Login("missing", "secret"); });
    const auto first = store.Login("root", "secret");
    const auto second = store.Login("root", "secret");
    store.Logout(first);
    expect_error([&] { store.Logout(first); });
    expect_error([&] { store.AddUser(first, "user", "password"); });
    store.AddUser(second, "user", "password");
    expect_error([&] { store.AddUser(second, "user", "changed"); });
    expect_error([&] { store.DeleteUser(second, "root"); });
    expect_error([&] { store.DeleteUser(second, "missing"); });
    const auto user = store.Login("user", "password");
    expect_error([&] { store.AddUser(user, "other", "pw"); });
    expect_error([&] { store.DeleteUser(user, "user"); });
    store.Logout(user);
}

void test_user_deletion()
{
    auth::core::AuthStore store{"admin", "secret"};
    const auto admin = store.Login("admin", "secret");
    store.AddUser(admin, "target", "old");
    const auto first = store.Login("target", "old");
    const auto second = store.Login("target", "old");
    for (int i = 0; i < 128; ++i)
    {
        store.AddUser(admin, std::to_string(i), "pw");
    }
    const auto other = store.Login("0", "pw");
    store.DeleteUser(admin, "target");
    expect_error([&] { store.Login("target", "old"); });
    store.AddUser(admin, "target", "new");
    expect_error([&] { store.Logout(first); });
    expect_error([&] { store.Logout(second); });
    expect_error([&] { store.Login("target", "old"); });
    store.Logout(store.Login("target", "new"));
    store.Logout(other);
}

} // namespace

int main()
{
    try
    {
        test_sessions();
        test_user_deletion();
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
