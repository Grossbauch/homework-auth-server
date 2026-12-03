#pragma once

#include <cstdint>
#include <random>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace auth
{
namespace core
{

class AuthStore
{
public:
    using SessionId = std::uint64_t;

    AuthStore(std::string_view adminUsername, std::string_view adminPassword);
    SessionId Login(std::string_view username, std::string_view password);
    void Logout(SessionId sessionId);
    void AddUser(SessionId sessionId, std::string_view username,
        std::string_view password);
    void DeleteUser(SessionId sessionId, std::string_view username);

private:
    struct User
    {
        User(std::string_view password, bool isAdmin);
        std::string password;
        bool isAdmin;
        std::unordered_set<SessionId> sessions;
    };

    void RequireAdmin(SessionId sessionId) const;

    std::unordered_map<std::string, User> users_;
    std::unordered_map<SessionId, User*> sessions_;
    std::random_device random_;
};

} // namespace core
} // namespace auth
