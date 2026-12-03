#include "auth.hpp"

#include <stdexcept>

namespace auth
{
namespace core
{

AuthStore::User::User(std::string_view password, bool isAdmin)
    : password(password), isAdmin(isAdmin)
{
}

AuthStore::AuthStore(std::string_view adminUsername,
    std::string_view adminPassword)
{
    users_.try_emplace(std::string(adminUsername), adminPassword, true);
}

AuthStore::SessionId AuthStore::Login(std::string_view username,
    std::string_view password)
{
    const auto it = users_.find(std::string(username));
    if (it == users_.end() || it->second.password != password)
    {
        throw std::runtime_error("invalid credentials");
    }

    auto& user = it->second;
    std::uniform_int_distribution<SessionId> generate;
    SessionId id;
    do
    {
        id = generate(random_);
    } while (!sessions_.emplace(id, &user).second);

    try
    {
        user.sessions.insert(id);
    }
    catch (...)
    {
        sessions_.erase(id);
        throw;
    }
    return id;
}

void AuthStore::Logout(SessionId sessionId)
{
    const auto it = sessions_.find(sessionId);
    if (it == sessions_.end())
    {
        throw std::runtime_error("invalid session");
    }
    it->second->sessions.erase(sessionId);
    sessions_.erase(it);
}

void AuthStore::RequireAdmin(SessionId sessionId) const
{
    const auto it = sessions_.find(sessionId);
    if (it == sessions_.end())
    {
        throw std::runtime_error("invalid session");
    }
    if (!it->second->isAdmin)
    {
        throw std::runtime_error("permission denied");
    }
}

void AuthStore::AddUser(SessionId sessionId, std::string_view username,
    std::string_view password)
{
    RequireAdmin(sessionId);
    const auto result =
        users_.try_emplace(std::string(username), password, false);
    if (!result.second)
    {
        throw std::runtime_error("user already exists");
    }
}

void AuthStore::DeleteUser(SessionId sessionId, std::string_view username)
{
    RequireAdmin(sessionId);
    const auto it = users_.find(std::string(username));
    if (it == users_.end())
    {
        throw std::runtime_error("unknown user");
    }
    if (it->second.isAdmin)
    {
        throw std::runtime_error("cannot delete administrator");
    }
    for (const auto id : it->second.sessions)
    {
        sessions_.erase(id);
    }
    users_.erase(it);
}

} // namespace core
} // namespace auth
