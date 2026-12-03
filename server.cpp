#include <cerrno>
#include <charconv>
#include <cstddef>
#include <exception>
#include <iostream>

#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>

#include "server.hpp"
#include "udp_session.hpp"
#include "udp_socket.hpp"
#include "command.hpp"

namespace auth
{
namespace server
{

namespace
{

std::string_view bytes_to_string(const UdpSession::Bytes& bytes)
{
    std::string_view str{reinterpret_cast<const char*>(bytes.data()),
        bytes.size()};
    str = str.substr(0, str.find_last_not_of(" \t\n\r\f\v") + 1);
    return str;
}

UdpSession::Bytes string_to_bytes(std::string_view str)
{
    UdpSession::Bytes bytes{};
    bytes.reserve(str.size());
    for (const auto c : str)
    {
        const auto byte{static_cast<std::byte>(static_cast<unsigned char>(c))};
        bytes.emplace_back(byte);
    }
    return bytes;
}

core::AuthStore::SessionId parse_session_id(std::string_view text)
{
    core::AuthStore::SessionId id{};
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, id);
    if (result.ec != std::errc{} || result.ptr != end)
    {
        throw std::runtime_error("invalid session");
    }
    return id;
}

std::string process_command(core::AuthStore& auth, std::string_view income)
{
    try
    {
        const Command command{income};
        const auto& args = command.GetArgs();
        if (const auto* login = std::get_if<args::Login>(&args))
        {
            const auto id = auth.Login(login->username, login->password);
            return std::to_string(id) + '\n';
        }
        if (const auto* logout = std::get_if<args::Logout>(&args))
        {
            auth.Logout(parse_session_id(logout->sessionId));
        }
        else if (const auto* add = std::get_if<args::Adduser>(&args))
        {
            auth.AddUser(parse_session_id(add->sessionId), add->username,
                add->password);
        }
        else
        {
            const auto& del = std::get<args::Deluser>(args);
            auth.DeleteUser(parse_session_id(del.sessionId), del.username);
        }
        return "ok\n";
    }
    catch (const std::exception& err)
    {
        return std::string("error: ") + err.what() + '\n';
    }
}

} // namespace

Server::Server(std::string_view adminUsername, std::string_view adminPassword,
    const int port, const std::atomic<bool>& running)
    : running_(running), socket_(port), session_(socket_),
      auth_(adminUsername, adminPassword)
{
    std::cout << "Add administrator user '" << adminUsername << "/***'\n";
    std::cout << "Listening on port " << port << '\n';
}

void Server::Run()
{
    pollfd handlers[1] = {{socket_.Handler(), POLLIN, 0}};

    while (running_.load())
    {
        const int timeoutMs = 100;
        const int pollResult = poll(handlers, 1, timeoutMs);

        if (pollResult < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::runtime_error("failed to poll");
        }
        else if (pollResult == 0)
        {
            continue;
        }
        else if (handlers[0].revents & POLLIN)
        {
            ProcessIncome();
        }
    }
}

void Server::ProcessIncome()
{
    try
    {
        const auto incomeRaw{session_.Receive()};
        const auto income{bytes_to_string(incomeRaw)};
        const auto outcome{process_command(auth_, income)};
        auto outcomeRaw{string_to_bytes(outcome)};
        session_.Reply(outcomeRaw);
    }
    catch (const std::exception& err)
    {
        std::cerr << "Error while processing income: " << err.what() << '\n';
    }
}

} // namespace server
} // namespace auth
