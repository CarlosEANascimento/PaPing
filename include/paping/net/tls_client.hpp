#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <functional>
#include <chrono>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <paping/net/tls_session.hpp>

namespace paping::net {
    class TlsClient {
    public:
        using ConnectedHandler = std::function<void(const PeerInfo&)>;
        using DataReceivedHandler = std::function<void(const std::vector<std::uint8_t>&)>;
        using HandshakeFailedHandler = std::function<void(const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&)>;
        using InterruptedHandler = std::function<void(const boost::system::error_code&, const std::string&)>;
        using DisconnectedHandler = std::function<void()>;

        TlsClient(boost::asio::io_context& io_ctx, boost::asio::ssl::context& ssl_ctx);
        ~TlsClient();

        void async_connect(const std::string& host, std::uint16_t port, std::chrono::milliseconds timeout = std::chrono::milliseconds(5000));
        void disconnect();

        void send(const void* data, std::size_t size);
        void send(const std::string& message);

        [[nodiscard]] bool is_connected() const { return is_connected_; }
        [[nodiscard]] bool was_last_session_resumed() const noexcept { return last_session_resumed_; }
        [[nodiscard]] bool has_cached_session() const noexcept;
        void clear_cached_session() noexcept;
        void on_new_tls_session_ticket(SSL_SESSION* tls_session) noexcept;
        [[nodiscard]] std::shared_ptr<TlsSession> session() const { return session_; }

        void set_on_connected(ConnectedHandler cb) { on_connected_ = std::move(cb); }
        void set_on_data_received(DataReceivedHandler cb) { on_data_received_ = std::move(cb); }
        void set_on_handshake_failed(HandshakeFailedHandler cb) { on_handshake_failed_ = std::move(cb); }
        void set_on_interrupted(InterruptedHandler cb) { on_interrupted_ = std::move(cb); }
        void set_on_disconnected(DisconnectedHandler cb) { on_disconnected_ = std::move(cb); }

    private:
        boost::asio::io_context& io_ctx_;
        boost::asio::ssl::context& ssl_ctx_;
        boost::asio::ip::tcp::resolver resolver_;

        boost::asio::steady_timer connect_timer_;
        std::unique_ptr<boost::asio::ip::tcp::socket> connecting_socket_;

        std::shared_ptr<TlsSession> session_;
        mutable std::mutex session_cache_mtx_;
        SSL_SESSION* cached_session_{nullptr}; // [US-20] Sessao TLS 1.3 salva para resumption sem re-negociacao completa
        std::string last_endpoint_key_;
        bool last_session_resumed_{false};
        bool is_connected_{false};

        ConnectedHandler on_connected_;
        DataReceivedHandler on_data_received_;
        HandshakeFailedHandler on_handshake_failed_;
        InterruptedHandler on_interrupted_;
        DisconnectedHandler on_disconnected_;
    };
} // namespace paping::net
