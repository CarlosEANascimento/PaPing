#pragma once

#include <memory>
#include <vector>
#include <functional>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <paping/net/tls_session.hpp>

namespace paping::net {
    class TlsServer {
    public:
        using PeerConnectedHandler = std::function<void(std::shared_ptr<TlsSession>, const PeerInfo&)>;
        using DataReceivedHandler = std::function<void(std::shared_ptr<TlsSession>, const std::vector<std::uint8_t>&)>;
        using HandshakeFailedHandler = std::function<void(const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&)>;
        using PeerInterruptedHandler = std::function<void(std::shared_ptr<TlsSession>, const boost::system::error_code&, const std::string&)>;
        using PeerDisconnectedHandler = std::function<void(std::shared_ptr<TlsSession>)>;

        TlsServer(boost::asio::io_context& io_ctx, boost::asio::ssl::context& ssl_ctx, std::uint16_t port);
        ~TlsServer();

        void start();
        void stop();

        [[nodiscard]] std::uint16_t local_port() const;
        [[nodiscard]] bool is_listening() const { return is_running_; }

        void set_on_peer_connected(PeerConnectedHandler cb) { on_peer_connected_ = std::move(cb); }
        void set_on_data_received(DataReceivedHandler cb) { on_data_received_ = std::move(cb); }
        void set_on_handshake_failed(HandshakeFailedHandler cb) { on_handshake_failed_ = std::move(cb); }
        void set_on_peer_interrupted(PeerInterruptedHandler cb) { on_peer_interrupted_ = std::move(cb); }
        void set_on_peer_disconnected(PeerDisconnectedHandler cb) { on_peer_disconnected_ = std::move(cb); }

    private:
        void do_accept();

        boost::asio::ssl::context& ssl_ctx_;
        boost::asio::ip::tcp::acceptor acceptor_;

        PeerConnectedHandler on_peer_connected_;
        DataReceivedHandler on_data_received_;
        HandshakeFailedHandler on_handshake_failed_;
        PeerInterruptedHandler on_peer_interrupted_;
        PeerDisconnectedHandler on_peer_disconnected_;

        bool is_running_{false};
    };
} // namespace paping::net
