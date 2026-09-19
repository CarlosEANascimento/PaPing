#pragma once

#include <memory>
#include <string>
#include <vector>
#include <deque>
#include <functional>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <paping/common/memory_utils.hpp>

namespace paping::net {
    struct PeerInfo {
        std::string ip;
        std::uint16_t port{0};
        std::string common_name;
    };

    class TlsSession : public std::enable_shared_from_this<TlsSession> {
    public:
        using SocketType = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;
        using ConnectedCallback = std::function<void(const PeerInfo&)>;
        using DataCallback = std::function<void(const std::vector<std::uint8_t>&)>;
        using HandshakeFailCallback = std::function<void(const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&)>;
        using DisconnectCallback = std::function<void()>;

        explicit TlsSession(boost::asio::ip::tcp::socket socket, boost::asio::ssl::context& ssl_ctx);
        ~TlsSession();

        SocketType::lowest_layer_type& lowest_layer() {
            return stream_.lowest_layer();
        }

        void set_on_connected(ConnectedCallback cb) { on_connected_ = std::move(cb); }
        void set_on_data(DataCallback cb) { on_data_ = std::move(cb); }
        void set_on_handshake_failed(HandshakeFailCallback cb) { on_handshake_failed_ = std::move(cb); }
        void set_on_disconnected(DisconnectCallback cb) { on_disconnected_ = std::move(cb); }

        void start_server_handshake();
        void start_client_handshake();

        void send(const void* data, std::size_t size);
        void send(const std::string& message);
        void close();

        [[nodiscard]] const PeerInfo& peer_info() const { return peer_info_; }

    private:
        void do_read_header();
        void do_read_body(std::uint32_t body_length);
        void do_write();
        void extract_peer_info();
        void handle_error(const boost::system::error_code& ec, const char* context);

        SocketType stream_;
        boost::asio::ip::tcp::endpoint remote_endpoint_;
        PeerInfo peer_info_;

        // Framing: 4 bytes em Network Byte Order
        std::uint32_t incoming_header_{0};
        std::vector<std::uint8_t> read_buffer_;

        // Fila de escrita para concorrencia segura
        struct OutgoingPacket {
            std::vector<std::uint8_t> buffer;
        };

        std::deque<OutgoingPacket> write_queue_;

        ConnectedCallback on_connected_;
        DataCallback on_data_;
        HandshakeFailCallback on_handshake_failed_;
        DisconnectCallback on_disconnected_;

        bool is_closed_{false};
        static constexpr std::uint32_t MAX_PAYLOAD_SIZE = 16 * 1024 * 1024; // 16 MB max    
    };
}