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
        std::string tls_version;  // [US-23] Versao do protocolo negociada (ex: "TLSv1.3")
        std::string cipher_suite; // [US-23] Cipher suite negociada (ex: "TLS_AES_256_GCM_SHA384")
    };

    class TlsSession : public std::enable_shared_from_this<TlsSession> {
    public:
        using SocketType = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;
        using ConnectedCallback = std::function<void(const PeerInfo&)>;
        using DataCallback = std::function<void(const std::vector<std::uint8_t>&)>;
        /**
         * @brief Callback interno de controle de protocolo (ex: ACK/NACK de chunks na US-14).
         * Se retornar true, o frame foi consumido pelo controlador de transferencia e nao precisa
         * ser repassado ao callback geral de dados (on_data_).
         */
        using ControlDataCallback = std::function<bool(const std::vector<std::uint8_t>&)>;
        using HandshakeFailCallback = std::function<void(const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&)>;
        using DisconnectCallback = std::function<void()>;
        using WriteCompleteCallback = std::function<void(const boost::system::error_code&)>;

        explicit TlsSession(boost::asio::ip::tcp::socket socket, boost::asio::ssl::context& ssl_ctx);
        ~TlsSession();

        SocketType::lowest_layer_type& lowest_layer() {
            return stream_.lowest_layer();
        }

        void set_on_connected(ConnectedCallback cb) { on_connected_ = std::move(cb); }
        void set_on_data(DataCallback cb) { on_data_ = std::move(cb); }
        void set_on_control_data(ControlDataCallback cb) { on_control_data_ = std::move(cb); }
        void set_on_handshake_failed(HandshakeFailCallback cb) { on_handshake_failed_ = std::move(cb); }
        void set_on_disconnected(DisconnectCallback cb) { on_disconnected_ = std::move(cb); }

        void start_server_handshake();
        void start_client_handshake();

        void send(const void* data, std::size_t size);
        void send(const std::string& message);
        void send_with_callback(const void* data, std::size_t size, WriteCompleteCallback on_complete);
        void send_and_close(const void* data, std::size_t size);
        void send_and_close(const std::string& message);
        void close();

        [[nodiscard]] bool is_closed() const { return is_closed_; }
        [[nodiscard]] const PeerInfo& peer_info() const { return peer_info_; }

    private:
        void enqueue_packet(const void* data, std::size_t size, bool close_after, WriteCompleteCallback on_complete);
        void do_read_header();
        void do_read_body(std::uint32_t body_length);
        void do_write();
        void extract_peer_info();
        /**
         * @brief [US-23] Auditoria pos-handshake: confirma que a sessao negociou exatamente TLS 1.3.
         * Defesa em profundidade alem da configuracao do contexto (TlsContextFactory).
         */
        [[nodiscard]] bool is_negotiated_tls13() const;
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
            bool close_after{false};
            WriteCompleteCallback on_complete{};
        };

        std::deque<OutgoingPacket> write_queue_;

        ConnectedCallback on_connected_;
        DataCallback on_data_;
        ControlDataCallback on_control_data_;
        HandshakeFailCallback on_handshake_failed_;
        DisconnectCallback on_disconnected_;

        bool is_closed_{false};
        static constexpr std::uint32_t MAX_PAYLOAD_SIZE = 16 * 1024 * 1024; // 16 MB max por frame
    };
}