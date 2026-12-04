#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <deque>
#include <functional>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <paping/common/memory_utils.hpp>

namespace paping::net {

    /**
     * @brief [US-15] Tamanho alvo de buffer de socket TCP (SO_SNDBUF e SO_RCVBUF): 4 MB.
     * Otimiza o throughput na rede LAN Gigabit (~100 MB/s+) reduzindo pausas na janela TCP.
     */
    inline constexpr int DEFAULT_SOCKET_BUFFER_SIZE = 4 * 1024 * 1024; // 4 MB

    /**
     * @brief [US-16] Verifica se um error_code representa uma interrupcao abrupta de rede (TCP RST / queda fisica).
     */
    [[nodiscard]] bool is_tcp_rst_or_network_interruption(const boost::system::error_code& ec) noexcept;

    struct PeerInfo {
        std::string ip;
        std::uint16_t port{0};
        std::string common_name;
        std::string tls_version;  // [US-23] Versao do protocolo negociada (ex: "TLSv1.3")
        std::string cipher_suite; // [US-23] Cipher suite negociada (ex: "TLS_AES_256_GCM_SHA384")
        bool session_resumed{false}; // [US-20] true se o handshake usou TLS 1.3 Session Resumption (PSK)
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
        /**
         * @brief [US-16] Callback notificado quando ocorre uma interrupcao abrupta (TCP RST / queda de cabo).
         */
        using InterruptCallback = std::function<void(const boost::system::error_code&, const std::string& context)>;
        using HandshakeFailCallback = std::function<void(const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&)>;
        using DisconnectCallback = std::function<void()>;
        using WriteCompleteCallback = std::function<void(const boost::system::error_code&)>;

        explicit TlsSession(boost::asio::ip::tcp::socket socket, boost::asio::ssl::context& ssl_ctx);
        ~TlsSession();

        SocketType::lowest_layer_type& lowest_layer() {
            return stream_.lowest_layer();
        }

        const SocketType::lowest_layer_type& lowest_layer() const {
            return stream_.lowest_layer();
        }

        /**
         * @brief [US-15] Configura SO_SNDBUF e SO_RCVBUF no socket TCP com fallback progressivo
         * para o maior tamanho suportado pelo kernel do sistema operacional.
         */
        void configure_socket_buffers(
            int sndbuf_bytes = DEFAULT_SOCKET_BUFFER_SIZE,
            int rcvbuf_bytes = DEFAULT_SOCKET_BUFFER_SIZE
        ) noexcept;

        /**
         * @brief [US-15] Retorna o tamanho efetivo atual de SO_SNDBUF configurado no socket.
         */
        [[nodiscard]] int socket_send_buffer_size() const noexcept;

        /**
         * @brief [US-15] Retorna o tamanho efetivo atual de SO_RCVBUF configurado no socket.
         */
        [[nodiscard]] int socket_receive_buffer_size() const noexcept;

        /**
         * @brief [US-13] Retorna o nome do cipher suite TLS 1.3 negociado (ex: TLS_CHACHA20_POLY1305_SHA256).
         */
        [[nodiscard]] std::string negotiated_cipher() const;

        /**
         * @brief [US-20] Indica se SO_KEEPALIVE TCP esta ativo no socket desta sessao.
         */
        [[nodiscard]] bool is_keepalive_enabled() const noexcept;

        /**
         * @brief [US-20] Indica se esta sessao TLS 1.3 foi retomada via PSK/Session Ticket (zero re-negociacao completa).
         */
        [[nodiscard]] bool was_session_resumed() const noexcept;

        /**
         * @brief [US-20] Aplica uma sessao TLS previa (SSL_SESSION*) antes do handshake cliente para resumption.
         */
        bool apply_resumable_session(SSL_SESSION* tls_session) noexcept;

        /**
         * @brief [US-20] Exporta (com incremento de refcount via SSL_get1_session) a sessao TLS atual para reuso futuro.
         */
        [[nodiscard]] SSL_SESSION* export_resumable_session() const noexcept;

        /**
         * @brief [US-20] Acesso controlado ao SSL* nativo (ex: associacao de ex_data para NewSessionTicket).
         */
        [[nodiscard]] SSL* native_ssl_handle() noexcept { return stream_.native_handle(); }

        void set_on_connected(ConnectedCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_connected_ = std::move(cb);
        }
        void set_on_data(DataCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_data_ = std::move(cb);
        }
        void set_on_control_data(ControlDataCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_control_data_ = std::move(cb);
        }
        void set_on_interrupted(InterruptCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_interrupted_ = std::move(cb);
        }
        void set_on_control_interrupted(InterruptCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_control_interrupted_ = std::move(cb);
        }
        void set_on_handshake_failed(HandshakeFailCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_handshake_failed_ = std::move(cb);
        }
        void set_on_disconnected(DisconnectCallback cb) {
            std::lock_guard<std::mutex> lk(callbacks_mtx_);
            on_disconnected_ = std::move(cb);
        }

        void start_server_handshake();
        void start_client_handshake();

        void send(const void* data, std::size_t size);
        void send(const std::string& message);
        void send_with_callback(const void* data, std::size_t size, WriteCompleteCallback on_complete);
        void send_and_close(const void* data, std::size_t size);
        void send_and_close(const std::string& message);
        void close();

        [[nodiscard]] bool is_closed() const { return is_closed_; }
        [[nodiscard]] bool was_interrupted_by_rst() const { return interrupted_by_rst_; }
        [[nodiscard]] const boost::system::error_code& last_error() const { return last_error_; }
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

        mutable std::mutex callbacks_mtx_;
        ConnectedCallback on_connected_;
        DataCallback on_data_;
        ControlDataCallback on_control_data_;
        InterruptCallback on_interrupted_;
        InterruptCallback on_control_interrupted_;
        HandshakeFailCallback on_handshake_failed_;
        DisconnectCallback on_disconnected_;

        bool is_closed_{false};
        bool interrupted_by_rst_{false};
        boost::system::error_code last_error_;
        static constexpr std::uint32_t MAX_PAYLOAD_SIZE = 16 * 1024 * 1024; // 16 MB max por frame
    };
} // namespace paping::net
