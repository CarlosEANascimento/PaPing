#include <paping/net/tls_session.hpp>

#include <iostream>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <mstcpip.h>
#else
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

namespace paping::net {
    // [US-10] Otimizacao para execucao no Linux/NAS: Keep-alive persistente nativo no kernel
    static void configure_tcp_keepalive_options(boost::asio::ip::tcp::socket::native_handle_type native_sock) {
#if defined(_WIN32)
        struct tcp_keepalive keepalive_opts;
        keepalive_opts.onoff = 1;
        keepalive_opts.keepalivetime = 60000;     // 60s antes do 1o probe
        keepalive_opts.keepaliveinterval = 10000; // 10s entre probes
        DWORD bytes_returned = 0;
        WSAIoctl(
            native_sock,
            SIO_KEEPALIVE_VALS,
            &keepalive_opts,
            sizeof(keepalive_opts),
            nullptr,
            0,
            &bytes_returned,
            nullptr,
            nullptr
        );
#elif defined(__linux__)
        int idle = 60;      // TCP_KEEPIDLE: 60s de inatividade antes do 1o probe
        int interval = 10;  // TCP_KEEPINTVL: 10s entre cada probe
        int count = 5;      // TCP_KEEPCNT: 5 falhas consecutivas antes de derrubar o socket
        setsockopt(native_sock, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
        setsockopt(native_sock, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
        setsockopt(native_sock, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
#endif
    }

    TlsSession::TlsSession(boost::asio::ip::tcp::socket socket, boost::asio::ssl::context& ssl_ctx)
        : stream_(std::move(socket), ssl_ctx) {
        boost::system::error_code ec;
        // Otimizacao: tcp::no_delay para latencia < 100ms
        stream_.lowest_layer().set_option(boost::asio::ip::tcp::no_delay(true), ec);

        // [US-10] Habilita SO_KEEPALIVE via Boost.Asio e ajusta os parametros nativos do SO
        stream_.lowest_layer().set_option(boost::asio::socket_base::keep_alive(true), ec);
        configure_tcp_keepalive_options(stream_.lowest_layer().native_handle());

        remote_endpoint_ = stream_.lowest_layer().remote_endpoint(ec);
    }

    TlsSession::~TlsSession() {
        close();
    }

    void TlsSession::extract_peer_info() {
        peer_info_.ip = remote_endpoint_.address().to_string();
        peer_info_.port = remote_endpoint_.port();

        SSL* ssl = stream_.native_handle();
        if (ssl != nullptr) {
            X509* cert = SSL_get_peer_certificate(ssl);
            if (cert != nullptr) {
                char cn_buf[256] = {0};
                int len = X509_NAME_get_text_by_NID(
                    X509_get_subject_name(cert),
                    NID_commonName,
                    cn_buf,
                    sizeof(cn_buf) - 1
                );
                if (len > 0) {
                    peer_info_.common_name = std::string(cn_buf);
                }
                X509_free(cert);
            }

            // [US-23] Registra a versao do protocolo e a cipher suite efetivamente negociadas
            const char* version = SSL_get_version(ssl);
            peer_info_.tls_version = version ? version : "";
            const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
            const char* cipher_name = cipher ? SSL_CIPHER_get_name(cipher) : nullptr;
            peer_info_.cipher_suite = cipher_name ? cipher_name : "";
        }
    }

    bool TlsSession::is_negotiated_tls13() const {
        // native_handle() nao e const no Boost.Asio; a consulta abaixo e somente leitura
        SSL* ssl = const_cast<SocketType&>(stream_).native_handle();
        return ssl != nullptr && SSL_version(ssl) == TLS1_3_VERSION;
    }

    void TlsSession::start_server_handshake() {
        auto self = shared_from_this();
        stream_.async_handshake(
            boost::asio::ssl::stream_base::server,
            [this, self](const boost::system::error_code& ec) {
                if (!ec && !is_negotiated_tls13()) {
                    // [US-23] Encriptacao TLS 1.3 obrigatoria: qualquer outra versao e derrubada
                    std::cerr << "[mTLS Audit] Sessao rejeitada: protocolo negociado diferente de TLS 1.3 ("
                              << remote_endpoint_.address().to_string() << ")" << std::endl;
                    if (on_handshake_failed_) {
                        on_handshake_failed_(boost::asio::error::no_protocol_option, remote_endpoint_);
                    }
                    close();
                    return;
                }
                if (!ec) {
                    extract_peer_info();
                    if (on_connected_) {
                        on_connected_(peer_info_);
                    }
                    do_read_header();
                } else {
                    std::cerr << "[mTLS Intruder Blocked] Handshake rejeitado de "
                            << remote_endpoint_.address().to_string() << ":"
                            << remote_endpoint_.port() << " - Motivo: "
                            << ec.message() << std::endl;
                    if (on_handshake_failed_) {
                        on_handshake_failed_(ec, remote_endpoint_);
                    }
                    close();
                }
            }
        );
    }

    void TlsSession::start_client_handshake() {
        auto self = shared_from_this();
        stream_.async_handshake(
            boost::asio::ssl::stream_base::client,
            [this, self](const boost::system::error_code& ec) {
                if (!ec && !is_negotiated_tls13()) {
                    // [US-23] Encriptacao TLS 1.3 obrigatoria tambem no lado cliente
                    std::cerr << "[mTLS Audit] Conexao abortada: servidor negociou protocolo diferente de TLS 1.3."
                              << std::endl;
                    if (on_handshake_failed_) {
                        on_handshake_failed_(boost::asio::error::no_protocol_option, remote_endpoint_);
                    }
                    close();
                    return;
                }
                if (!ec) {
                    extract_peer_info();
                    if (on_connected_) {
                        on_connected_(peer_info_);
                    }
                    do_read_header();
                } else {
                    if (on_handshake_failed_) {
                        on_handshake_failed_(ec, remote_endpoint_);
                    }
                    close();
                }
            }
        );
    }

    void TlsSession::do_read_header() {
        if (is_closed_) return;
        auto self = shared_from_this();
        boost::asio::async_read(
            stream_,
            boost::asio::buffer(&incoming_header_, sizeof(incoming_header_)),
            [this, self](const boost::system::error_code& ec, std::size_t /*bytes_transferred*/) {
                if (is_closed_) return;
                if (!ec) {
                    std::uint32_t payload_size = paping::common::network_to_host32(incoming_header_);

                    // Verificacao de integridade / saneamento contra estouro de buffer
                    if (payload_size > MAX_PAYLOAD_SIZE) {
                        std::cerr << "[mTLS Protocol Error] Payload corrompido ou excessivo ("
                                << payload_size << " bytes). Abortando sessao." << std::endl;
                        handle_error(boost::asio::error::message_size, "read_header_sanity");
                        return;
                    }

                    if (payload_size == 0) {
                        // Frame vazio valido
                        if (on_data_) {
                            on_data_(std::vector<std::uint8_t>{});
                        }
                        if (!is_closed_) {
                            do_read_header();
                        }
                    } else {
                        do_read_body(payload_size);
                    }
                } else {
                    handle_error(ec, "read_header");
                }
            }
        );
    }

    void TlsSession::do_read_body(std::uint32_t body_length) {
        if (is_closed_) return;
        auto self = shared_from_this();
        read_buffer_.resize(body_length);

        boost::asio::async_read(
            stream_,
            boost::asio::buffer(read_buffer_.data(), body_length),
            [this, self](const boost::system::error_code& ec, std::size_t /*bytes_transferred*/) {
                if (is_closed_) return;
                if (!ec) {
                    bool consumed = false;
                    if (on_control_data_) {
                        auto control_cb = on_control_data_;
                        consumed = control_cb(read_buffer_);
                    }
                    if (!consumed && on_data_) {
                        on_data_(read_buffer_);
                    }
                    if (!read_buffer_.empty()) {
                        // Higiene de RAM estrita: zera o buffer apos entrega
                        paping::common::secure_memzero(read_buffer_.data(), read_buffer_.size());
                        read_buffer_.clear();
                    }

                    if (!is_closed_) {
                        do_read_header();
                    }
                } else {
                    if (!read_buffer_.empty()) {
                        paping::common::secure_memzero(read_buffer_.data(), read_buffer_.size());
                        read_buffer_.clear();
                    }
                    handle_error(ec, "read_body");
                }
            }
        );
    }

    void TlsSession::enqueue_packet(const void* data, std::size_t size, bool close_after, WriteCompleteCallback on_complete) {
        if (is_closed_) {
            if (on_complete) {
                on_complete(boost::asio::error::operation_aborted);
            }
            return;
        }

        // Constrói o pacote com framing: [Header (4B)][Payload]
        std::uint32_t net_size = paping::common::host_to_network32(static_cast<std::uint32_t>(size));
        OutgoingPacket packet;
        packet.buffer.resize(sizeof(net_size) + size);
        packet.close_after = close_after;
        packet.on_complete = std::move(on_complete);

        std::memcpy(packet.buffer.data(), &net_size, sizeof(net_size));
        if (size > 0 && data != nullptr) {
            std::memcpy(packet.buffer.data() + sizeof(net_size), data, size);
        }

        auto self = shared_from_this();
        boost::asio::post(
            stream_.get_executor(),
            [this, self, pkt = std::move(packet)]() mutable {
                if (is_closed_) {
                    paping::common::secure_memzero(pkt.buffer.data(), pkt.buffer.size());
                    if (pkt.on_complete) {
                        pkt.on_complete(boost::asio::error::operation_aborted);
                    }
                    return;
                }
                bool write_in_progress = !write_queue_.empty();
                write_queue_.push_back(std::move(pkt));
                if (!write_in_progress) {
                    do_write();
                }
            }
        );
    }

    void TlsSession::send(const void* data, std::size_t size) {
        enqueue_packet(data, size, false, {});
    }

    void TlsSession::send(const std::string& message) {
        send(message.data(), message.size());
    }

    void TlsSession::send_with_callback(const void* data, std::size_t size, WriteCompleteCallback on_complete) {
        enqueue_packet(data, size, false, std::move(on_complete));
    }

    void TlsSession::send_and_close(const void* data, std::size_t size) {
        enqueue_packet(data, size, true, {});
    }

    void TlsSession::send_and_close(const std::string& message) {
        send_and_close(message.data(), message.size());
    }

    void TlsSession::do_write() {
        if (is_closed_ || write_queue_.empty()) return;
        auto self = shared_from_this();
        boost::asio::async_write(
            stream_,
            boost::asio::buffer(write_queue_.front().buffer),
            [this, self](const boost::system::error_code& ec, std::size_t /*bytes_transferred*/) {
                if (write_queue_.empty()) {
                    return;
                }
                if (!ec && !is_closed_) {
                    bool should_close = write_queue_.front().close_after;
                    auto completion_cb = std::move(write_queue_.front().on_complete);

                    // Higiene de RAM: zera o conteudo transmitido antes de desalocar
                    paping::common::secure_memzero(
                        write_queue_.front().buffer.data(),
                        write_queue_.front().buffer.size()
                    );
                    write_queue_.pop_front();

                    if (should_close) {
                        if (completion_cb) {
                            completion_cb(ec);
                        }
                        close();
                        return;
                    }

                    if (!is_closed_ && !write_queue_.empty()) {
                        do_write();
                    }

                    if (completion_cb) {
                        completion_cb(ec);
                    }
                } else {
                    auto completion_cb = std::move(write_queue_.front().on_complete);
                    paping::common::secure_memzero(
                        write_queue_.front().buffer.data(),
                        write_queue_.front().buffer.size()
                    );
                    write_queue_.pop_front();
                    handle_error(ec, "write");
                    if (completion_cb) {
                        completion_cb(ec ? ec : boost::asio::error::operation_aborted);
                    }
                }
            }
        );
    }

    void TlsSession::handle_error(const boost::system::error_code& ec, const char* /*context*/) {
        if (ec != boost::asio::error::operation_aborted && !is_closed_) {
            close();
        }
    }

    void TlsSession::close() {
        if (is_closed_) return;
        is_closed_ = true;

        boost::system::error_code ec;
        auto& socket = stream_.lowest_layer();

        socket.cancel(ec);

        if (socket.is_open()) {
            socket.shutdown(
                boost::asio::ip::tcp::socket::shutdown_both, ec
            );

            socket.close(ec);
        }

        // Higiene final de buffers pendentes
        for (auto& pkt : write_queue_) {
            paping::common::secure_memzero(pkt.buffer.data(), pkt.buffer.size());
        }
        write_queue_.clear();

        if (!read_buffer_.empty()) {
            paping::common::secure_memzero(read_buffer_.data(), read_buffer_.size());
            read_buffer_.clear();
        }

        on_control_data_ = nullptr;

        if (on_disconnected_) {
            on_disconnected_();
        }
    }
}