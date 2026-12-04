#include <paping/net/tls_client.hpp>
#include <iostream>

namespace paping::net {
    namespace {
        int client_ssl_ex_data_index() noexcept {
            static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
            return idx;
        }

        int on_client_new_session_cb(SSL* ssl, SSL_SESSION* new_sess) noexcept {
            if (ssl == nullptr || new_sess == nullptr) {
                return 0;
            }
            auto* client = static_cast<TlsClient*>(SSL_get_ex_data(ssl, client_ssl_ex_data_index()));
            if (client != nullptr) {
                client->on_new_tls_session_ticket(new_sess);
            }
            return 0; // Mantem o OpenSSL gerenciando sua propria referencia; on_new_tls_session_ticket faz up_ref
        }
    } // namespace

    TlsClient::TlsClient(boost::asio::io_context& io_ctx, boost::asio::ssl::context& ssl_ctx)
        : io_ctx_(io_ctx), ssl_ctx_(ssl_ctx), resolver_(io_ctx), connect_timer_(io_ctx) {
        SSL_CTX_sess_set_new_cb(ssl_ctx_.native_handle(), &on_client_new_session_cb);
    }

    TlsClient::~TlsClient() {
        disconnect();
        clear_cached_session();
    }

    bool TlsClient::has_cached_session() const noexcept {
        std::lock_guard<std::mutex> lk(session_cache_mtx_);
        return cached_session_ != nullptr;
    }

    void TlsClient::on_new_tls_session_ticket(SSL_SESSION* tls_session) noexcept {
        if (tls_session == nullptr || SSL_SESSION_is_resumable(tls_session) != 1) {
            return;
        }
        std::lock_guard<std::mutex> lk(session_cache_mtx_);
        if (cached_session_ != nullptr) {
            // Mantem o primeiro NewSessionTicket valido recebido nesta sessao
            return;
        }
        SSL_SESSION_up_ref(tls_session);
        cached_session_ = tls_session;
    }

    void TlsClient::clear_cached_session() noexcept {
        std::lock_guard<std::mutex> lk(session_cache_mtx_);
        if (cached_session_ != nullptr) {
            SSL_SESSION_free(cached_session_);
            cached_session_ = nullptr;
        }
        last_endpoint_key_.clear();
    }

    void TlsClient::async_connect(const std::string& host, std::uint16_t port, std::chrono::milliseconds timeout) {
        disconnect();

        const std::string endpoint_key = host + ":" + std::to_string(port);
        if (!last_endpoint_key_.empty() && last_endpoint_key_ != endpoint_key) {
            clear_cached_session();
        }
        last_endpoint_key_ = endpoint_key;
        last_session_resumed_ = false;

        connect_timer_.expires_after(timeout);
        connect_timer_.async_wait([this, host, port](const boost::system::error_code& ec) {
            if (!ec) {
                std::cerr << "[mTLS Client] Tempo limite de conexão esgotado para " << host << ":" << port << std::endl;

                boost::system::error_code cancel_ec;
                resolver_.cancel();

                if (connecting_socket_ && connecting_socket_->is_open()) {
                    connecting_socket_->close(cancel_ec);
                }

                if (session_) {
                    session_->close();
                }

                if (on_handshake_failed_) {
                    on_handshake_failed_(
                        boost::asio::error::timed_out,
                        boost::asio::ip::tcp::endpoint()
                    );
                }
            }
         });

        resolver_.async_resolve(
            host,
            std::to_string(port),
            [this, host, port](const boost::system::error_code& ec, boost::asio::ip::tcp::resolver::results_type results) {
                if (ec) {
                    if (ec != boost::asio::error::operation_aborted) {
                        connect_timer_.cancel();
                        std::cerr << "[mTLS Client] Falha ao resolver rota/endpoint " << host << ":" << port << " - " << ec.message() << std::endl;

                        if (on_handshake_failed_) {
                            on_handshake_failed_(ec, boost::asio::ip::tcp::endpoint());
                        }
                    }

                    return;
                }

                connecting_socket_ = std::make_unique<boost::asio::ip::tcp::socket>(io_ctx_);

                boost::asio::async_connect(
                    *connecting_socket_,
                    results,
                    [this](const boost::system::error_code& connect_ec, const boost::asio::ip::tcp::endpoint& ep) {
                        if (connect_ec) {
                            if (connect_ec != boost::asio::error::operation_aborted) {
                                connect_timer_.cancel();
                                std::cerr << "[mTLS Client] Falha ao conectar ao endpoint " << ep << " - " << connect_ec.message() << std::endl;

                                if (on_handshake_failed_) {
                                    on_handshake_failed_(connect_ec, ep);
                                }
                            }

                            connecting_socket_.reset();
                            return;
                        }

                        session_ = std::make_shared<TlsSession>(std::move(*connecting_socket_), ssl_ctx_);
                        connecting_socket_.reset();

                        session_->set_on_connected([this](const PeerInfo& info) {                                                                             
                            connect_timer_.cancel();                                                                                                             
                            is_connected_ = true;
                            last_session_resumed_ = info.session_resumed;

                            if (on_connected_) {                                                                                                                 
                                on_connected_(info);                                                                                                             
                            }                                                                                                                                    
                        });                                                                                                                                      

                        session_->set_on_data([this](const std::vector<std::uint8_t>& data) {
                            if (on_data_received_) {
                                on_data_received_(data);
                            }
                        });                                                                                                                                      

                        session_->set_on_handshake_failed([this](const boost::system::error_code& err, const boost::asio::ip::tcp::endpoint& endpoint) {
                            connect_timer_.cancel();
                            is_connected_ = false;
                            if (on_handshake_failed_) {
                                on_handshake_failed_(err, endpoint);
                            }
                        });

                        session_->set_on_interrupted([this](const boost::system::error_code& err, const std::string& ctx) {
                            connect_timer_.cancel();
                            is_connected_ = false;
                            if (on_interrupted_) {
                                on_interrupted_(err, ctx);
                            }
                        });

                        session_->set_on_disconnected([this]() {                                                                                                 
                            is_connected_ = false;                                                                                                               
                            if (on_disconnected_) {                                                                                                              
                                on_disconnected_();                                                                                                              
                            }                                                                                                                                    
                        });                                                                                                                                      

                        if (SSL* native_ssl = session_->native_ssl_handle()) {
                            SSL_set_ex_data(native_ssl, client_ssl_ex_data_index(), this);
                        }
                        {
                            std::lock_guard<std::mutex> lk(session_cache_mtx_);
                            if (cached_session_ != nullptr) {
                                (void)session_->apply_resumable_session(cached_session_);
                                // Tickets TLS 1.3 sao single-use; libera apos aplicar para receber ticket fresco na nova sessao
                                SSL_SESSION_free(cached_session_);
                                cached_session_ = nullptr;
                            }
                        }

                        session_->start_client_handshake();
                    }
                );
            }
        );
    }

    void TlsClient::disconnect() {
        is_connected_ = false;
        boost::system::error_code ec;

        connect_timer_.cancel();
        resolver_.cancel();

        if (connecting_socket_ && connecting_socket_->is_open()) {
            connecting_socket_->close(ec);
            connecting_socket_.reset();
        }

        if (session_) {
            if (SSL* native_ssl = session_->native_ssl_handle()) {
                SSL_set_ex_data(native_ssl, client_ssl_ex_data_index(), nullptr);
            }
            session_->close();
            session_.reset();
        }
    }

    void TlsClient::send(const void* data, std::size_t size) {
        if (session_ && is_connected_) {
            session_->send(data, size);
        }
    }

    void TlsClient::send(const std::string& message) {
        if (session_ && is_connected_) {
            session_->send(message);
        }
    }
} // namespace paping::net