#include <paping/net/tls_client.hpp>

#include <iostream>

namespace paping::net {
    TlsClient::TlsClient(boost::asio::io_context& io_ctx, boost::asio::ssl::context& ssl_ctx)
        : io_ctx_(io_ctx),
        ssl_ctx_(ssl_ctx),
        resolver_(io_ctx) {}

    TlsClient::~TlsClient() {
        disconnect();
    }

    void TlsClient::async_connect(const std::string& host, std::uint16_t port) {
        disconnect();

        resolver_.async_resolve(
            host,
            std::to_string(port),
            [this, host, port](const boost::system::error_code& ec, boost::asio::ip::tcp::resolver::results_type results) {
                if (ec) {
                    std::cerr << "[mTLS Client] Falha ao resolver rota/endpoint " << host << ":" << port
                            << " - " << ec.message() << std::endl;
                    if (on_handshake_failed_) {
                        on_handshake_failed_(ec, boost::asio::ip::tcp::endpoint());
                    }
                    return;
                }

                auto socket = std::make_unique<boost::asio::ip::tcp::socket>(io_ctx_);
                auto* socket_ptr = socket.get();

                boost::asio::async_connect(
                    *socket_ptr,
                    results,
                    [this, sock = std::move(socket)](const boost::system::error_code& connect_ec, const boost::asio::ip::tcp::endpoint& ep) mutable {
                        if (connect_ec) {
                            std::cerr << "[mTLS Client] Falha ao conectar ao endpoint " << ep
                                    << " - " << connect_ec.message() << std::endl;
                            if (on_handshake_failed_) {
                                on_handshake_failed_(connect_ec, ep);
                            }
                            return;
                        }

                        // Cria a sessao com o socket conectado
                        session_ = std::make_shared<TlsSession>(std::move(*sock), ssl_ctx_);

                        session_->set_on_connected([this](const PeerInfo& info) {
                            is_connected_ = true;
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
                            is_connected_ = false;
                            if (on_handshake_failed_) {
                                on_handshake_failed_(err, endpoint);
                            }
                        });

                        session_->set_on_disconnected([this]() {
                            is_connected_ = false;
                            if (on_disconnected_) {
                                on_disconnected_();
                            }
                        });

                        // Inicia o handshake mTLS do cliente
                        session_->start_client_handshake();
                    }
                );
            }
        );
    }

    void TlsClient::disconnect() {
        is_connected_ = false;
        if (session_) {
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