#include <paping/net/tls_server.hpp>

#include <iostream>

namespace paping::net {
    TlsServer::TlsServer(boost::asio::io_context& io_ctx, boost::asio::ssl::context& ssl_ctx, std::uint16_t port)
        : ssl_ctx_(ssl_ctx),
        acceptor_(io_ctx, boost::asio::ip::tcp::endpoint(boost::asio::ip::tcp::v4(), port)) {
        boost::system::error_code ec;
        // Permite reutilizacao imediata de porta
        acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
        // [US-15] Configura SO_RCVBUF no acceptor para heranca pelos sockets aceitos (LAN Gigabit)
        acceptor_.set_option(boost::asio::socket_base::receive_buffer_size(DEFAULT_SOCKET_BUFFER_SIZE), ec);
    }

    TlsServer::~TlsServer() {
        stop();
    }

    void TlsServer::start() {
        if (is_running_) return;
        is_running_ = true;
        do_accept();
    }

    void TlsServer::stop() {
        if (!is_running_) return;
        is_running_ = false;

        boost::system::error_code ec;
        acceptor_.close(ec);
    }

    std::uint16_t TlsServer::local_port() const {
        boost::system::error_code ec;
        auto ep = acceptor_.local_endpoint(ec);
        return ec ? 0 : ep.port();
    }

    void TlsServer::do_accept() {
        if (!is_running_) return;

        acceptor_.async_accept(
            [this](const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket) {
                if (!ec) {
                    // Instancia a sessao isolada para a conexao
                    auto session = std::make_shared<TlsSession>(std::move(socket), ssl_ctx_);

                    // Conecta os callbacks do servidor
                    session->set_on_connected([this, session](const PeerInfo& info) {
                        if (on_peer_connected_) {
                            on_peer_connected_(session, info);
                        }
                    });

                    session->set_on_data([this, session](const std::vector<std::uint8_t>& data) {
                        if (on_data_received_) {
                            on_data_received_(session, data);
                        }
                    });

                    session->set_on_handshake_failed([this](const boost::system::error_code& err, const boost::asio::ip::tcp::endpoint& ep) {
                        if (on_handshake_failed_) {
                            on_handshake_failed_(err, ep);
                        }
                    });

                    session->set_on_interrupted([this, session](const boost::system::error_code& err, const std::string& ctx) {
                        if (on_peer_interrupted_) {
                            on_peer_interrupted_(session, err, ctx);
                        }
                    });

                    session->set_on_disconnected([this, session]() {
                        if (on_peer_disconnected_) {
                            on_peer_disconnected_(session);
                        }
                    });

                    // Inicia o handshake assincrono (intrusos falharao de forma isolada na sessao)
                    session->start_server_handshake();
                } else if (ec == boost::asio::error::operation_aborted) {
                    return; // Parada normal
                } else {
                    std::cerr << "[mTLS Server Listener] Erro no accept: " << ec.message() << std::endl;
                }

                // Resiliencia: o listener continua ouvindo independentemente de falhas de intrusos
                if (is_running_) {
                    do_accept();
                }
            }
        );
    }

} // namespace paping::net
