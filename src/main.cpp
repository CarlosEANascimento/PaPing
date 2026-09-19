#include <iostream>
#include <string>
#include <vector>
#include <csignal>
#include <paping/net/tls_context_factory.hpp>
#include <paping/net/tls_server.hpp>
#include <paping/net/tls_client.hpp>

int main(int argc, char* argv[]) {
    std::cout << "========================================" << std::endl;
    std::cout << "   PaPing v0.1.0 - Comunicacao mTLS LAN " << std::endl;
    std::cout << "========================================" << std::endl;

    if (argc < 2) {
        std::cout << "Uso:" << std::endl;
        std::cout << "  paping --server [porta]        Inicia o servidor mTLS (padrao: 8443)" << std::endl;
        std::cout << "  paping --client <host> [porta] Inicia o cliente mTLS (padrao: 8443)" << std::endl;
        std::cout << "  paping --help                  Exibe esta ajuda" << std::endl;
        std::cout << std::endl;
        std::cout << "Exemplos com make:" << std::endl;
        std::cout << "  make run ARGS=\"--server 8443\"" << std::endl;
        std::cout << "  make run ARGS=\"--client 127.0.0.1 8443\"" << std::endl;
        return 0;
    }

    std::string mode = argv[1];
    if (mode == "--help" || mode == "-h") {
        std::cout << "Uso:" << std::endl;
        std::cout << "  paping --server [porta]        Inicia o servidor mTLS (padrao: 8443)" << std::endl;
        std::cout << "  paping --client <host> [porta] Inicia o cliente mTLS (padrao: 8443)" << std::endl;
        return 0;
    }

    // Localiza os certificados de teste
    namespace fs = std::filesystem;
    fs::path certs_dir = "tests/fixtures/certs";
    if (!fs::exists(certs_dir / "ca.crt")) {
        fs::path base = fs::current_path();
        while (!fs::exists(base / "tests" / "fixtures" / "certs") && base.has_parent_path() && base != base.parent_path()) {
            base = base.parent_path();
        }
        certs_dir = base / "tests" / "fixtures" / "certs";
    }

    if (!fs::exists(certs_dir / "ca.crt")) {
        std::cerr << "[AVISO] Certificados nao encontrados em " << certs_dir
                  << ". Execute 'python3 scripts/generate_test_certs.py' primeiro." << std::endl;
        return 1;
    }

    try {
        boost::asio::io_context io_ctx;

        if (mode == "--server") {
            std::uint16_t port = 8443;
            if (argc >= 3) {
                port = static_cast<std::uint16_t>(std::stoi(argv[2]));
            }

            paping::net::TlsConfig server_cfg{
                certs_dir / "ca.crt",
                certs_dir / "server.crt",
                certs_dir / "server.key",
                std::nullopt
            };

            auto ssl_ctx = paping::net::TlsContextFactory::create_server_context(server_cfg);
            paping::net::TlsServer server(io_ctx, ssl_ctx, port);

            server.set_on_peer_connected([](std::shared_ptr<paping::net::TlsSession>, const paping::net::PeerInfo& peer) {
                std::cout << "[+] Peer conectado: " << peer.ip << ":" << peer.port
                          << " (CN: " << peer.common_name << ")" << std::endl;
            });

            server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
                std::string msg(data.begin(), data.end());
                std::cout << "[<- Recebido] " << msg << std::endl;
                session->send("PONG: " + msg);
            });

            server.set_on_handshake_failed([](const boost::system::error_code& ec, const boost::asio::ip::tcp::endpoint& ep) {
                std::cerr << "[-] Handshake rejeitado de " << ep << ": " << ec.message() << std::endl;
            });

            server.start();
            std::cout << "[*] Servidor mTLS ativo e escutando na porta " << server.local_port() << "..." << std::endl;
            std::cout << "[*] Pressione Ctrl+C para encerrar." << std::endl;

            boost::asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
            signals.async_wait([&server, &io_ctx](const boost::system::error_code&, int) {
                std::cout << "\n[*] Encerrando servidor..." << std::endl;
                server.stop();
                io_ctx.stop();
            });

            io_ctx.run();
        } else if (mode == "--client") {
            if (argc < 3) {
                std::cerr << "[ERRO] Host de destino obrigatorio. Exemplo: paping --client 127.0.0.1 8443" << std::endl;
                return 1;
            }
            std::string host = argv[2];
            std::uint16_t port = 8443;
            if (argc >= 4) {
                port = static_cast<std::uint16_t>(std::stoi(argv[3]));
            }

            paping::net::TlsConfig client_cfg{
                certs_dir / "ca.crt",
                certs_dir / "client.crt",
                certs_dir / "client.key",
                std::nullopt
            };

            auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
            paping::net::TlsClient client(io_ctx, ssl_ctx);

            client.set_on_connected([&client](const paping::net::PeerInfo& peer) {
                std::cout << "[+] Conectado com sucesso via mTLS ao servidor (CN: " << peer.common_name << ")" << std::endl;
                std::cout << "[-> Enviando] PING" << std::endl;
                client.send("PING");
            });

            client.set_on_data_received([&io_ctx](const std::vector<std::uint8_t>& data) {
                std::cout << "[<- Resposta recebida] " << std::string(data.begin(), data.end()) << std::endl;
                io_ctx.stop();
            });

            client.set_on_handshake_failed([&io_ctx](const boost::system::error_code& ec, const boost::asio::ip::tcp::endpoint&) {
                std::cerr << "[-] Falha no handshake mTLS: " << ec.message() << std::endl;
                io_ctx.stop();
            });

            std::cout << "[*] Conectando a " << host << ":" << port << "..." << std::endl;
            client.async_connect(host, port);

            io_ctx.run();
        } else {
            std::cerr << "[ERRO] Opcao desconhecida: " << mode << std::endl;
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "[ERRO] Excecao: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}