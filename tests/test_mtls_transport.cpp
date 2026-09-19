#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <filesystem>
#include <thread>
#include <future>
#include <chrono>
#include <iostream>

#include <paping/common/memory_utils.hpp>
#include <paping/net/tls_context_factory.hpp>
#include <paping/net/tls_session.hpp>
#include <paping/net/tls_server.hpp>
#include <paping/net/tls_client.hpp>

using namespace std::chrono_literals;

class MtlsTransportTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Localiza a pasta tests/fixtures/certs
        namespace fs = std::filesystem;
        fs::path base = fs::current_path();
        while (!fs::exists(base / "tests" / "fixtures" / "certs") && base.has_parent_path() && base != base.parent_path()) {
            base = base.parent_path();
        }

        certs_dir = base / "tests" / "fixtures" / "certs";
        if (!fs::exists(certs_dir / "ca.crt")) {
            // Tenta encontrar o script generate_test_certs.py na raiz do projeto
            fs::path root = fs::current_path();
            while (!fs::exists(root / "scripts" / "generate_test_certs.py") && root.has_parent_path() && root != root.parent_path()) {
                root = root.parent_path();
            }
            fs::path script = root / "scripts" / "generate_test_certs.py";
            if (fs::exists(script)) {
                std::string cmd = "python3 \"" + script.string() + "\"";
                int sys_ret = std::system(cmd.c_str());
                static_cast<void>(sys_ret);
                if (fs::exists(root / "tests" / "fixtures" / "certs" / "ca.crt")) {
                    certs_dir = root / "tests" / "fixtures" / "certs";
                }
            }
        }

        ASSERT_TRUE(fs::exists(certs_dir / "ca.crt"))
            << "Certificados nao encontrados em: " << certs_dir.string()
            << ". Execute 'python3 scripts/generate_test_certs.py' antes dos testes.";

        ca_cert = certs_dir / "ca.crt";
        server_cert = certs_dir / "server.crt";
        server_key = certs_dir / "server.key";
        client_cert = certs_dir / "client.crt";
        client_key = certs_dir / "client.key";

        rogue_ca_cert = certs_dir / "rogue_ca.crt";
        rogue_cert = certs_dir / "rogue.crt";
        rogue_key = certs_dir / "rogue.key";
    }

    std::filesystem::path certs_dir;
    std::filesystem::path ca_cert;
    std::filesystem::path server_cert;
    std::filesystem::path server_key;
    std::filesystem::path client_cert;
    std::filesystem::path client_key;
    std::filesystem::path rogue_ca_cert;
    std::filesystem::path rogue_cert;
    std::filesystem::path rogue_key;
};

// -----------------------------------------------------------------------------
// Teste Unitario de Higiene de Memoria
// -----------------------------------------------------------------------------
TEST(MemoryHygieneTest, SecureMemzeroAndBufferCleaning) {
    char secret[] = "super_secret_payload";
    std::size_t len = sizeof(secret);

    paping::common::secure_memzero(secret, len);
    for (std::size_t i = 0; i < len; ++i) {
        EXPECT_EQ(secret[i], 0);
    }

    uint32_t val = 0x12345678;
    uint32_t net_val = paping::common::host_to_network32(val);
    EXPECT_EQ(paping::common::network_to_host32(net_val), val);
}

// -----------------------------------------------------------------------------
// KAN-6 Teste 1: Handshake bidirecional bem-sucedido e troca PING -> PONG
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_Handshake_Success) {
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0); // Porta efemera
    server.start();
    std::uint16_t port = server.local_port();
    ASSERT_GT(port, 0);

    std::promise<std::string> server_received;
    std::promise<std::string> client_received;
    auto fut_server = server_received.get_future();
    auto fut_client = client_received.get_future();

    server.set_on_data_received([&server_received](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        std::string msg(data.begin(), data.end());
        server_received.set_value(msg);
        session->send("PONG");
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client](const paping::net::PeerInfo& /*info*/) {
        client.send("PING");
    });
    client.set_on_data_received([&client_received](const std::vector<std::uint8_t>& data) {
        client_received.set_value(std::string(data.begin(), data.end()));
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_server.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_server.get(), "PING");

    ASSERT_EQ(fut_client.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_client.get(), "PONG");

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// KAN-6 Teste 2: Rejeicao de intruso sem certificado
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_Intruder_Rejected_No_Cert) {
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<bool> handshake_failed_fired;
    auto fut_failed = handshake_failed_fired.get_future();

    server.set_on_handshake_failed([&handshake_failed_fired](const boost::system::error_code& /*ec*/, const boost::asio::ip::tcp::endpoint& /*ep*/) {
        try {
            handshake_failed_fired.set_value(true);
        } catch (...) {}
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    // Cliente TCP puro tentando se conectar sem certificado mTLS
    boost::asio::ip::tcp::socket raw_socket(io_ctx);
    boost::system::error_code ec;
    raw_socket.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), port), ec);
    ASSERT_FALSE(ec);

    // Envia dados invalidos
    boost::asio::write(raw_socket, boost::asio::buffer("HELLO INTRUDER"), ec);

    ASSERT_EQ(fut_failed.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(fut_failed.get());
    EXPECT_TRUE(server.is_listening()); // O listener se mantem de pe

    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// KAN-6 Teste 3: Rejeicao de intruso com Rogue CA
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_Intruder_Rejected_Rogue_CA) {
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    // Cliente configurado com a Rogue CA e certificado assinado por ela
    paping::net::TlsConfig rogue_cfg{rogue_ca_cert, rogue_cert, rogue_key, std::nullopt};
    auto rogue_ssl = paping::net::TlsContextFactory::create_client_context(rogue_cfg);

    std::promise<bool> server_rejected;
    auto fut_rejected = server_rejected.get_future();

    server.set_on_handshake_failed([&server_rejected](const boost::system::error_code& /*ec*/, const boost::asio::ip::tcp::endpoint& /*ep*/) {
        try {
            server_rejected.set_value(true);
        } catch (...) {}
    });

    paping::net::TlsClient rogue_client(io_ctx, rogue_ssl);

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    rogue_client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_rejected.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(fut_rejected.get());
    EXPECT_FALSE(rogue_client.is_connected());

    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// KAN-6 Teste 4: Payload corrompido ou lixo binario rejeitado sem crash
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_Corrupted_Payload) {
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<bool> rejection_fired;
    auto fut_rejection = rejection_fired.get_future();

    server.set_on_handshake_failed([&rejection_fired](const boost::system::error_code& /*ec*/, const boost::asio::ip::tcp::endpoint& /*ep*/) {
        try {
            rejection_fired.set_value(true);
        } catch (...) {}
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    // Envio de lixo binario inicial (corrupted payload)
    boost::asio::ip::tcp::socket raw_socket(io_ctx);
    boost::system::error_code ec;
    raw_socket.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), port), ec);
    ASSERT_FALSE(ec);

    const std::vector<std::uint8_t> corrupted_garbage = {
        0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x12, 0x34,
        0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0xAA, 0xBB
    };
    boost::asio::write(raw_socket, boost::asio::buffer(corrupted_garbage), ec);

    ASSERT_EQ(fut_rejection.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(fut_rejection.get());
    EXPECT_TRUE(server.is_listening());

    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// KAN-6 Teste 5: Sobrevivencia do servidor a multiplos intrusos consecutivos
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_Server_Listener_Survivability) {
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    // Envia 5 conexoes de intruso consecutivas
    for (int i = 0; i < 5; ++i) {
        boost::asio::ip::tcp::socket raw_sock(io_ctx);
        boost::system::error_code ec;
        raw_sock.connect(boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), port), ec);
        if (!ec) {
            boost::asio::write(raw_sock, boost::asio::buffer("GARBAGE INTRUDER DATA"), ec);
            raw_sock.close(ec);
        }
        std::this_thread::sleep_for(20ms);
    }

    // Agora, conecta um cliente autenticado legitimo
    std::promise<std::string> legit_received;
    auto fut_legit = legit_received.get_future();

    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& /*data*/) {
        session->send("LEGIT PONG");
    });

    paping::net::TlsClient legit_client(io_ctx, client_ssl);
    legit_client.set_on_connected([&legit_client](const paping::net::PeerInfo& /*info*/) {
        legit_client.send("LEGIT PING");
    });
    legit_client.set_on_data_received([&legit_received](const std::vector<std::uint8_t>& data) {
        legit_received.set_value(std::string(data.begin(), data.end()));
    });

    legit_client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_legit.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_legit.get(), "LEGIT PONG");

    legit_client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}
