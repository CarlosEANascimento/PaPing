#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <filesystem>
#include <thread>
#include <future>
#include <chrono>
#include <iostream>

#include <fstream>
#include <paping/common/memory_utils.hpp>
#include <paping/net/file_transfer.hpp>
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

// -----------------------------------------------------------------------------
// Teste Caminho Feliz: Envio de binario (PDF simulado) via mTLS sem corrupcao
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_FileTransfer_HappyPath_BinaryIntegrity) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_happy_path";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    fs::path src_file = src_dir / "arq.pdf";

    // Cria binario de 200 KB com cabecalho PDF e bytes variados (0x00 a 0xFF)
    std::vector<std::uint8_t> expected_bytes = {'%', 'P', 'D', 'F', '-', '1', '.', '7', '\n', 0xE2, 0xE3, 0xCF, 0xD3, '\n'};
    expected_bytes.reserve(200 * 1024);
    for (std::size_t i = expected_bytes.size(); i < 200 * 1024; ++i) {
        expected_bytes.push_back(static_cast<std::uint8_t>((i * 37 + 13) & 0xFF));
    }

    {
        std::ofstream ofs(src_file, std::ios::binary);
        ASSERT_TRUE(ofs.is_open());
        ofs.write(reinterpret_cast<const char*>(expected_bytes.data()), static_cast<std::streamsize>(expected_bytes.size()));
    }

    // Verifica tambem a funcao de leitura local em modo 'rb'
    std::vector<std::uint8_t> local_read;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(src_file, local_read, read_err)) << read_err;
    ASSERT_EQ(local_read, expected_bytes);

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::promise<fs::path> file_saved_promise;
    auto file_saved_future = file_saved_promise.get_future();

    receiver.set_on_file_completed([&file_saved_promise](const fs::path& saved_path, std::uint64_t /*total_bytes*/) {
        file_saved_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &src_file](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        bool started = paping::net::async_send_file(client.session(), src_file, err, {}, 32 * 1024);
        EXPECT_TRUE(started) << err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(file_saved_future.wait_for(5s), std::future_status::ready);
    fs::path recreated_path = file_saved_future.get();
    EXPECT_EQ(recreated_path, dst_dir / "arq.pdf");
    ASSERT_TRUE(fs::exists(recreated_path));

    // Compara byte a byte para provar ausencia de corrupcao
    std::vector<std::uint8_t> recreated_bytes;
    ASSERT_TRUE(paping::net::read_binary_file(recreated_path, recreated_bytes, read_err)) << read_err;
    EXPECT_EQ(recreated_bytes.size(), expected_bytes.size());
    EXPECT_EQ(recreated_bytes, expected_bytes);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// Teste Caminho Triste 1: Destino sem espaco na checagem previa ("Disco Cheio")
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_FileTransfer_SadPath_DiskFull_PreCheck) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_sad_precheck";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    fs::path src_file = src_dir / "relatorio_pesado.pdf";
    std::vector<std::uint8_t> payload(50 * 1024, 0xAB); // 50 KB
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver server_receiver(dst_dir);
    // Simula disco com apenas 10 KB livres (insuficiente para 50 KB)
    server_receiver.set_space_query_fn([](const fs::path&) -> std::uint64_t {
        return 10 * 1024;
    });

    std::promise<std::string> server_error_promise;
    auto server_error_future = server_error_promise.get_future();
    std::atomic<bool> server_err_set{false};

    server_receiver.set_on_file_error([&server_error_promise, &server_err_set](const std::string& msg) {
        if (!server_err_set.exchange(true)) {
            server_error_promise.set_value(msg);
        }
    });

    server.set_on_data_received([&server_receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        server_receiver.handle_frame(session, data);
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    paping::net::FileReceiver client_receiver(dst_dir);

    std::promise<std::string> client_error_promise;
    auto client_error_future = client_error_promise.get_future();
    std::atomic<bool> client_err_set{false};

    client_receiver.set_on_file_error([&client_error_promise, &client_err_set](const std::string& msg) {
        if (!client_err_set.exchange(true)) {
            client_error_promise.set_value(msg);
        }
    });

    std::promise<bool> client_disconnected_promise;
    auto client_disconnected_future = client_disconnected_promise.get_future();
    std::atomic<bool> disc_set{false};

    client.set_on_disconnected([&client_disconnected_promise, &disc_set]() {
        if (!disc_set.exchange(true)) {
            client_disconnected_promise.set_value(true);
        }
    });

    client.set_on_data_received([&client, &client_receiver](const std::vector<std::uint8_t>& data) {
        client_receiver.handle_frame(client.session(), data);
    });

    client.set_on_connected([&client, &src_file](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        (void)paping::net::async_send_file(client.session(), src_file, err);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(server_error_future.wait_for(3s), std::future_status::ready);
    std::string srv_err = server_error_future.get();
    EXPECT_NE(srv_err.find("Disco Cheio"), std::string::npos) << "Mensagem recebida: " << srv_err;

    ASSERT_EQ(client_error_future.wait_for(3s), std::future_status::ready);
    std::string cli_err = client_error_future.get();
    EXPECT_NE(cli_err.find("Disco Cheio"), std::string::npos) << "Mensagem no cliente: " << cli_err;

    ASSERT_EQ(client_disconnected_future.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(client_disconnected_future.get());
    EXPECT_FALSE(fs::exists(dst_dir / "relatorio_pesado.pdf"));
    EXPECT_TRUE(server.is_listening());

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// Teste Caminho Triste 2: Limite de espaco em disco atingido no meio dos chunks
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_FileTransfer_SadPath_DiskFull_MidTransferLimit) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_sad_midtransfer";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    fs::path src_file = src_dir / "video_grande.bin";
    std::vector<std::uint8_t> payload(120 * 1024, 0x5A); // 120 KB (enviado em chunks de 32 KB)
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver server_receiver(dst_dir);
    std::atomic<int> space_checks{0};
    // Na checagem previa e no 1o chunk ha espaco, mas no 2o chunk o disco enche (0 bytes livres)
    server_receiver.set_space_query_fn([&space_checks](const fs::path&) -> std::uint64_t {
        int call = ++space_checks;
        if (call <= 2) {
            return 200 * 1024;
        }
        return 0; // Disco atingiu o limite durante a transferencia!
    });

    std::promise<std::string> client_error_promise;
    auto client_error_future = client_error_promise.get_future();
    std::atomic<bool> client_err_set{false};

    server.set_on_data_received([&server_receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        server_receiver.handle_frame(session, data);
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    paping::net::FileReceiver client_receiver(dst_dir);
    client_receiver.set_on_file_error([&client_error_promise, &client_err_set](const std::string& msg) {
        if (!client_err_set.exchange(true)) {
            client_error_promise.set_value(msg);
        }
    });

    client.set_on_data_received([&client, &client_receiver](const std::vector<std::uint8_t>& data) {
        client_receiver.handle_frame(client.session(), data);
    });

    client.set_on_connected([&client, &src_file](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        (void)paping::net::async_send_file(client.session(), src_file, err, {}, 32 * 1024);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(client_error_future.wait_for(3s), std::future_status::ready);
    std::string err_msg = client_error_future.get();
    EXPECT_NE(err_msg.find("Disco Cheio"), std::string::npos) << "Mensagem: " << err_msg;

    // Garante que o arquivo parcial foi removido com seguranca
    EXPECT_FALSE(fs::exists(dst_dir / "video_grande.bin"));

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

