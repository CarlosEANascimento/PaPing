#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <filesystem>
#include <thread>
#include <future>
#include <chrono>
#include <iostream>

#include <fstream>
#include <sstream>
#include <set>
#include <atomic>
#include <cstring>
#include <cctype>
#include <algorithm>
#include <iterator>
#include <cmath>
#include <openssl/ssl.h>
#include <paping/common/memory_utils.hpp>
#include <paping/common/alias_resolver.hpp>
#include <paping/common/cli_parser.hpp>
#include <paping/common/json_payload.hpp>
#include <paping/common/stdin_reader.hpp>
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

    paping::common::SecureBuffer buf("chave_privada_256_bits", 22);
    EXPECT_EQ(buf.size(), 22u);
    buf.resize(128); // Realocacao segura limpa o bloco anterior
    EXPECT_EQ(buf.size(), 128u);
    buf.resize(8);   // Reducao zera os bytes descartados
    EXPECT_EQ(buf.size(), 8u);
    buf.clean();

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

// -----------------------------------------------------------------------------
// [US-14 Task 1] Leitura em blocos (Chunks) otimizada para baixo uso de RAM
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US14_ChunkedFileReader_LowRamOptimization) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us14_chunks";
    fs::remove_all(temp_root);
    fs::create_directories(temp_root);

    fs::path src_file = temp_root / "render_video.mp4";
    // Gera arquivo binario de 9 MB para testar fatiamento em chunks de 4 MB (4MB + 4MB + 1MB)
    const std::size_t total_len = 9 * 1024 * 1024;
    std::vector<std::uint8_t> source_data(total_len);
    for (std::size_t i = 0; i < total_len; ++i) {
        source_data[i] = static_cast<std::uint8_t>((i * 73 + 19) & 0xFF);
    }
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ASSERT_TRUE(ofs.is_open());
        ofs.write(reinterpret_cast<const char*>(source_data.data()), static_cast<std::streamsize>(source_data.size()));
    }

    paping::net::ChunkedFileReader reader;
    std::string err;
    ASSERT_TRUE(reader.open(src_file, err, paping::net::DEFAULT_FILE_CHUNK_SIZE)) << err;
    EXPECT_EQ(reader.total_size(), total_len);
    // Verifica que o buffer de RAM alocado e estritamente de 4 MB (muito abaixo do limite de 100 MB da US-14)
    EXPECT_EQ(reader.peak_ram_usage(), paping::net::DEFAULT_FILE_CHUNK_SIZE);
    EXPECT_LT(reader.peak_ram_usage(), paping::net::MAX_FILE_TRANSFER_RAM_BYTES);

    std::vector<std::uint8_t> reconstructed;
    reconstructed.reserve(total_len);

    std::uint32_t expected_idx = 0;
    while (true) {
        std::vector<std::uint8_t> chunk;
        std::uint32_t idx = 0;
        std::uint64_t offset = 0;
        std::uint32_t crc = 0;
        ASSERT_TRUE(reader.read_next_chunk(chunk, idx, offset, crc, err)) << err;
        if (chunk.empty()) break;

        EXPECT_EQ(idx, expected_idx);
        EXPECT_EQ(offset, reconstructed.size());
        EXPECT_EQ(crc, paping::net::compute_chunk_checksum(chunk.data(), chunk.size()));
        EXPECT_LE(chunk.size(), paping::net::DEFAULT_FILE_CHUNK_SIZE);

        reconstructed.insert(reconstructed.end(), chunk.begin(), chunk.end());
        ++expected_idx;
    }

    EXPECT_EQ(expected_idx, 3u); // 4 MB + 4 MB + 1 MB = 3 chunks
    EXPECT_EQ(reconstructed, source_data);
    EXPECT_LE(reader.peak_ram_usage(), paping::net::DEFAULT_FILE_CHUNK_SIZE);

    // [US-14 Task 3] Valida formatacao da barra de progresso em % visual
    EXPECT_EQ(paping::net::format_progress_bar(0, 100, 10), "[----------] 0% (0/100 B)");
    EXPECT_EQ(paping::net::format_progress_bar(50, 100, 10), "[#####-----] 50% (50/100 B)");
    EXPECT_EQ(paping::net::format_progress_bar(100, 100, 10), "[##########] 100% (100/100 B)");

    reader.close();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-14 Task 2] Checksums individuais por chunk e reenvio APENAS do bloco falho
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US14_ChunkChecksum_SelectiveRetransmissionOnFailure) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us14_checksum_retry";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    fs::path src_file = src_dir / "dataset_blocos.bin";
    // 5 blocos de 32 KB = 160 KB
    const std::size_t chunk_sz = 32 * 1024;
    const std::size_t total_sz = 5 * chunk_sz;
    std::vector<std::uint8_t> expected_bytes(total_sz);
    for (std::size_t i = 0; i < total_sz; ++i) {
        expected_bytes[i] = static_cast<std::uint8_t>((i * 131 + 7) & 0xFF);
    }
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(expected_bytes.data()), static_cast<std::streamsize>(expected_bytes.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::promise<fs::path> completed_promise;
    auto completed_future = completed_promise.get_future();

    receiver.set_on_file_completed([&completed_promise](const fs::path& saved_path, std::uint64_t /*total_bytes*/) {
        completed_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    auto stats = std::make_shared<paping::net::FileTransferStats>();
    paping::net::TlsClient client(io_ctx, client_ssl);

    client.set_on_connected([&client, &src_file, &stats](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        // Injeta corrupcao PROPOSITAL apenas no chunk de indice 2 na sua 1a tentativa de envio
        auto mutator = [](std::uint32_t chunk_index, std::uint32_t attempt, std::vector<std::uint8_t>& raw_frame) {
            if (chunk_index == 2 && attempt == 1 && raw_frame.size() > 25) {
                raw_frame[20] ^= 0xFF; // Inverte bits no payload do chunk #2
            }
        };

        bool started = paping::net::async_send_file(
            client.session(), src_file, err, {}, chunk_sz, 0, mutator, stats
        );
        EXPECT_TRUE(started) << err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(completed_future.wait_for(5s), std::future_status::ready);
    fs::path saved_file = completed_future.get();

    // Valida que exatamente 1 chunk foi detectado como corrompido e APENAS ele foi reenviado!
    EXPECT_EQ(receiver.corrupted_chunks_count(), 1u);
    EXPECT_EQ(receiver.verified_chunks_count(), 5u);
    EXPECT_EQ(stats->chunks_sent, 5u);
    EXPECT_EQ(stats->chunks_retransmitted, 1u);

    // Valida que o arquivo final reconstruido e 100% identico ao original
    std::vector<std::uint8_t> final_bytes;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(saved_file, final_bytes, read_err)) << read_err;
    EXPECT_EQ(final_bytes, expected_bytes);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-14 Caminho Feliz - Retomada] Retomada a partir do byte 5.000.000 (byte 5.000.001)
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US14_FileTransfer_ResumeFromByte5000000) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us14_resume_5m";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    fs::path src_file = src_dir / "video_bruto.mp4";
    // Cria arquivo de 6 MB (6.291.456 bytes) para testar retomada exata a partir do byte 5.000.000
    const std::size_t total_size = 6 * 1024 * 1024;
    const std::uint64_t disconnect_byte = 5000000ULL;
    std::vector<std::uint8_t> original_bytes(total_size);
    for (std::size_t i = 0; i < total_size; ++i) {
        original_bytes[i] = static_cast<std::uint8_t>((i * 41 + 29) & 0xFF);
    }
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(original_bytes.data()), static_cast<std::streamsize>(original_bytes.size()));
    }

    // Simula que os primeiros 5.000.000 bytes ja haviam sido recebidos antes da queda de rede
    fs::path partial_tmp = dst_dir / "video_bruto.mp4.tmp";
    {
        std::ofstream ofs_partial(partial_tmp, std::ios::binary);
        ofs_partial.write(reinterpret_cast<const char*>(original_bytes.data()), static_cast<std::streamsize>(disconnect_byte));
    }
    ASSERT_EQ(fs::file_size(partial_tmp), disconnect_byte);

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::promise<fs::path> completed_promise;
    auto completed_future = completed_promise.get_future();

    receiver.set_on_file_completed([&completed_promise](const fs::path& saved_path, std::uint64_t /*total*/) {
        completed_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    auto stats = std::make_shared<paping::net::FileTransferStats>();
    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &src_file, &stats](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        // Retoma o envio a partir do offset 5.000.000 (ou seja, enviando do 5.000.001o byte em diante)
        bool started = paping::net::async_send_file(
            client.session(),
            src_file,
            err,
            {},
            paping::net::DEFAULT_FILE_CHUNK_SIZE,
            disconnect_byte,
            {},
            stats
        );
        EXPECT_TRUE(started) << err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(completed_future.wait_for(5s), std::future_status::ready);
    fs::path final_file = completed_future.get();

    // Verifica que apenas os bytes restantes (total_size - 5.000.000) precisaram trafegar na retomada
    EXPECT_EQ(stats->bytes_sent, total_size - disconnect_byte);
    EXPECT_LT(stats->peak_ram_bytes, paping::net::MAX_FILE_TRANSFER_RAM_BYTES);

    // Verifica que o arquivo final esta completo e identico byte a byte ao original, sem corromper
    std::vector<std::uint8_t> final_bytes;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(final_file, final_bytes, read_err)) << read_err;
    EXPECT_EQ(final_bytes.size(), original_bytes.size());
    EXPECT_EQ(final_bytes, original_bytes);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-17 Task 3] Restringir salvamento do arquivo apenas na pasta Downloads
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US17_RestrictSaveToDownloadsOnly) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us17_downloads";
    fs::path src_dir = temp_root / "src";
    fs::path allowed_downloads = temp_root / "Downloads";
    fs::path forbidden_dir = temp_root / "DocumentosSecretos";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);

    // Verifica validacao da pasta Downloads
    EXPECT_TRUE(paping::net::is_valid_downloads_directory("Downloads"));
    EXPECT_TRUE(paping::net::is_valid_downloads_directory(allowed_downloads));
    EXPECT_FALSE(paping::net::is_valid_downloads_directory(forbidden_dir));
    EXPECT_FALSE(paping::net::is_valid_downloads_directory("../Downloads"));

    // Instancia receptor com restricao estrita a pasta Downloads ativada
    paping::net::FileReceiver receiver(allowed_downloads, true);
    EXPECT_TRUE(receiver.is_restricted_to_downloads());
    EXPECT_EQ(receiver.target_directory(), allowed_downloads);

    // Tentativa de alterar o diretorio para fora de Downloads deve ser bloqueada
    EXPECT_FALSE(receiver.set_target_directory(forbidden_dir));
    EXPECT_EQ(receiver.target_directory(), allowed_downloads);

    // Envia uma minuta contratual DOCX e confirma o recebimento ("[Y/N] Aceitar arquivo?" -> Y)
    fs::path src_docx = src_dir / "minuta_contrato.docx";
    std::vector<std::uint8_t> docx_bytes = {'P', 'K', 0x03, 0x04, 'C', 'O', 'N', 'T', 'R', 'A', 'T', 'O'};
    {
        std::ofstream ofs(src_docx, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(docx_bytes.data()), static_cast<std::streamsize>(docx_bytes.size()));
    }

    bool prompt_called = false;
    receiver.set_on_file_accept([&prompt_called](const std::string& filename, std::uint64_t /*bytes*/) -> bool {
        prompt_called = true;
        EXPECT_EQ(filename, "minuta_contrato.docx");
        return true; // Simula usuario pressionando 'Y'
    });

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<fs::path> saved_promise;
    auto saved_future = saved_promise.get_future();
    receiver.set_on_file_completed([&saved_promise](const fs::path& saved_path, std::uint64_t /*total*/) {
        saved_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &src_docx](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        (void)paping::net::async_send_file(client.session(), src_docx, err);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(saved_future.wait_for(3s), std::future_status::ready);
    fs::path saved_path = saved_future.get();

    EXPECT_TRUE(prompt_called);
    EXPECT_EQ(saved_path, allowed_downloads / "minuta_contrato.docx");
    EXPECT_TRUE(fs::exists(allowed_downloads / "minuta_contrato.docx"));
    EXPECT_FALSE(fs::exists(forbidden_dir));

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-17 Task 4] Limpeza de buffer RAM e exclusao parcial caso transferencia seja recusada ("N")
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US17_TransferRefused_BufferCleanupAndPartialDeletion) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us17_refused";
    fs::path src_dir = temp_root / "src";
    fs::path downloads_dir = temp_root / "Downloads";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(downloads_dir);

    fs::path src_file = src_dir / "minuta_sigilosa.docx";
    std::vector<std::uint8_t> confidential_data(64 * 1024, 0x77);
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(confidential_data.data()), static_cast<std::streamsize>(confidential_data.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver server_receiver(downloads_dir, true);
    // Simula destinatario pressionando "N" no prompt "[Y/N] Aceitar arquivo?"
    server_receiver.set_on_file_accept([](const std::string& /*filename*/, std::uint64_t /*bytes*/) -> bool {
        return false;
    });

    server.set_on_data_received([&server_receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        server_receiver.handle_frame(session, data);
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    paping::net::FileReceiver client_receiver(downloads_dir, true);

    std::promise<std::string> sender_notified_promise;
    auto sender_notified_future = sender_notified_promise.get_future();
    std::atomic<bool> notified_set{false};

    client_receiver.set_on_file_error([&sender_notified_promise, &notified_set](const std::string& msg) {
        if (!notified_set.exchange(true)) {
            sender_notified_promise.set_value(msg);
        }
    });

    client.set_on_data_received([&client, &client_receiver](const std::vector<std::uint8_t>& data) {
        client_receiver.handle_frame(client.session(), data);
    });

    client.set_on_connected([&client, &src_file](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        (void)paping::net::async_send_file(client.session(), src_file, err, {}, 16 * 1024);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    // Remetente deve receber a notificacao "Envio Recusado"
    ASSERT_EQ(sender_notified_future.wait_for(3s), std::future_status::ready);
    std::string notification = sender_notified_future.get();
    EXPECT_NE(notification.find("Envio Recusado"), std::string::npos) << "Notificacao: " << notification;

    // Verifica que o buffer de RAM foi limpo e o arquivo parcial foi excluido do disco
    EXPECT_TRUE(server_receiver.was_last_transfer_rejected());
    EXPECT_TRUE(server_receiver.is_ram_buffer_clean());
    EXPECT_FALSE(fs::exists(downloads_dir / "minuta_sigilosa.docx"));
    EXPECT_FALSE(fs::exists(downloads_dir / "minuta_sigilosa.docx.tmp"));

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-18 Task 5] Validar que nenhum arquivo temporario (.tmp) e deixado em cache
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US18_NoTemporaryFilesLeftInCache) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us18_no_tmp";
    fs::path src_dir = temp_root / "src";
    fs::path downloads_dir = temp_root / "Downloads";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(downloads_dir);

    // 1. Cria um arquivo .tmp residual simulado e valida que a rotina de verificacao e limpeza funciona
    fs::path orphan_tmp = downloads_dir / "residual_cache.tmp";
    {
        std::ofstream ofs(orphan_tmp, std::ios::binary);
        ofs << "dados_temporarios";
    }
    EXPECT_TRUE(paping::net::has_residual_temp_files(downloads_dir));
    EXPECT_EQ(paping::net::cleanup_temp_files_in_dir(downloads_dir), 1u);
    EXPECT_FALSE(paping::net::has_residual_temp_files(downloads_dir));

    // 2. Realiza envio completo de planilha salarial de RH e valida ausencia de qualquer .tmp ao final
    fs::path src_file = src_dir / "planilha_salarial_rh.xlsx";
    std::vector<std::uint8_t> xlsx_payload(48 * 1024, 0x3C);
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(xlsx_payload.data()), static_cast<std::streamsize>(xlsx_payload.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    {
        paping::net::FileReceiver receiver(downloads_dir, true);
        std::promise<fs::path> saved_promise;
        auto saved_future = saved_promise.get_future();

        receiver.set_on_file_completed([&saved_promise](const fs::path& saved_path, std::uint64_t /*total*/) {
            saved_promise.set_value(saved_path);
        });

        server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
            receiver.handle_frame(session, data);
        });

        paping::net::TlsClient client(io_ctx, client_ssl);
        client.set_on_connected([&client, &src_file](const paping::net::PeerInfo& /*info*/) {
            std::string err;
            (void)paping::net::async_send_file(client.session(), src_file, err, {}, 16 * 1024);
        });

        std::thread runner([&io_ctx]() { io_ctx.run(); });
        client.async_connect("127.0.0.1", port);

        ASSERT_EQ(saved_future.wait_for(3s), std::future_status::ready);
        fs::path final_path = saved_future.get();
        EXPECT_TRUE(fs::exists(final_path));

        // Valida que nenhum arquivo .tmp foi deixado em cache apos a conclusao
        EXPECT_FALSE(receiver.has_temp_files_in_cache());
        EXPECT_FALSE(paping::net::has_residual_temp_files(downloads_dir));

        client.disconnect();
        server.stop();
        io_ctx.stop();
        if (runner.joinable()) runner.join();
    }

    // Valida novamente apos o encerramento/destruicao do FileReceiver
    EXPECT_FALSE(paping::net::has_residual_temp_files(downloads_dir));
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-16 Task 1] Tratamento de interrupcao abrupta (TCP RST) sem crash fatal
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US16_TcpRst_HandledGracefullyAndLogsStoppedByte) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us16_tcp_rst";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    // Dataset de 256 KB enviado em chunks de 32 KB (8 chunks)
    fs::path src_file = src_dir / "dataset_pesado.bin";
    const std::size_t chunk_sz = 32 * 1024;
    const std::size_t total_sz = 8 * chunk_sz;
    std::vector<std::uint8_t> original_bytes(total_sz);
    for (std::size_t i = 0; i < total_sz; ++i) {
        original_bytes[i] = static_cast<std::uint8_t>((i * 53 + 11) & 0xFF);
    }
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(original_bytes.data()), static_cast<std::streamsize>(original_bytes.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);

    std::promise<std::uint64_t> rst_stopped_promise;
    auto rst_stopped_future = rst_stopped_promise.get_future();
    std::atomic<bool> rst_recorded{false};

    std::promise<fs::path> resumed_completed_promise;
    auto resumed_completed_future = resumed_completed_promise.get_future();

    receiver.set_on_file_completed([&resumed_completed_promise](const fs::path& saved_path, std::uint64_t /*total*/) {
        resumed_completed_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    // Ao receber TCP RST do cliente, o servidor trata a interrupcao sem crash e registra o byte onde parou
    server.set_on_peer_interrupted([&receiver, &rst_stopped_promise, &rst_recorded](
                                       std::shared_ptr<paping::net::TlsSession> /*session*/,
                                       const boost::system::error_code& ec,
                                       const std::string& /*ctx*/) {
        std::uint64_t stopped = receiver.handle_tcp_rst_interruption(ec);
        if (!rst_recorded.exchange(true)) {
            rst_stopped_promise.set_value(stopped);
        }
    });

    paping::net::TlsClient client1(io_ctx, client_ssl);
    std::atomic<bool> rst_injected{false};

    client1.set_on_connected([&client1, &src_file, &rst_injected](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        // Injeta um TCP RST genuino (SO_LINGER l_onoff=1, l_linger=0) no 4o chunk para simular cabo removido!
        auto rst_mutator = [&client1, &rst_injected](std::uint32_t chunk_index, std::uint32_t /*attempt*/, std::vector<std::uint8_t>& /*frame*/) {
            if (chunk_index == 3 && !rst_injected.exchange(true)) {
                if (auto sess = client1.session()) {
                    boost::system::error_code ec;
                    sess->lowest_layer().set_option(boost::asio::socket_base::linger(true, 0), ec);
                    sess->lowest_layer().close(ec);
                }
            }
        };
        (void)paping::net::async_send_file(client1.session(), src_file, err, {}, chunk_sz, 0, rst_mutator);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client1.async_connect("127.0.0.1", port);

    // 1. Verifica que o servidor tratou o TCP RST sem crash e informou exatamente em qual byte parou (3 chunks = 96 KB)
    ASSERT_EQ(rst_stopped_future.wait_for(5s), std::future_status::ready);
    std::uint64_t stopped_byte = rst_stopped_future.get();
    EXPECT_EQ(stopped_byte, 3 * chunk_sz);
    EXPECT_TRUE(server.is_listening());

    std::cout << "[US-16 OK] TCP RST tratado sem crash fatal | Byte de parada registrado: "
              << stopped_byte << " | Servidor continua ativo para reconexao." << std::endl;

    // 2. Reconecta com novo cliente e retoma do byte exato onde parou ate concluir sem corromper o dataset
    paping::net::TlsClient client2(io_ctx, client_ssl);
    client2.set_on_connected([&client2, &src_file, stopped_byte](const paping::net::PeerInfo& /*info*/) {
        std::string err;
        bool ok = paping::net::async_send_file(client2.session(), src_file, err, {}, chunk_sz, stopped_byte);
        EXPECT_TRUE(ok) << err;
    });
    client2.async_connect("127.0.0.1", port);

    ASSERT_EQ(resumed_completed_future.wait_for(5s), std::future_status::ready);
    fs::path final_path = resumed_completed_future.get();

    std::vector<std::uint8_t> final_bytes;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(final_path, final_bytes, read_err)) << read_err;
    EXPECT_EQ(final_bytes, original_bytes);

    client1.disconnect();
    client2.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-13 Task 2] Otimizacao da biblioteca SSL para hardwares leves (ARM/IoT)
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US13_LightweightSslOptimization_And_PingTrigger) {
    boost::asio::io_context io_ctx;

    // Ativa explicitamente o perfil SSL leve (ChaCha20-Poly1305, X25519, ReleaseBuffers, NoCompression)
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt, true};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt, true};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    auto srv_opt = paping::net::TlsContextFactory::inspect_context_optimizations(server_ssl, true);
    EXPECT_TRUE(srv_opt.lightweight_profile);
    EXPECT_TRUE(srv_opt.release_buffers_enabled);
    EXPECT_TRUE(srv_opt.no_compression_enabled);
    EXPECT_TRUE(srv_opt.chacha20_prioritized);
    EXPECT_EQ(srv_opt.session_cache_limit, 64);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<std::string> pong_promise;
    auto pong_future = pong_promise.get_future();
    std::string server_cipher;
    std::string client_cipher;

    server.set_on_data_received([&server_cipher](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        server_cipher = session->negotiated_cipher();
        std::string msg(data.begin(), data.end());
        if (msg == "PING") {
            session->send("PONG");
        }
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &client_cipher](const paping::net::PeerInfo& /*info*/) {
        if (auto sess = client.session()) {
            client_cipher = sess->negotiated_cipher();
        }
        client.send("PING");
    });
    client.set_on_data_received([&pong_promise](const std::vector<std::uint8_t>& data) {
        pong_promise.set_value(std::string(data.begin(), data.end()));
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(pong_future.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(pong_future.get(), "PONG");
    EXPECT_EQ(client_cipher, "TLS_CHACHA20_POLY1305_SHA256");
    EXPECT_EQ(server_cipher, "TLS_CHACHA20_POLY1305_SHA256");

    std::cout << "[US-13 SSL OK] Cipher negociado: " << client_cipher
              << " | ReleaseBuffers: ON | NoCompression: ON | SessionCacheLimit: "
              << srv_opt.session_cache_limit << " | Trigger PING -> PONG OK" << std::endl;

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// [US-15 Task 3] Ajuste de socket.SO_SNDBUF e SO_RCVBUF e transferencia WAV
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US15_SocketBuffers_And_HighThroughputWavTransfer) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us15_wav";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    // Simula gravacao WAV de 16 MB (cabecalho RIFF/WAVE + amostras PCM)
    fs::path wav_file = src_dir / "sessao_protools.wav";
    const std::size_t wav_size = 16 * 1024 * 1024;
    std::vector<std::uint8_t> wav_bytes(wav_size);
    const char riff_hdr[] = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' '};
    std::memcpy(wav_bytes.data(), riff_hdr, sizeof(riff_hdr));
    for (std::size_t i = sizeof(riff_hdr); i < wav_size; ++i) {
        wav_bytes[i] = static_cast<std::uint8_t>((i * 29 + 3) & 0xFF);
    }
    {
        std::ofstream ofs(wav_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(wav_bytes.data()), static_cast<std::streamsize>(wav_bytes.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::promise<fs::path> saved_promise;
    auto saved_future = saved_promise.get_future();

    int server_sndbuf = 0;
    int server_rcvbuf = 0;
    server.set_on_peer_connected([&server_sndbuf, &server_rcvbuf](std::shared_ptr<paping::net::TlsSession> session, const paping::net::PeerInfo& /*peer*/) {
        server_sndbuf = session->socket_send_buffer_size();
        server_rcvbuf = session->socket_receive_buffer_size();
    });

    receiver.set_on_file_completed([&saved_promise](const fs::path& saved_path, std::uint64_t /*total*/) {
        saved_promise.set_value(saved_path);
    });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    int client_sndbuf = 0;
    int client_rcvbuf = 0;
    auto start_ts = std::chrono::steady_clock::now();

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &wav_file, &client_sndbuf, &client_rcvbuf, &start_ts](const paping::net::PeerInfo& /*info*/) {
        if (auto sess = client.session()) {
            client_sndbuf = sess->socket_send_buffer_size();
            client_rcvbuf = sess->socket_receive_buffer_size();
        }
        start_ts = std::chrono::steady_clock::now();
        std::string err;
        bool started = paping::net::async_send_file(client.session(), wav_file, err, {}, paping::net::DEFAULT_FILE_CHUNK_SIZE);
        EXPECT_TRUE(started) << err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(saved_future.wait_for(10s), std::future_status::ready);
    auto end_ts = std::chrono::steady_clock::now();
    fs::path received_wav = saved_future.get();

    // Valida que SO_SNDBUF e SO_RCVBUF foram ajustados no socket TCP para o maximo permitido pelo kernel (>= 200 KB)
    constexpr int min_expected_buf = 200 * 1024;
    EXPECT_GE(client_sndbuf, min_expected_buf);
    EXPECT_GE(client_rcvbuf, min_expected_buf);
    EXPECT_GE(server_sndbuf, min_expected_buf);
    EXPECT_GE(server_rcvbuf, min_expected_buf);

    // Valida ausencia total de corrupcao/ruido no arquivo WAV final
    std::vector<std::uint8_t> final_wav;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(received_wav, final_wav, read_err)) << read_err;
    EXPECT_EQ(final_wav, wav_bytes);

    double secs = std::chrono::duration<double>(end_ts - start_ts).count();
    double mb_per_sec = (secs > 0.0) ? ((static_cast<double>(wav_size) / (1024.0 * 1024.0)) / secs) : 0.0;
    std::cout << "[US-15 OK] Client SO_SNDBUF=" << client_sndbuf << " B, SO_RCVBUF=" << client_rcvbuf
              << " B | Server SO_SNDBUF=" << server_sndbuf << " B, SO_RCVBUF=" << server_rcvbuf
              << " B | WAV 16 MB integro (" << mb_per_sec << " MB/s)" << std::endl;

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-13 Task 4] Scripts de inicializacao automatica no boot (Linux / systemd)
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US13_SystemdBootScriptsExistAndValid) {
    namespace fs = std::filesystem;
    fs::path root = fs::current_path();
    while (!fs::exists(root / "scripts" / "paping.service") && root.has_parent_path() && root != root.parent_path()) {
        root = root.parent_path();
    }

    fs::path unit_file = root / "scripts" / "paping.service";
    fs::path install_script = root / "scripts" / "install_systemd_service.sh";

    ASSERT_TRUE(fs::exists(unit_file)) << "Falta scripts/paping.service";
    ASSERT_TRUE(fs::exists(install_script)) << "Falta scripts/install_systemd_service.sh";

    std::ifstream ifs(unit_file);
    std::string unit_content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_NE(unit_content.find("[Unit]"), std::string::npos);
    EXPECT_NE(unit_content.find("[Service]"), std::string::npos);
    EXPECT_NE(unit_content.find("[Install]"), std::string::npos);
    EXPECT_NE(unit_content.find("--daemon"), std::string::npos);
    EXPECT_NE(unit_content.find("--lightweight"), std::string::npos);
    EXPECT_NE(unit_content.find("WantedBy=multi-user.target"), std::string::npos);

    std::ifstream sfs(install_script);
    std::string script_content((std::istreambuf_iterator<char>(sfs)), std::istreambuf_iterator<char>());
    EXPECT_NE(script_content.find("systemctl enable"), std::string::npos);
    EXPECT_NE(script_content.find("systemctl daemon-reload"), std::string::npos);

#if !defined(_WIN32)
    std::string cmd = "\"" + install_script.string() + "\" --dry-run > /dev/null 2>&1";
    int ret = std::system(cmd.c_str());
    EXPECT_EQ(ret, 0);
#endif
}




// =============================================================================
// Sprint: US-18 (privacidade de nomes), US-22 (hash MD5/SHA256), US-08 (Wi-Fi
// fechado / sem requisicoes externas) e US-23 (auditoria TLS 1.3 obrigatorio)
// =============================================================================

namespace sprint_helpers {
    using Bytes = std::vector<std::uint8_t>;

    // Monta um frame FileStart (0x02) sem offset de retomada
    Bytes make_file_start(const std::string& name, std::uint64_t total_size) {
        Bytes frame(1 + sizeof(std::uint64_t) + sizeof(std::uint16_t) + name.size());
        frame[0] = static_cast<std::uint8_t>(paping::net::FileFrameType::FileStart);
        std::uint64_t net_size = paping::common::host_to_network64(total_size);
        std::uint16_t net_len = paping::common::host_to_network16(static_cast<std::uint16_t>(name.size()));
        std::memcpy(frame.data() + 1, &net_size, sizeof(net_size));
        std::memcpy(frame.data() + 9, &net_len, sizeof(net_len));
        std::memcpy(frame.data() + 11, name.data(), name.size());
        return frame;
    }

    // Monta um frame FileChunk (0x03) com CRC32 correto
    Bytes make_file_chunk(std::uint32_t index, std::uint64_t offset, const Bytes& payload) {
        Bytes frame(17 + payload.size());
        frame[0] = static_cast<std::uint8_t>(paping::net::FileFrameType::FileChunk);
        std::uint32_t net_idx = paping::common::host_to_network32(index);
        std::uint64_t net_off = paping::common::host_to_network64(offset);
        std::uint32_t net_crc = paping::common::host_to_network32(
            paping::net::compute_chunk_checksum(payload.data(), payload.size()));
        std::memcpy(frame.data() + 1, &net_idx, sizeof(net_idx));
        std::memcpy(frame.data() + 5, &net_off, sizeof(net_off));
        std::memcpy(frame.data() + 13, &net_crc, sizeof(net_crc));
        std::memcpy(frame.data() + 17, payload.data(), payload.size());
        return frame;
    }

    // Monta um frame FileEnd (0x04): legado (1 byte) ou estendido com MD5 + SHA256 (US-22)
    Bytes make_file_end(const std::uint8_t* md5 = nullptr, const std::uint8_t* sha256 = nullptr) {
        Bytes frame{static_cast<std::uint8_t>(paping::net::FileFrameType::FileEnd)};
        if (md5 != nullptr && sha256 != nullptr) {
            frame.insert(frame.end(), md5, md5 + paping::net::MD5_DIGEST_BYTES);
            frame.insert(frame.end(), sha256, sha256 + paping::net::SHA256_DIGEST_BYTES);
        }
        return frame;
    }

    void write_bytes(const std::filesystem::path& path, const Bytes& bytes) {
        std::ofstream ofs(path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }

    void write_text(const std::filesystem::path& path, const std::string& text) {
        std::ofstream ofs(path, std::ios::binary);
        ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
} // namespace sprint_helpers

// -----------------------------------------------------------------------------
// [US-18] Mascaramento de nomes de arquivo (unidade)
// -----------------------------------------------------------------------------
TEST(US18_FilenamePrivacyTest, Test_US18_MaskFilename_HidesOriginalNames) {
    using paping::net::mask_filename;
    using paping::net::mask_filenames_in_message;

    EXPECT_EQ(mask_filename("relatorio_financeiro_2024.pdf"), "arquivo_***.pdf");
    EXPECT_EQ(mask_filename("contrato_sigiloso.docx"), "arquivo_***.docx");
    EXPECT_EQ(mask_filename("foto"), "arquivo_***");
    EXPECT_EQ(mask_filename("/home/rh/segredos/plano_demissoes.xlsx"), "arquivo_***.xlsx");
    EXPECT_EQ(mask_filename(".bashrc"), "arquivo_***");
    // Extensoes longas ou com simbolos poderiam carregar parte do nome: sao ocultadas
    EXPECT_EQ(mask_filename("dados.projeto_fusao_secreta"), "arquivo_***");
    EXPECT_EQ(mask_filename("dados.p$f"), "arquivo_***");

    const std::string refused =
        "[Sistema] Envio Recusado: o destinatario recusou o arquivo 'contrato_sigiloso.docx'. Buffer RAM limpo.";
    std::string masked = mask_filenames_in_message(refused);
    EXPECT_EQ(masked.find("contrato_sigiloso"), std::string::npos) << masked;
    EXPECT_NE(masked.find("'arquivo_***.docx'"), std::string::npos) << masked;
    EXPECT_NE(masked.find("Envio Recusado"), std::string::npos) << masked;

    // Nomes com apostrofo nao vazam (mascara entre a primeira e a ultima aspa)
    std::string apostrophe = mask_filenames_in_message("[ERRO] Disco Cheio ao salvar 'joao's notes.pdf'. Abortado.");
    EXPECT_EQ(apostrophe.find("notes"), std::string::npos) << apostrophe;
    EXPECT_NE(apostrophe.find("'arquivo_***.pdf'"), std::string::npos) << apostrophe;

    // Mensagens sem nome de arquivo permanecem inalteradas
    EXPECT_EQ(mask_filenames_in_message("[Sistema] Sala cheia."), "[Sistema] Sala cheia.");
}

// -----------------------------------------------------------------------------
// [US-18] Mensagens reais geradas pelo receptor nunca vazam o nome no terminal do servidor
// -----------------------------------------------------------------------------
TEST(US18_FilenamePrivacyTest, Test_US18_ServerTerminal_NeverShowsOriginalFilename) {
    namespace fs = std::filesystem;
    using namespace sprint_helpers;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us18_server_privacy";
    fs::path downloads = temp_root / "Downloads";
    fs::remove_all(temp_root);
    fs::create_directories(downloads);

    const std::string secret_name = "folha_pagamento_diretoria.xlsx";
    Bytes payload(8 * 1024, 0x42);

    std::vector<std::string> raw_messages;    // O que o receptor produz internamente
    std::vector<std::string> server_terminal; // O que o servidor exibe (mesma regra do main.cpp)

    // Cenario A: admin do servidor recusa o arquivo ("N") apos o prompt
    {
        paping::net::FileReceiver receiver(downloads, true);
        receiver.set_on_file_accept([&](const std::string& filename, std::uint64_t /*bytes*/) -> bool {
            raw_messages.push_back(filename);
            server_terminal.push_back("[Y/N] Aceitar " + paping::net::mask_filename(filename) + "?");
            return false;
        });
        receiver.set_on_file_error([&](const std::string& msg) {
            raw_messages.push_back(msg);
            server_terminal.push_back(paping::net::mask_filenames_in_message(msg));
        });
        receiver.handle_frame(nullptr, make_file_start(secret_name, payload.size()));
        receiver.handle_frame(nullptr, make_file_chunk(0, 0, payload));
        receiver.handle_frame(nullptr, make_file_end());
        EXPECT_TRUE(receiver.was_last_transfer_rejected());
    }

    // Cenario B: servidor sem espaco em disco ("Disco Cheio")
    {
        paping::net::FileReceiver receiver(downloads, true);
        receiver.set_space_query_fn([](const fs::path&) -> std::uint64_t { return 0; });
        receiver.set_on_file_error([&](const std::string& msg) {
            raw_messages.push_back(msg);
            server_terminal.push_back(paping::net::mask_filenames_in_message(msg));
        });
        receiver.handle_frame(nullptr, make_file_start(secret_name, payload.size()));
    }

    ASSERT_EQ(server_terminal.size(), 3u);

    // Prova de que o teste e significativo: internamente o nome original existe
    bool raw_contains_name = std::any_of(raw_messages.begin(), raw_messages.end(), [](const std::string& m) {
        return m.find("folha_pagamento") != std::string::npos;
    });
    EXPECT_TRUE(raw_contains_name);

    // Mas nenhuma linha exibida no terminal do servidor revela o nome original
    for (const auto& line : server_terminal) {
        EXPECT_EQ(line.find("folha_pagamento"), std::string::npos) << "Vazamento: " << line;
        EXPECT_NE(line.find("arquivo_***.xlsx"), std::string::npos) << line;
    }
    EXPECT_FALSE(fs::exists(downloads / secret_name));
    EXPECT_FALSE(paping::net::has_residual_temp_files(downloads));
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-22] Rotina de Hash MD5/SHA256: vetores de teste oficiais e calculo incremental
// -----------------------------------------------------------------------------
TEST(US22_HashRoutineTest, Test_US22_MD5_SHA256_KnownVectors) {
    namespace fs = std::filesystem;
    using namespace sprint_helpers;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us22_vectors";
    fs::remove_all(temp_root);
    fs::create_directories(temp_root);

    fs::path abc_file = temp_root / "abc.txt";
    fs::path empty_file = temp_root / "vazio.bin";
    write_text(abc_file, "abc");
    write_text(empty_file, "");

    // Vetores oficiais (RFC 1321 e FIPS 180-2)
    std::string err;
    EXPECT_EQ(paping::net::compute_file_md5(abc_file, err), "900150983cd24fb0d6963f7d28e17f72");
    EXPECT_EQ(paping::net::compute_file_sha256(abc_file, err),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(paping::net::compute_file_md5(empty_file, err), "d41d8cd98f00b204e9800998ecf8427e");
    EXPECT_EQ(paping::net::compute_file_sha256(empty_file, err),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    // Calculo incremental (em pedacos) deve ser identico ao calculo do arquivo inteiro
    paping::net::FileHasher hasher;
    ASSERT_TRUE(hasher.reset());
    const std::uint8_t a[] = {'a'};
    const std::uint8_t bc[] = {'b', 'c'};
    hasher.update(a, sizeof(a));
    hasher.update(bc, sizeof(bc));
    EXPECT_EQ(hasher.bytes_hashed(), 3u);
    auto incremental = hasher.finalize();
    EXPECT_EQ(incremental.md5, "900150983cd24fb0d6963f7d28e17f72");
    EXPECT_EQ(incremental.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Arquivo maior que o bloco de leitura (3 MB + 123 bytes) hashado em pedacos de tamanho irregular
    Bytes big(3 * 1024 * 1024 + 123);
    for (std::size_t i = 0; i < big.size(); ++i) {
        big[i] = static_cast<std::uint8_t>((i * 97 + 31) & 0xFF);
    }
    fs::path big_file = temp_root / "grande.bin";
    write_bytes(big_file, big);

    paping::net::FileHashes whole;
    ASSERT_TRUE(paping::net::compute_file_hashes(big_file, whole, err)) << err;
    EXPECT_EQ(whole.md5.size(), 32u);
    EXPECT_EQ(whole.sha256.size(), 64u);

    ASSERT_TRUE(hasher.reset());
    for (std::size_t off = 0; off < big.size(); off += 7777) {
        hasher.update(big.data() + off, std::min<std::size_t>(7777, big.size() - off));
    }
    auto pieces = hasher.finalize();
    EXPECT_EQ(pieces.md5, whole.md5);
    EXPECT_EQ(pieces.sha256, whole.sha256);

    // Arquivo inexistente: hash vazio e mensagem de erro amigavel
    err.clear();
    EXPECT_TRUE(paping::net::compute_file_sha256(temp_root / "nao_existe.pdf", err).empty());
    EXPECT_FALSE(err.empty());

    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-22] Verificacao fim-a-fim: hash divergente descarta o arquivo antes do prompt
// -----------------------------------------------------------------------------
TEST(US22_HashRoutineTest, Test_US22_HashMismatch_FileDiscarded_BeforePrompt) {
    namespace fs = std::filesystem;
    using namespace sprint_helpers;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us22_mismatch";
    fs::path downloads = temp_root / "Downloads";
    fs::remove_all(temp_root);
    fs::create_directories(downloads);

    Bytes part1(20 * 1024), part2(20 * 1024);
    for (std::size_t i = 0; i < part1.size(); ++i) {
        part1[i] = static_cast<std::uint8_t>((i * 13 + 5) & 0xFF);
        part2[i] = static_cast<std::uint8_t>((i * 17 + 11) & 0xFF);
    }
    const std::uint64_t total = part1.size() + part2.size();

    // Digests corretos calculados como faria o remetente
    std::uint8_t md5[paping::net::MD5_DIGEST_BYTES] = {0};
    std::uint8_t sha[paping::net::SHA256_DIGEST_BYTES] = {0};
    {
        paping::net::FileHasher h;
        ASSERT_TRUE(h.reset());
        h.update(part1.data(), part1.size());
        h.update(part2.data(), part2.size());
        ASSERT_TRUE(h.finalize_raw(md5, sha));
    }
    const std::string expected_md5 = paping::net::bytes_to_hex(md5, sizeof(md5));
    const std::string expected_sha = paping::net::bytes_to_hex(sha, sizeof(sha));

    auto feed = [&](paping::net::FileReceiver& r, const std::string& name, const Bytes& end_frame) {
        r.handle_frame(nullptr, make_file_start(name, total));
        r.handle_frame(nullptr, make_file_chunk(0, 0, part1));
        r.handle_frame(nullptr, make_file_chunk(1, part1.size(), part2));
        r.handle_frame(nullptr, end_frame);
    };

    // Caso 1: SHA256 adulterado -> arquivo descartado, prompt [Y/N] nem chega a ser exibido
    {
        std::uint8_t bad_sha[paping::net::SHA256_DIGEST_BYTES];
        std::memcpy(bad_sha, sha, sizeof(sha));
        bad_sha[0] ^= 0xFF;

        paping::net::FileReceiver receiver(downloads, true);
        bool prompt_called = false;
        std::string error_msg;
        receiver.set_on_file_accept([&](const std::string&, std::uint64_t) -> bool { prompt_called = true; return true; });
        receiver.set_on_file_error([&](const std::string& m) { error_msg = m; });

        feed(receiver, "laudo_adulterado.pdf", make_file_end(md5, bad_sha));

        EXPECT_FALSE(prompt_called);
        EXPECT_NE(error_msg.find("Falha de integridade"), std::string::npos) << error_msg;
        EXPECT_FALSE(fs::exists(downloads / "laudo_adulterado.pdf"));
        EXPECT_FALSE(paping::net::has_residual_temp_files(downloads));
        EXPECT_FALSE(receiver.last_hash_verified());
        EXPECT_TRUE(receiver.is_ram_buffer_clean());
    }

    // Caso 2: digests corretos -> arquivo salvo e hash conferido com o remetente
    {
        paping::net::FileReceiver receiver(downloads, true);
        bool completed = false;
        receiver.set_on_file_completed([&](const fs::path&, std::uint64_t) { completed = true; });
        feed(receiver, "laudo_integro.pdf", make_file_end(md5, sha));

        EXPECT_TRUE(completed);
        EXPECT_TRUE(receiver.last_hash_verified());
        EXPECT_EQ(receiver.last_file_hashes().md5, expected_md5);
        EXPECT_EQ(receiver.last_file_hashes().sha256, expected_sha);

        std::string err;
        EXPECT_EQ(paping::net::compute_file_sha256(downloads / "laudo_integro.pdf", err), expected_sha);
    }

    // Caso 3: remetente legado (FileEnd de 1 byte) continua compativel; hash e calculado localmente
    {
        paping::net::FileReceiver receiver(downloads, true);
        bool completed = false;
        receiver.set_on_file_completed([&](const fs::path&, std::uint64_t) { completed = true; });
        feed(receiver, "laudo_legado.pdf", make_file_end());

        EXPECT_TRUE(completed);
        EXPECT_FALSE(receiver.last_hash_verified());
        EXPECT_EQ(receiver.last_file_hashes().sha256, expected_sha);
    }

    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-08] Transferencia de PDF em rede local fechada (sem internet) com integridade total
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US08_PDFTransfer_ClosedWiFi_BinaryIntegrity) {
    namespace fs = std::filesystem;
    using namespace sprint_helpers;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us08_pdf";
    fs::path src_dir = temp_root / "src";
    fs::path downloads = temp_root / "Downloads";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(downloads);

    // PDF realista: cabecalho, objetos, stream binario comprimido (~512 KB), xref, trailer e %%EOF
    const std::string pdf_head =
        "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n"
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n"
        "4 0 obj\n<< /Length 524288 /Filter /FlateDecode >>\nstream\n";
    const std::string pdf_tail =
        "\nendstream\nendobj\n"
        "xref\n0 5\n0000000000 65535 f \n"
        "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";

    Bytes pdf(pdf_head.begin(), pdf_head.end());
    std::uint32_t lcg = 0x1234ABCDu;
    for (std::size_t i = 0; i < 512 * 1024; ++i) {
        lcg = lcg * 1664525u + 1013904223u; // bytes pseudo-aleatorios cobrindo 0x00..0xFF
        pdf.push_back(static_cast<std::uint8_t>(lcg >> 24));
    }
    pdf.insert(pdf.end(), pdf_tail.begin(), pdf_tail.end());

    fs::path src_pdf = src_dir / "manual_tecnico.pdf";
    write_bytes(src_pdf, pdf);

    paping::net::FileHashes source_hashes;
    std::string err;
    ASSERT_TRUE(paping::net::compute_file_hashes(src_pdf, source_hashes, err)) << err;

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<paping::net::PeerInfo> peer_promise;
    auto peer_future = peer_promise.get_future();
    server.set_on_peer_connected([&peer_promise](std::shared_ptr<paping::net::TlsSession>, const paping::net::PeerInfo& info) {
        peer_promise.set_value(info);
    });

    paping::net::FileReceiver receiver(downloads, true);
    std::string prompted_name;
    std::uint64_t prompted_size = 0;
    receiver.set_on_file_accept([&](const std::string& name, std::uint64_t bytes) -> bool {
        prompted_name = name;
        prompted_size = bytes;
        return true; // Destinatario aceita ("Y")
    });

    std::promise<fs::path> saved_promise;
    auto saved_future = saved_promise.get_future();
    receiver.set_on_file_completed([&saved_promise](const fs::path& p, std::uint64_t) { saved_promise.set_value(p); });

    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    auto stats = std::make_shared<paping::net::FileTransferStats>();
    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &src_pdf, &stats](const paping::net::PeerInfo&) {
        std::string send_err;
        bool started = paping::net::async_send_file(client.session(), src_pdf, send_err, {}, 64 * 1024, 0, {}, stats);
        EXPECT_TRUE(started) << send_err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    // Endereco local: a transferencia ocorre inteiramente dentro da rede fechada, sem internet
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(peer_future.wait_for(3s), std::future_status::ready);
    auto peer = peer_future.get();
    EXPECT_EQ(peer.ip, "127.0.0.1");
    EXPECT_EQ(peer.tls_version, "TLSv1.3");

    ASSERT_EQ(saved_future.wait_for(10s), std::future_status::ready);
    fs::path saved = saved_future.get();

    // Prompt interativo (US-17) recebeu nome e tamanho corretos
    EXPECT_EQ(prompted_name, "manual_tecnico.pdf");
    EXPECT_EQ(prompted_size, pdf.size());

    // PDF salvo em Downloads, identico byte a byte, com estrutura PDF preservada
    EXPECT_EQ(saved, downloads / "manual_tecnico.pdf");
    Bytes received;
    ASSERT_TRUE(paping::net::read_binary_file(saved, received, err)) << err;
    ASSERT_EQ(received.size(), pdf.size());
    EXPECT_EQ(received, pdf);
    EXPECT_EQ(std::string(received.begin(), received.begin() + 5), "%PDF-");
    EXPECT_EQ(std::string(received.end() - 6, received.end()), "%%EOF\n");

    // Integridade fim-a-fim (US-22): remetente, receptor e arquivo original possuem os mesmos hashes
    EXPECT_TRUE(receiver.last_hash_verified());
    EXPECT_EQ(stats->hashes.md5, source_hashes.md5);
    EXPECT_EQ(stats->hashes.sha256, source_hashes.sha256);
    EXPECT_EQ(receiver.last_file_hashes().md5, source_hashes.md5);
    EXPECT_EQ(receiver.last_file_hashes().sha256, source_hashes.sha256);
    EXPECT_FALSE(paping::net::has_residual_temp_files(downloads));

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// -----------------------------------------------------------------------------
// [US-08] Nenhuma requisicao externa na inicializacao
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US08_NoExternalRequestsOnStartup) {
    namespace fs = std::filesystem;

    // 1. Auditoria dinamica: inicializar contextos, cliente e servidor nao agenda nenhuma operacao de rede
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsClient client(io_ctx, client_ssl);
    // Nenhuma resolucao DNS ou conexao foi enfileirada: so ocorrem por acao explicita do usuario
    EXPECT_EQ(io_ctx.poll(), 0u);
    EXPECT_FALSE(client.is_connected());
    EXPECT_EQ(client.session(), nullptr);

    io_ctx.restart();
    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    EXPECT_TRUE(server.is_listening());
    // Apenas o accept passivo fica pendente; nenhum handler executa sem um peer da LAN chegar
    EXPECT_EQ(io_ctx.run_for(200ms), 0u);
    server.stop();
    io_ctx.restart();
    io_ctx.poll(); // drena o accept abortado

    // 2. Auditoria estatica: o codigo de producao nao contem nenhuma API/endereco de requisicao externa
    fs::path project_root = certs_dir.parent_path().parent_path().parent_path();
    ASSERT_TRUE(fs::exists(project_root / "src" / "main.cpp")) << project_root.string();

    const std::vector<std::string> forbidden = {
        "http://", "https://", "curl", "winhttp", "internetopen", "urldownloadtofile",
        "gethostbyname", "getaddrinfo", "boost/beast", "nsurlsession", "8.8.8.8", "1.1.1.1"
    };

    std::size_t scanned = 0;
    for (const auto& dir : {project_root / "src", project_root / "include"}) {
        for (const auto& entry : fs::recursive_directory_iterator(dir)) {
            if (!entry.is_regular_file()) continue;
            auto ext = entry.path().extension().string();
            if (ext != ".cpp" && ext != ".hpp" && ext != ".h") continue;

            std::ifstream ifs(entry.path(), std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            std::transform(content.begin(), content.end(), content.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            ++scanned;

            for (const auto& token : forbidden) {
                EXPECT_EQ(content.find(token), std::string::npos)
                    << "Requisicao externa suspeita '" << token << "' em " << entry.path().string();
            }

            // Resolucao de nomes so pode existir no cliente (acionado pelo usuario ao digitar o IP do servidor)
            if (content.find("async_resolve") != std::string::npos) {
                EXPECT_EQ(entry.path().filename(), "tls_client.cpp") << entry.path().string();
            }
        }
    }
    EXPECT_GE(scanned, 10u);
}

// -----------------------------------------------------------------------------
// [US-23] Auditoria do contexto: TLS 1.3 e o unico protocolo possivel
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US23_TLS13_ContextAudit_Approved) {
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    const std::set<std::string> allowed = {
        "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"
    };

    auto server_report = paping::net::TlsContextFactory::audit_context(server_ssl);
    auto client_report = paping::net::TlsContextFactory::audit_context(client_ssl);

    for (const auto* report : {&server_report, &client_report}) {
        EXPECT_TRUE(report->tls13_only) << report->summary();
        EXPECT_EQ(report->min_proto_version, TLS1_3_VERSION);
        EXPECT_EQ(report->max_proto_version, TLS1_3_VERSION);
        EXPECT_TRUE(report->legacy_protocols_disabled);
        EXPECT_TRUE(report->peer_verification_enabled);
        EXPECT_TRUE(report->only_aead_ciphersuites);
        ASSERT_FALSE(report->tls13_ciphersuites.empty());
        for (const auto& suite : report->tls13_ciphersuites) {
            EXPECT_TRUE(allowed.count(suite) == 1) << "Cipher fora da politica: " << suite;
        }
        EXPECT_NE(report->summary().find("APROVADO"), std::string::npos);
    }
    // mTLS estrito: o servidor recusa clientes sem certificado
    EXPECT_TRUE(server_report.fail_if_no_peer_cert);
}

// -----------------------------------------------------------------------------
// [US-23] Sessao real negocia TLS 1.3 com cipher AEAD nos dois lados
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US23_NegotiatedSession_IsTLS13_WithAEADCipher) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<paping::net::PeerInfo> server_side, client_side;
    auto fut_server = server_side.get_future();
    auto fut_client = client_side.get_future();

    server.set_on_peer_connected([&server_side](std::shared_ptr<paping::net::TlsSession>, const paping::net::PeerInfo& info) {
        server_side.set_value(info);
    });
    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client_side](const paping::net::PeerInfo& info) { client_side.set_value(info); });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_server.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(fut_client.wait_for(3s), std::future_status::ready);
    auto s = fut_server.get();
    auto c = fut_client.get();

    const std::set<std::string> allowed = {
        "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"
    };
    EXPECT_EQ(s.tls_version, "TLSv1.3");
    EXPECT_EQ(c.tls_version, "TLSv1.3");
    EXPECT_TRUE(allowed.count(s.cipher_suite) == 1) << s.cipher_suite;
    EXPECT_EQ(s.cipher_suite, c.cipher_suite);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// [US-23] Cliente legado TLS 1.2 (mesmo com certificado valido) e rejeitado; servidor segue ativo
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US23_TLS12_Client_Rejected_ServerSurvives) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<bool> rejected;
    auto fut_rejected = rejected.get_future();
    std::atomic<bool> rejected_set{false};
    server.set_on_handshake_failed([&](const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&) {
        if (!rejected_set.exchange(true)) rejected.set_value(true);
    });
    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>&) {
        session->send("PONG TLS13");
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    // Cliente legado restrito a TLS 1.2, com certificado assinado pela CA correta
    boost::asio::io_context legacy_io;
    boost::asio::ssl::context legacy_ctx(boost::asio::ssl::context::tls_client);
    ASSERT_EQ(SSL_CTX_set_min_proto_version(legacy_ctx.native_handle(), TLS1_2_VERSION), 1);
    ASSERT_EQ(SSL_CTX_set_max_proto_version(legacy_ctx.native_handle(), TLS1_2_VERSION), 1);
    legacy_ctx.load_verify_file(ca_cert.string());
    legacy_ctx.use_certificate_chain_file(client_cert.string());
    legacy_ctx.use_private_key_file(client_key.string(), boost::asio::ssl::context::pem);
    legacy_ctx.set_verify_mode(boost::asio::ssl::verify_peer);

    boost::asio::ssl::stream<boost::asio::ip::tcp::socket> legacy_stream(legacy_io, legacy_ctx);
    boost::system::error_code ec;
    legacy_stream.lowest_layer().connect(
        boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), port), ec);
    ASSERT_FALSE(ec) << ec.message();
    legacy_stream.handshake(boost::asio::ssl::stream_base::client, ec);
    EXPECT_TRUE(ec) << "Handshake TLS 1.2 NAO deveria ser aceito";

    ASSERT_EQ(fut_rejected.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(server.is_listening());
    legacy_stream.lowest_layer().close(ec);

    // O servidor continua atendendo normalmente clientes TLS 1.3 legitimos
    std::promise<std::string> legit;
    auto fut_legit = legit.get_future();
    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client](const paping::net::PeerInfo&) { client.send("PING"); });
    client.set_on_data_received([&legit](const std::vector<std::uint8_t>& data) {
        legit.set_value(std::string(data.begin(), data.end()));
    });
    client.async_connect("127.0.0.1", port);
    ASSERT_EQ(fut_legit.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_legit.get(), "PONG TLS13");

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// -----------------------------------------------------------------------------
// [US-23] Cliente PaPing recusa servidor que so oferece TLS 1.2 (downgrade bloqueado)
// -----------------------------------------------------------------------------
TEST_F(MtlsTransportTest, Test_US23_TLS12_Server_RejectedByClient) {
    // Servidor legado restrito a TLS 1.2 com certificado valido da CA
    boost::asio::io_context legacy_io;
    boost::asio::ssl::context legacy_ctx(boost::asio::ssl::context::tls_server);
    ASSERT_EQ(SSL_CTX_set_min_proto_version(legacy_ctx.native_handle(), TLS1_2_VERSION), 1);
    ASSERT_EQ(SSL_CTX_set_max_proto_version(legacy_ctx.native_handle(), TLS1_2_VERSION), 1);
    legacy_ctx.load_verify_file(ca_cert.string());
    legacy_ctx.use_certificate_chain_file(server_cert.string());
    legacy_ctx.use_private_key_file(server_key.string(), boost::asio::ssl::context::pem);

    boost::asio::ip::tcp::acceptor acceptor(
        legacy_io, boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    std::uint16_t port = acceptor.local_endpoint().port();

    std::promise<bool> legacy_handshake_ok;
    auto fut_legacy = legacy_handshake_ok.get_future();
    std::thread legacy_thread([&]() {
        boost::asio::ssl::stream<boost::asio::ip::tcp::socket> stream(legacy_io, legacy_ctx);
        boost::system::error_code aec;
        acceptor.accept(stream.lowest_layer(), aec);
        if (aec) {
            legacy_handshake_ok.set_value(false);
            return;
        }
        boost::system::error_code hec;
        stream.handshake(boost::asio::ssl::stream_base::server, hec);
        legacy_handshake_ok.set_value(!hec);
        stream.lowest_layer().close(hec);
    });

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);
    paping::net::TlsClient client(io_ctx, client_ssl);

    std::promise<bool> client_failed;
    auto fut_failed = client_failed.get_future();
    std::atomic<bool> failed_set{false};
    std::atomic<bool> connected{false};
    client.set_on_handshake_failed([&](const boost::system::error_code&, const boost::asio::ip::tcp::endpoint&) {
        if (!failed_set.exchange(true)) client_failed.set_value(true);
    });
    client.set_on_connected([&connected](const paping::net::PeerInfo&) { connected.store(true); });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port, 2000ms);

    ASSERT_EQ(fut_failed.wait_for(5s), std::future_status::ready);
    EXPECT_TRUE(fut_failed.get());
    EXPECT_FALSE(connected.load());
    EXPECT_FALSE(client.is_connected());

    ASSERT_EQ(fut_legacy.wait_for(5s), std::future_status::ready);
    EXPECT_FALSE(fut_legacy.get()) << "O servidor TLS 1.2 nao deveria completar o handshake";

    client.disconnect();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    if (legacy_thread.joinable()) legacy_thread.join();
}

// -----------------------------------------------------------------------------
// [US-03] Teste 1: Se o input for um IP literal valido, nao consulta JSON
// -----------------------------------------------------------------------------
TEST(AliasResolverTest, ValidIP_ReturnsDirectlyWithoutJson) {
    EXPECT_TRUE(paping::common::is_valid_ip_address("192.168.1.10"));
    EXPECT_TRUE(paping::common::is_valid_ip_address("127.0.0.1"));
    EXPECT_TRUE(paping::common::is_valid_ip_address("::1"));

    EXPECT_EQ(paping::common::resolve_alias_or_ip("192.168.1.10"), "192.168.1.10");
    EXPECT_EQ(paping::common::resolve_alias_or_ip("  10.0.0.1  "), "10.0.0.1");
}

// -----------------------------------------------------------------------------
// [US-03] Teste 2: Resolucao de nome/alias via arquivo JSON
// -----------------------------------------------------------------------------
TEST(AliasResolverTest, ResolvesAliasFromJsonFile) {
    namespace fs = std::filesystem;
    fs::path temp_json = fs::temp_directory_path() / "test_aliases_paping.json";

    {
        std::ofstream out(temp_json);
        out << "{\n"
            << "  \"Lap\": \"192.168.1.15\",\n"
            << "  \"NAS_Storage\": \"192.168.1.200\",\n"
            << "  \"Lab\": \"10.0.1.5\"\n"
            << "}\n";
    }

    EXPECT_FALSE(paping::common::is_valid_ip_address("Lap"));
    EXPECT_EQ(paping::common::resolve_alias_or_ip("Lap", temp_json.string()), "192.168.1.15");
    EXPECT_EQ(paping::common::resolve_alias_or_ip("  NAS_Storage  ", temp_json.string()), "192.168.1.200");
    EXPECT_EQ(paping::common::resolve_alias_or_ip("Lab", temp_json.string()), "10.0.1.5");

    // Alias nao cadastrado retorna o proprio input como fallback
    EXPECT_EQ(paping::common::resolve_alias_or_ip("Desconhecido", temp_json.string()), "Desconhecido");

    fs::remove(temp_json);
}

// =============================================================================
// [US-04] Entrada e Validacao Estruturada de Payloads em Formato JSON
// =============================================================================

TEST(JsonPayloadTest, ValidStructuredPayload_AndStandardEnvelopeMetadata) {
    using namespace paping::common;

    // 1. Payload generico simples (objeto JSON valido)
    auto simple = parse_and_validate_json(R"(  { "action": "summarize", "tokens": 256 }  )");
    ASSERT_TRUE(simple.valid) << simple.error_message;
    EXPECT_EQ(simple.error_code, JsonValidationError::None);
    EXPECT_EQ(simple.payload.document.at("action"), "summarize");
    EXPECT_EQ(simple.payload.document.at("tokens"), 256);
    EXPECT_EQ(simple.payload.depth, 2u);
    EXPECT_EQ(simple.payload.node_count, 3u);
    EXPECT_FALSE(simple.payload.canonical_json.empty());

    // 2. Envelope estruturado completo de agentes IA
    const std::string envelope = R"({
        "agent_id": "planner-01",
        "target_agent": "executor-02",
        "type": "task",
        "correlation_id": "req-9981",
        "timestamp": "2026-12-03T19:40:00Z",
        "priority": "high",
        "payload": { "prompt": "Auditar logs da LAN", "steps": [1, 2, 3] },
        "metadata": { "model": "local-llm", "temperature": 0.2 }
    })";

    auto full = parse_and_validate_json(envelope, JsonValidationOptions::strict_agent_envelope());
    ASSERT_TRUE(full.valid) << full.error_message;
    ASSERT_TRUE(full.payload.agent_id.has_value());
    EXPECT_EQ(*full.payload.agent_id, "planner-01");
    ASSERT_TRUE(full.payload.target_agent.has_value());
    EXPECT_EQ(*full.payload.target_agent, "executor-02");
    ASSERT_TRUE(full.payload.type.has_value());
    EXPECT_EQ(*full.payload.type, "task");
    ASSERT_TRUE(full.payload.correlation_id.has_value());
    EXPECT_EQ(*full.payload.correlation_id, "req-9981");
    EXPECT_GE(full.payload.depth, 4u);

    // Higiene de RAM (US-23): clear_sensitive limpa dados da memoria
    full.payload.clear_sensitive();
    EXPECT_TRUE(full.payload.canonical_json.empty());
    EXPECT_FALSE(full.payload.agent_id.has_value());
    EXPECT_TRUE(full.payload.document.is_null());
}

TEST(JsonPayloadTest, RejectsMalformedEmptyNullByteAndNonObjectRoot) {
    using namespace paping::common;

    // Entrada vazia ou apenas espacos
    auto r_empty = parse_and_validate_json("   \t\n  ");
    EXPECT_FALSE(r_empty.valid);
    EXPECT_EQ(r_empty.error_code, JsonValidationError::EmptyInput);

    // JSON sintaticamente malformado / truncado
    auto r_syntax = parse_and_validate_json(R"({"agent_id": "a1", "payload": [1, 2,)");
    EXPECT_FALSE(r_syntax.valid);
    EXPECT_EQ(r_syntax.error_code, JsonValidationError::SyntaxError);

    // Lixo apos o objeto JSON
    auto r_trailing = parse_and_validate_json(R"({"ok": true} lixo_extra)");
    EXPECT_FALSE(r_trailing.valid);
    EXPECT_EQ(r_trailing.error_code, JsonValidationError::SyntaxError);

    // Byte nulo embutido
    std::string with_nul = std::string(R"({"key": "va)") + '\0' + R"(l"})";
    auto r_nul = parse_and_validate_json(with_nul);
    EXPECT_FALSE(r_nul.valid);
    EXPECT_EQ(r_nul.error_code, JsonValidationError::ContainsNullByte);

    // Raiz nao-objeto (array, string, numero, booleano, null)
    for (const char* non_obj : {"[1, 2, 3]", "\"texto\"", "42", "true", "null"}) {
        auto r = parse_and_validate_json(non_obj);
        EXPECT_FALSE(r.valid) << "Deveria rejeitar raiz nao-objeto: " << non_obj;
        EXPECT_EQ(r.error_code, JsonValidationError::InvalidRootType);
    }

    // Objeto vazio rejeitado por padrao (mas aceito se politica permitir)
    auto r_empty_obj = parse_and_validate_json("{}");
    EXPECT_FALSE(r_empty_obj.valid);
    EXPECT_EQ(r_empty_obj.error_code, JsonValidationError::EmptyObject);

    auto allow_empty_opts = JsonValidationOptions::standard();
    allow_empty_opts.allow_empty_object = true;
    EXPECT_TRUE(parse_and_validate_json("{}", allow_empty_opts).valid);
}

TEST(JsonPayloadTest, EnforcesSecurityLimits_SizeDepthAndNodeCount) {
    using namespace paping::common;

    // 1. Limite de tamanho em bytes
    JsonValidationOptions small_limit = JsonValidationOptions::standard();
    small_limit.max_bytes = 32;
    auto r_big = parse_and_validate_json(R"({"mensagem": "este payload ultrapassa trinta e dois bytes"})", small_limit);
    EXPECT_FALSE(r_big.valid);
    EXPECT_EQ(r_big.error_code, JsonValidationError::PayloadTooLarge);

    // 2. Limite de profundidade (protecao anti-DoS antes do parser recursivo)
    std::string deep;
    for (int i = 0; i < 64; ++i) deep += R"({"a":)";
    deep += "1";
    for (int i = 0; i < 64; ++i) deep += "}";
    auto r_deep = parse_and_validate_json(deep);
    EXPECT_FALSE(r_deep.valid);
    EXPECT_EQ(r_deep.error_code, JsonValidationError::MaxDepthExceeded);

    // 3. Limite de nos/chaves
    JsonValidationOptions node_limit = JsonValidationOptions::standard();
    node_limit.max_nodes = 5;
    auto r_nodes = parse_and_validate_json(R"({"a":1,"b":2,"c":3,"d":4,"e":5,"f":6})", node_limit);
    EXPECT_FALSE(r_nodes.valid);
    EXPECT_EQ(r_nodes.error_code, JsonValidationError::MaxNodesExceeded);
}

TEST(JsonPayloadTest, ValidatesStandardFieldsStrictEnvelopeAndCustomRules) {
    using namespace paping::common;

    // Tipos invalidos em campos padrao do envelope
    EXPECT_EQ(parse_and_validate_json(R"({"agent_id": 123})").error_code, JsonValidationError::InvalidFieldType);
    EXPECT_EQ(parse_and_validate_json(R"({"agent_id": "   "})").error_code, JsonValidationError::InvalidFieldValue);
    EXPECT_EQ(parse_and_validate_json(R"({"priority": "urgente"})").error_code, JsonValidationError::InvalidFieldValue);
    EXPECT_EQ(parse_and_validate_json(R"({"priority": 99})").error_code, JsonValidationError::InvalidFieldValue);
    EXPECT_EQ(parse_and_validate_json(R"({"timestamp": -5})").error_code, JsonValidationError::InvalidFieldType);
    EXPECT_EQ(parse_and_validate_json(R"({"payload": null})").error_code, JsonValidationError::InvalidFieldValue);
    EXPECT_EQ(parse_and_validate_json(R"({"metadata": [1, 2]})").error_code, JsonValidationError::InvalidFieldType);
    EXPECT_TRUE(parse_and_validate_json(R"({"priority": 5, "timestamp": 1733265600})").valid);

    // Politica estrita exige agent_id, type e payload
    auto strict_opts = JsonValidationOptions::strict_agent_envelope();
    auto r_missing = parse_and_validate_json(R"({"agent_id": "ai-1", "type": "query"})", strict_opts);
    EXPECT_FALSE(r_missing.valid);
    EXPECT_EQ(r_missing.error_code, JsonValidationError::MissingRequiredField);

    // Regras customizadas escalaveis (ex: schema de dominio especifico)
    JsonValidationOptions custom_opts = JsonValidationOptions::standard();
    custom_opts.field_rules = {
        JsonFieldRule{"workflow", JsonValueType::NonEmptyString, true, 64},
        JsonFieldRule{"retries",  JsonValueType::Integer,        true, 0},
        JsonFieldRule{"dry_run",  JsonValueType::Boolean,        false, 0}
    };
    EXPECT_TRUE(parse_and_validate_json(R"({"workflow": "etl-lan", "retries": 3, "dry_run": false})", custom_opts).valid);
    EXPECT_EQ(
        parse_and_validate_json(R"({"workflow": "etl-lan", "retries": "tres"})", custom_opts).error_code,
        JsonValidationError::InvalidFieldType
    );
    EXPECT_EQ(
        parse_and_validate_json(R"({"workflow": "", "retries": 1})", custom_opts).error_code,
        JsonValidationError::InvalidFieldValue
    );
}

TEST(JsonPayloadTest, InputFromFileStreamAndUnifiedCliArgument) {
    namespace fs = std::filesystem;
    using namespace paping::common;

    fs::path temp_file = fs::temp_directory_path() / "paping_test_us04_payload.json";
    {
        std::ofstream ofs(temp_file, std::ios::binary);
        ofs << R"({"agent_id":"agent-file","type":"report","payload":{"ok":true}})";
    }

    // Entrada via arquivo (@arquivo.json)
    auto from_file = parse_json_input_argument("@" + temp_file.string(), JsonValidationOptions::strict_agent_envelope());
    ASSERT_TRUE(from_file.valid) << from_file.error_message;
    EXPECT_EQ(*from_file.payload.agent_id, "agent-file");

    // Arquivo inexistente
    auto missing_file = load_and_validate_json_file(temp_file.parent_path() / "nao_existe_us04.json");
    EXPECT_FALSE(missing_file.valid);
    EXPECT_EQ(missing_file.error_code, JsonValidationError::FileReadError);

    // Entrada via stream ("-" simulando STDIN/pipe)
    std::istringstream iss(R"({"agent_id":"agent-stdin","type":"event","payload":[10,20]})");
    auto from_stream = parse_json_input_argument("-", JsonValidationOptions::strict_agent_envelope(), &iss);
    ASSERT_TRUE(from_stream.valid) << from_stream.error_message;
    EXPECT_EQ(*from_stream.payload.agent_id, "agent-stdin");

    // Stream excedendo o limite de bytes e interrompido com seguranca
    JsonValidationOptions tiny = JsonValidationOptions::standard();
    tiny.max_bytes = 24;
    std::istringstream big_iss(R"({"data":"conteudo_muito_maior_que_o_limite_definido"})");
    auto over_stream = read_and_validate_json_stream(big_iss, tiny);
    EXPECT_FALSE(over_stream.valid);
    EXPECT_EQ(over_stream.error_code, JsonValidationError::PayloadTooLarge);

    fs::remove(temp_file);
}

TEST_F(MtlsTransportTest, Test_US04_StructuredJsonPayload_OverMtls_HappyAndSadPath) {
    using namespace paping::common;

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    std::uint16_t port = server.local_port();

    std::promise<std::string> server_received_agent;
    auto fut_server_agent = server_received_agent.get_future();
    std::atomic<bool> agent_set{false};

    server.set_on_data_received([&](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        ASSERT_TRUE(is_json_payload_frame(data));
        auto decoded = decode_and_validate_json_frame(data, JsonValidationOptions::strict_agent_envelope());
        if (decoded.valid) {
            if (!agent_set.exchange(true)) {
                server_received_agent.set_value(*decoded.payload.agent_id);
            }
            auto ack = make_json_ack_frame(true, "Entregue", decoded.payload.correlation_id);
            session->send(ack.data(), ack.size());
            decoded.payload.clear_sensitive();
        } else {
            auto nack = make_json_ack_frame(false, decoded.error_message, std::nullopt, decoded.error_code);
            session->send(nack.data(), nack.size());
        }
    });

    // 1. Caminho Feliz: payload JSON validado enviado sobre mTLS e confirmado via ACK estruturado
    auto valid_res = parse_and_validate_json(
        R"({"agent_id":"ia-orchestrator","type":"command","correlation_id":"corr-42","payload":{"op":"sync"}})",
        JsonValidationOptions::strict_agent_envelope()
    );
    ASSERT_TRUE(valid_res.valid) << valid_res.error_message;
    auto valid_frame = encode_json_payload_frame(valid_res.payload);

    std::promise<nlohmann::json> first_ack_promise;
    auto first_ack_future = first_ack_promise.get_future();
    std::promise<nlohmann::json> second_ack_promise;
    auto second_ack_future = second_ack_promise.get_future();
    std::atomic<int> reply_count{0};

    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&](const paping::net::PeerInfo&) {
        client.send(valid_frame.data(), valid_frame.size());
    });
    client.set_on_data_received([&](const std::vector<std::uint8_t>& data) {
        auto ack = decode_and_validate_json_frame(data);
        ASSERT_TRUE(ack.valid) << ack.error_message;
        int n = ++reply_count;
        if (n == 1) {
            first_ack_promise.set_value(ack.payload.document);
            // 2. Caminho Triste na rede: frame 0x08 contendo JSON corrompido e rejeitado sem derrubar o servidor
            const std::string broken = "{json_quebrado";
            std::vector<std::uint8_t> bad_frame(1 + broken.size());
            bad_frame[0] = JSON_PAYLOAD_FRAME_TAG;
            std::memcpy(bad_frame.data() + 1, broken.data(), broken.size());
            client.send(bad_frame.data(), bad_frame.size());
        } else if (n == 2) {
            second_ack_promise.set_value(ack.payload.document);
        }
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_server_agent.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_server_agent.get(), "ia-orchestrator");

    ASSERT_EQ(first_ack_future.wait_for(3s), std::future_status::ready);
    auto ack1 = first_ack_future.get();
    EXPECT_EQ(ack1.at("status"), "ok");
    EXPECT_EQ(ack1.at("correlation_id"), "corr-42");

    ASSERT_EQ(second_ack_future.wait_for(3s), std::future_status::ready);
    auto ack2 = second_ack_future.get();
    EXPECT_EQ(ack2.at("status"), "error");
    EXPECT_EQ(ack2.at("error_code"), "syntax_error");
    EXPECT_TRUE(server.is_listening());

    valid_res.payload.clear_sensitive();
    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}



// =============================================================================
// [US-21] Leitura da entrada padrao STDIN (KAN-52) e Exit Codes (KAN-53)
// =============================================================================
TEST(US21_StdinAndExitCodeTest, Test_US21_StdinReader_And_ExitCodes) {
    using namespace paping::common;

    // 1. Leitura completa ate EOF com remocao opcional de quebra de linha final
    std::istringstream iss_ok("{\"agent_id\":\"cli-1\",\"type\":\"ping\",\"payload\":1}\r\n");
    auto res_ok = read_stdin_all(iss_ok, DEFAULT_STDIN_MAX_BYTES, true);
    ASSERT_TRUE(res_ok.ok) << res_ok.error_message;
    EXPECT_TRUE(res_ok.eof_reached);
    EXPECT_FALSE(res_ok.truncated);
    EXPECT_EQ(res_ok.data, "{\"agent_id\":\"cli-1\",\"type\":\"ping\",\"payload\":1}");

    // 2. STDIN vazio retorna erro claro
    std::istringstream iss_empty("");
    auto res_empty = read_stdin_all(iss_empty, DEFAULT_STDIN_MAX_BYTES, false);
    EXPECT_FALSE(res_empty.ok);
    EXPECT_FALSE(res_empty.error_message.empty());

    // 3. Protecao contra estouro de memoria: interrompe quando excede max_bytes
    std::istringstream iss_big(std::string(5000, 'A'));
    auto res_big = read_stdin_all(iss_big, 4096, false);
    EXPECT_FALSE(res_big.ok);
    EXPECT_TRUE(res_big.truncated);

    // 4. Leitura linha-a-linha normalizando CRLF (usada no tunel persistente)
    std::istringstream iss_lines("linha1\r\nlinha2\n");
    std::string line, err;
    ASSERT_TRUE(read_stdin_line(iss_lines, line, 1024, err));
    EXPECT_EQ(line, "linha1");
    ASSERT_TRUE(read_stdin_line(iss_lines, line, 1024, err));
    EXPECT_EQ(line, "linha2");
    EXPECT_FALSE(read_stdin_line(iss_lines, line, 1024, err));
    EXPECT_TRUE(err.empty()); // EOF normal sem erro

    // 5. Padronizacao de ExitCode (0 = sucesso, >0 = erro)
    EXPECT_EQ(to_exit_status(ExitCode::Success), 0);
    EXPECT_GT(to_exit_status(ExitCode::NetworkOrTlsError), 0);
    EXPECT_GT(to_exit_status(ExitCode::CliOrValidationError), 0);
    EXPECT_GT(to_exit_status(ExitCode::StdinIoError), 0);
    EXPECT_GT(to_exit_status(ExitCode::SecurityAuditError), 0);
}

// =============================================================================
// [US-04 KAN-48] Parser CLI (Argparse) com suporte a modo silencioso (--silent)
// =============================================================================
TEST(US04_CliArgparseTest, Test_US04_CliArgparse_And_SilentMode) {
    using namespace paping::common;

    // 1. Sem argumentos -> Interactive
    {
        auto opts = parse_cli_args(std::vector<std::string>{});
        EXPECT_TRUE(opts.valid);
        EXPECT_EQ(opts.mode, CliMode::Interactive);
        EXPECT_FALSE(opts.silent);
    }

    // 2. --send com flags em ordem variada, --silent/-s e --stdin
    {
        auto opts = parse_cli_args({"-s", "--port", "9443", "--send", "--to", "nas-prod", "--stdin", "--strict-json"});
        EXPECT_TRUE(opts.valid) << opts.error_message;
        EXPECT_EQ(opts.mode, CliMode::SendJson);
        EXPECT_TRUE(opts.silent);
        EXPECT_TRUE(opts.strict_json);
        EXPECT_EQ(opts.target, "nas-prod");
        EXPECT_EQ(opts.port, 9443);
        EXPECT_EQ(opts.data_arg, "-");
        EXPECT_TRUE(opts.has_data);
    }

    // 3. --tunnel (US-20), --pipe (US-21) e --headless --storage (US-10)
    {
        auto opts = parse_cli_args({"--tunnel", "--to", "127.0.0.1", "--port", "8443", "--silent"});
        EXPECT_TRUE(opts.valid) << opts.error_message;
        EXPECT_EQ(opts.mode, CliMode::Tunnel);
        EXPECT_EQ(opts.target, "127.0.0.1");
        EXPECT_EQ(opts.port, 8443);
        EXPECT_TRUE(opts.silent);

        auto pipe_opts = parse_cli_args({"--to", "painel", "--pipe", "--port", "8443"});
        EXPECT_TRUE(pipe_opts.valid) << pipe_opts.error_message;
        EXPECT_EQ(pipe_opts.mode, CliMode::Pipe);
        EXPECT_EQ(pipe_opts.target, "painel");

        auto nas_opts = parse_cli_args({"--headless", "8443", "--storage", "/mnt/nas/backups"});
        EXPECT_TRUE(nas_opts.valid) << nas_opts.error_message;
        EXPECT_EQ(nas_opts.mode, CliMode::Headless);
        EXPECT_EQ(nas_opts.storage_dir, std::filesystem::path("/mnt/nas/backups"));
    }

    // 4. Erros de CLI retornam ExitCode > 0 (CliOrValidationError = 2) e preservam --silent
    {
        auto bad_port = parse_cli_args({"--silent", "--send", "--to", "127.0.0.1", "--data", "{}", "--port", "99999"});
        EXPECT_FALSE(bad_port.valid);
        EXPECT_TRUE(bad_port.silent);
        EXPECT_EQ(to_exit_status(bad_port.exit_code), 2);

        auto unknown = parse_cli_args({"--flag-inexistente"});
        EXPECT_FALSE(unknown.valid);
        EXPECT_EQ(to_exit_status(unknown.exit_code), 2);

        auto missing_val = parse_cli_args({"--send", "--to"});
        EXPECT_FALSE(missing_val.valid);
        EXPECT_EQ(to_exit_status(missing_val.exit_code), 2);
    }
}

// =============================================================================
// [US-20 KAN-54 / KAN-55] Tunel persistente Keep-Alive TCP sem re-handshake
// =============================================================================
TEST_F(MtlsTransportTest, Test_US20_PersistentTunnel_ZeroExtraHandshakesAndKeepAlive) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    std::atomic<int> server_handshakes{0};
    std::atomic<bool> server_keepalive{false};
    server.set_on_peer_connected([&](std::shared_ptr<paping::net::TlsSession> session, const paping::net::PeerInfo&) {
        ++server_handshakes;
        server_keepalive.store(session->is_keepalive_enabled());
    });

    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        if (paping::common::is_json_payload_frame(data)) {
            auto res = paping::common::decode_and_validate_json_frame(data);
            auto ack = paping::common::make_json_ack_frame(res.valid, res.valid ? "ok" : res.error_message,
                                                           res.payload.correlation_id, res.error_code);
            session->send(ack.data(), ack.size());
        }
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    std::promise<bool> connected_promise;
    auto connected_future = connected_promise.get_future();

    std::mutex ack_mtx;
    std::condition_variable ack_cv;
    int acks_received = 0;

    client.set_on_connected([&](const paping::net::PeerInfo&) {
        connected_promise.set_value(true);
    });
    client.set_on_data_received([&](const std::vector<std::uint8_t>& data) {
        if (paping::common::is_json_payload_frame(data)) {
            auto ack = paping::common::decode_and_validate_json_frame(data);
            if (ack.valid && ack.payload.document.value("status", "") == "ok") {
                std::lock_guard<std::mutex> lk(ack_mtx);
                ++acks_received;
                ack_cv.notify_all();
            }
        }
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(connected_future.wait_for(3s), std::future_status::ready);
    ASSERT_TRUE(connected_future.get());
    ASSERT_TRUE(client.session()->is_keepalive_enabled());

    // Envia loop continuo de comandos direcionais ("Frente", "Tras", "Esquerda") + JSON no mesmo tunel (< 50ms)
    const std::vector<std::string> robot_cmds = {"Frente", "Tras", "Esquerda", "Frente", "Direita"};
    constexpr int kTotalPayloads = 10;
    for (int i = 0; i < kTotalPayloads; ++i) {
        const std::string& cmd = robot_cmds[static_cast<std::size_t>(i) % robot_cmds.size()];
        auto parsed = paping::common::parse_and_validate_json(
            "{\"agent_id\":\"robot-ctrl\",\"type\":\"direction\",\"correlation_id\":\"seq-" +
            std::to_string(i) + "\",\"payload\":\"" + cmd + "\"}");
        ASSERT_TRUE(parsed.valid);
        auto frame = paping::common::encode_json_payload_frame(parsed.payload);

        auto t0 = std::chrono::steady_clock::now();
        int expected_acks = i + 1;
        client.send(frame.data(), frame.size());
        {
            std::unique_lock<std::mutex> lk(ack_mtx);
            ASSERT_TRUE(ack_cv.wait_for(lk, 5s, [&]() { return acks_received >= expected_acks; }));
        }
        auto rtt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
        EXPECT_LT(rtt_ms, 50) << "Latencia do comando #" << i << " excedeu 50ms: " << rtt_ms << "ms";
    }

    // Prova que apenas 1 conexao/handshake ocorreu para todos os 10 envios e Keep-Alive esta ativo
    EXPECT_TRUE(server_keepalive.load());
    EXPECT_EQ(server_handshakes.load(), 1);
    EXPECT_EQ(acks_received, kTotalPayloads);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// =============================================================================
// [US-20 KAN-55] TLS 1.3 Session Resumption elimina overhead pos-1a conexao
// =============================================================================
TEST_F(MtlsTransportTest, Test_US20_TLS13_SessionResumption_EliminatesPostFirstOverhead) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};

    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>&) {
        session->send("PONG");
    });

    paping::net::TlsClient client(io_ctx, client_ssl);

    // 1a conexao: handshake completo (nao retomada ainda), recebe PONG + NewSessionTicket TLS 1.3
    std::promise<bool> first_pong;
    auto fut1 = first_pong.get_future();
    client.set_on_connected([&client](const paping::net::PeerInfo& info) {
        EXPECT_FALSE(info.session_resumed);
        client.send("PING1");
    });
    client.set_on_data_received([&first_pong](const std::vector<std::uint8_t>&) {
        first_pong.set_value(true);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);
    ASSERT_EQ(fut1.wait_for(3s), std::future_status::ready);
    EXPECT_FALSE(client.was_last_session_resumed());

    // Desconecta (captura o ticket TLS 1.3) e reconecta no mesmo servidor
    client.disconnect();
    EXPECT_TRUE(client.has_cached_session());

    std::promise<bool> second_resumed;
    auto fut2 = second_resumed.get_future();
    std::promise<bool> second_pong;
    auto fut2_pong = second_pong.get_future();

    client.set_on_connected([&client, &second_resumed](const paping::net::PeerInfo& info) {
        second_resumed.set_value(info.session_resumed);
        client.send("PING2");
    });
    client.set_on_data_received([&second_pong](const std::vector<std::uint8_t>&) {
        second_pong.set_value(true);
    });

    client.async_connect("127.0.0.1", port);
    ASSERT_EQ(fut2.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(fut2.get()) << "A 2a conexao deveria reutilizar o Session Ticket TLS 1.3";
    EXPECT_TRUE(client.was_last_session_resumed());
    ASSERT_EQ(fut2_pong.wait_for(3s), std::future_status::ready);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// =============================================================================
// [US-15 KAN-45] Validar que nenhum artefato/ruido corrompe os WAVs finais
// =============================================================================
TEST_F(MtlsTransportTest, Test_US15_WavIntegrity_ZeroArtifactsOrNoise) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us15_wav_clean";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    // Constroi um WAV PCM 16-bit estereo 44.1 kHz valido (~350 KB, 2 segundos de senoide 440 Hz)
    constexpr std::uint16_t kChannels = 2;
    constexpr std::uint32_t kSampleRate = 44100;
    constexpr std::uint16_t kBitsPerSample = 16;
    constexpr std::uint32_t kFrames = 44100 * 2;
    constexpr std::uint32_t kDataSize = kFrames * kChannels * (kBitsPerSample / 8);
    constexpr std::uint32_t kRiffSize = 36 + kDataSize;

    auto write_le16 = [](std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
        buf[off] = static_cast<std::uint8_t>(v & 0xFF);
        buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFF);
    };
    auto write_le32 = [](std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
        buf[off] = static_cast<std::uint8_t>(v & 0xFF);
        buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFF);
        buf[off + 2] = static_cast<std::uint8_t>((v >> 16) & 0xFF);
        buf[off + 3] = static_cast<std::uint8_t>((v >> 24) & 0xFF);
    };

    std::vector<std::uint8_t> wav(44 + kDataSize);
    std::memcpy(wav.data(), "RIFF", 4);
    write_le32(wav, 4, kRiffSize);
    std::memcpy(wav.data() + 8, "WAVEfmt ", 8);
    write_le32(wav, 16, 16); // subchunk1 size (PCM)
    write_le16(wav, 20, 1);  // AudioFormat = 1 (PCM)
    write_le16(wav, 22, kChannels);
    write_le32(wav, 24, kSampleRate);
    write_le32(wav, 28, kSampleRate * kChannels * (kBitsPerSample / 8));
    write_le16(wav, 32, kChannels * (kBitsPerSample / 8));
    write_le16(wav, 34, kBitsPerSample);
    std::memcpy(wav.data() + 36, "data", 4);
    write_le32(wav, 40, kDataSize);

    std::vector<std::int16_t> expected_samples(kFrames * kChannels);
    for (std::uint32_t f = 0; f < kFrames; ++f) {
        double t = static_cast<double>(f) / static_cast<double>(kSampleRate);
        auto sample = static_cast<std::int16_t>(16000.0 * std::sin(2.0 * 3.141592653589793 * 440.0 * t));
        expected_samples[f * 2] = sample;
        expected_samples[f * 2 + 1] = static_cast<std::int16_t>(-sample);
        write_le16(wav, 44 + static_cast<std::size_t>(f) * 4, static_cast<std::uint16_t>(expected_samples[f * 2]));
        write_le16(wav, 44 + static_cast<std::size_t>(f) * 4 + 2, static_cast<std::uint16_t>(expected_samples[f * 2 + 1]));
    }

    fs::path src_wav = src_dir / "master_440hz.wav";
    {
        std::ofstream ofs(src_wav, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(wav.data()), static_cast<std::streamsize>(wav.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::promise<fs::path> saved_promise;
    auto saved_future = saved_promise.get_future();
    receiver.set_on_file_completed([&saved_promise](const fs::path& p, std::uint64_t) { saved_promise.set_value(p); });
    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });

    // Injeta corrupcao no chunk #2 na 1a tentativa para provar que mesmo sob ruido de rede o WAV final fica 100% puro
    auto stats = std::make_shared<paping::net::FileTransferStats>();
    paping::net::TlsClient client(io_ctx, client_ssl);
    client.set_on_connected([&client, &src_wav, &stats](const paping::net::PeerInfo&) {
        std::string err;
        auto mutator = [](std::uint32_t idx, std::uint32_t attempt, std::vector<std::uint8_t>& frame) {
            if (idx == 2 && attempt == 1 && frame.size() > 30) {
                frame[25] ^= 0xFF;
            }
        };
        EXPECT_TRUE(paping::net::async_send_file(client.session(), src_wav, err, {}, 64 * 1024, 0, mutator, stats)) << err;
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(saved_future.wait_for(10s), std::future_status::ready);
    fs::path out_wav = saved_future.get();

    std::vector<std::uint8_t> final_wav;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(out_wav, final_wav, read_err)) << read_err;
    ASSERT_EQ(final_wav.size(), wav.size());

    // Validacao estrutural RIFF/WAVE + comparacao amostra-a-amostra (0 artefatos/ruido)
    EXPECT_EQ(std::memcmp(final_wav.data(), "RIFF", 4), 0);
    EXPECT_EQ(std::memcmp(final_wav.data() + 8, "WAVEfmt ", 8), 0);
    EXPECT_EQ(std::memcmp(final_wav.data() + 36, "data", 4), 0);

    int max_sample_diff = 0;
    for (std::size_t i = 0; i < expected_samples.size(); ++i) {
        std::uint16_t raw_u16 = static_cast<std::uint16_t>(final_wav[44 + i * 2]) |
                                (static_cast<std::uint16_t>(final_wav[44 + i * 2 + 1]) << 8);
        auto got_sample = static_cast<std::int16_t>(raw_u16);
        int diff = std::abs(static_cast<int>(got_sample) - static_cast<int>(expected_samples[i]));
        if (diff > max_sample_diff) {
            max_sample_diff = diff;
        }
    }
    EXPECT_EQ(max_sample_diff, 0) << "Detectado ruido/artefato nas amostras PCM do WAV final";
    EXPECT_EQ(stats->chunks_retransmitted, 1u);
    EXPECT_TRUE(receiver.last_hash_verified());

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// =============================================================================
// [US-16 KAN-47] Multiplas quedas simuladas de rede em sequencia + retomada total
// =============================================================================
TEST_F(MtlsTransportTest, Test_US16_MultipleSimulatedNetworkDrops_ResumeToCompletion) {
    namespace fs = std::filesystem;
    fs::path temp_root = fs::temp_directory_path() / "paping_test_us16_multi_drop";
    fs::path src_dir = temp_root / "src";
    fs::path dst_dir = temp_root / "dst";
    fs::remove_all(temp_root);
    fs::create_directories(src_dir);
    fs::create_directories(dst_dir);

    constexpr std::size_t kChunkSz = 32 * 1024;
    constexpr std::size_t kTotalSz = 10 * kChunkSz; // 320 KB (10 chunks)
    std::vector<std::uint8_t> expected(kTotalSz);
    for (std::size_t i = 0; i < kTotalSz; ++i) {
        expected[i] = static_cast<std::uint8_t>((i * 61 + 17) & 0xFF);
    }
    fs::path src_file = src_dir / "multi_queda.bin";
    {
        std::ofstream ofs(src_file, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(expected.data()), static_cast<std::streamsize>(expected.size()));
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    paping::net::FileReceiver receiver(dst_dir);
    std::mutex rst_mtx;
    std::condition_variable rst_cv;
    std::vector<std::uint64_t> stop_points;

    std::promise<fs::path> completed_promise;
    auto completed_future = completed_promise.get_future();

    receiver.set_on_file_completed([&completed_promise](const fs::path& p, std::uint64_t) {
        completed_promise.set_value(p);
    });
    server.set_on_data_received([&receiver](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        receiver.handle_frame(session, data);
    });
    server.set_on_peer_interrupted([&](std::shared_ptr<paping::net::TlsSession>, const boost::system::error_code& ec, const std::string&) {
        std::uint64_t stopped = receiver.handle_tcp_rst_interruption(ec);
        std::lock_guard<std::mutex> lk(rst_mtx);
        stop_points.push_back(stopped);
        rst_cv.notify_all();
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });

    // Queda #1: derruba no chunk #2 (64 KB)
    paping::net::TlsClient c1(io_ctx, client_ssl);
    std::atomic<bool> drop1{false};
    c1.set_on_connected([&](const paping::net::PeerInfo&) {
        std::string err;
        auto mut = [&](std::uint32_t idx, std::uint32_t, std::vector<std::uint8_t>&) {
            if (idx == 2 && !drop1.exchange(true)) {
                if (auto s = c1.session()) {
                    boost::system::error_code ec;
                    s->lowest_layer().set_option(boost::asio::socket_base::linger(true, 0), ec);
                    s->lowest_layer().close(ec);
                }
            }
        };
        (void)paping::net::async_send_file(c1.session(), src_file, err, {}, kChunkSz, 0, mut);
    });
    c1.async_connect("127.0.0.1", port);
    {
        std::unique_lock<std::mutex> lk(rst_mtx);
        ASSERT_TRUE(rst_cv.wait_for(lk, 5s, [&]() { return stop_points.size() >= 1; }));
    }
    const std::uint64_t stop1 = stop_points[0];
    EXPECT_EQ(stop1, 2 * kChunkSz);

    // Queda #2: retoma de stop1 e derruba de novo no chunk #6 (192 KB)
    paping::net::TlsClient c2(io_ctx, client_ssl);
    std::atomic<bool> drop2{false};
    c2.set_on_connected([&](const paping::net::PeerInfo&) {
        std::string err;
        auto mut = [&](std::uint32_t idx, std::uint32_t, std::vector<std::uint8_t>&) {
            if (idx == 6 && !drop2.exchange(true)) {
                if (auto s = c2.session()) {
                    boost::system::error_code ec;
                    s->lowest_layer().set_option(boost::asio::socket_base::linger(true, 0), ec);
                    s->lowest_layer().close(ec);
                }
            }
        };
        (void)paping::net::async_send_file(c2.session(), src_file, err, {}, kChunkSz, stop1, mut);
    });
    c2.async_connect("127.0.0.1", port);
    {
        std::unique_lock<std::mutex> lk(rst_mtx);
        ASSERT_TRUE(rst_cv.wait_for(lk, 5s, [&]() { return stop_points.size() >= 2; }));
    }
    const std::uint64_t stop2 = stop_points[1];
    EXPECT_EQ(stop2, 6 * kChunkSz);

    // Retomada #3: conclui ate 100% com verificacao MD5/SHA256
    paping::net::TlsClient c3(io_ctx, client_ssl);
    c3.set_on_connected([&](const paping::net::PeerInfo&) {
        std::string err;
        EXPECT_TRUE(paping::net::async_send_file(c3.session(), src_file, err, {}, kChunkSz, stop2)) << err;
    });
    c3.async_connect("127.0.0.1", port);

    ASSERT_EQ(completed_future.wait_for(5s), std::future_status::ready);
    fs::path final_file = completed_future.get();

    std::vector<std::uint8_t> final_bytes;
    std::string read_err;
    ASSERT_TRUE(paping::net::read_binary_file(final_file, final_bytes, read_err)) << read_err;
    EXPECT_EQ(final_bytes, expected);
    EXPECT_TRUE(receiver.last_hash_verified());
    EXPECT_TRUE(server.is_listening());

    c1.disconnect();
    c2.disconnect();
    c3.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
    fs::remove_all(temp_root);
}

// =============================================================================
// [US-16 KAN-47] Queda simulada de um peer durante chat/JSON sem afetar outros peers
// =============================================================================
TEST_F(MtlsTransportTest, Test_US16_SimulatedDropDuringChatAndJson_ServerRemainsHealthy) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    std::promise<bool> rst_detected;
    auto fut_rst = rst_detected.get_future();
    std::atomic<bool> rst_once{false};

    server.set_on_peer_interrupted([&](std::shared_ptr<paping::net::TlsSession>, const boost::system::error_code&, const std::string&) {
        if (!rst_once.exchange(true)) {
            rst_detected.set_value(true);
        }
    });
    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& data) {
        if (paping::common::is_json_payload_frame(data)) {
            auto ack = paping::common::make_json_ack_frame(true, "entregue");
            session->send(ack.data(), ack.size());
        } else {
            session->send("ECHO:" + std::string(data.begin(), data.end()));
        }
    });

    // Peer saudavel conecta primeiro
    paping::net::TlsClient healthy(io_ctx, client_ssl);
    std::promise<bool> healthy_ready;
    auto fut_healthy_ready = healthy_ready.get_future();
    std::promise<std::string> healthy_echo;
    auto fut_healthy_echo = healthy_echo.get_future();

    healthy.set_on_connected([&](const paping::net::PeerInfo&) { healthy_ready.set_value(true); });
    healthy.set_on_data_received([&](const std::vector<std::uint8_t>& d) {
        healthy_echo.set_value(std::string(d.begin(), d.end()));
    });

    // Peer que sofrera queda abrupta no meio da sessao
    paping::net::TlsClient dropping(io_ctx, client_ssl);
    std::promise<bool> drop_ready;
    auto fut_drop_ready = drop_ready.get_future();
    std::promise<bool> drop_echoed;
    auto fut_drop_echoed = drop_echoed.get_future();
    dropping.set_on_connected([&](const paping::net::PeerInfo&) {
        drop_ready.set_value(true);
        dropping.send("MSG_ANTES_DA_QUEDA");
    });
    dropping.set_on_data_received([&](const std::vector<std::uint8_t>&) {
        drop_echoed.set_value(true);
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    healthy.async_connect("127.0.0.1", port);
    dropping.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_healthy_ready.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(fut_drop_ready.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(fut_drop_echoed.wait_for(3s), std::future_status::ready);

    // Simula queda fisica (TCP RST) do segundo peer
    {
        boost::system::error_code ec;
        dropping.session()->lowest_layer().set_option(boost::asio::socket_base::linger(true, 0), ec);
        dropping.session()->lowest_layer().close(ec);
    }

    ASSERT_EQ(fut_rst.wait_for(3s), std::future_status::ready);
    EXPECT_TRUE(server.is_listening());

    // Peer saudavel continua comunicando normalmente apos a queda do outro peer
    healthy.send("AINDA_ATIVO");
    ASSERT_EQ(fut_healthy_echo.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(fut_healthy_echo.get(), "ECHO:AINDA_ATIVO");

    dropping.disconnect();
    healthy.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// =============================================================================
// [US-05 KAN-8] Bloquear log ou gravacao de historico no OS
// =============================================================================
TEST_F(MtlsTransportTest, Test_US05_NoOsHistoryOrLogFilesCreated) {
    namespace fs = std::filesystem;
    fs::path project_root = certs_dir.parent_path().parent_path().parent_path();
    ASSERT_TRUE(fs::exists(project_root / "src" / "main.cpp"));

    // Garante que nenhum codigo de producao cria arquivos de log/historico de conversas no OS
    const std::vector<std::string> forbidden_log_tokens = {
        "std::ofstream", "chat.log", "history.txt", ".bash_history", ".zsh_history"
    };

    for (const auto& dir : {project_root / "src", project_root / "include"}) {
        for (const auto& entry : fs::recursive_directory_iterator(dir)) {
            if (!entry.is_regular_file()) continue;
            auto ext = entry.path().extension().string();
            if (ext != ".cpp" && ext != ".hpp" && ext != ".h") continue;

            std::ifstream ifs(entry.path(), std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            for (const auto& token : forbidden_log_tokens) {
                EXPECT_EQ(content.find(token), std::string::npos)
                    << "Gravacao de log/historico suspeita ('" << token << "') em " << entry.path().string();
            }
        }
    }
}

// =============================================================================
// [US-07 KAN-15] Fluxo bidirecional simultaneo sem perda de dados
// =============================================================================
TEST_F(MtlsTransportTest, Test_US07_BidirectionalFlow_NoDataLoss) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    constexpr int kMsgsPerDirection = 50;
    std::mutex srv_mtx, cli_mtx;
    std::condition_variable srv_cv, cli_cv;
    std::vector<std::string> srv_received;
    std::vector<std::string> cli_received;
    std::shared_ptr<paping::net::TlsSession> server_session;

    std::promise<bool> srv_ready;
    auto fut_srv_ready = srv_ready.get_future();

    server.set_on_peer_connected([&](std::shared_ptr<paping::net::TlsSession> s, const paping::net::PeerInfo&) {
        std::lock_guard<std::mutex> lk(srv_mtx);
        server_session = std::move(s);
        srv_ready.set_value(true);
    });
    server.set_on_data_received([&](std::shared_ptr<paping::net::TlsSession>, const std::vector<std::uint8_t>& d) {
        std::lock_guard<std::mutex> lk(srv_mtx);
        srv_received.emplace_back(d.begin(), d.end());
        srv_cv.notify_all();
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    std::promise<bool> cli_ready;
    auto fut_cli_ready = cli_ready.get_future();
    client.set_on_connected([&](const paping::net::PeerInfo&) { cli_ready.set_value(true); });
    client.set_on_data_received([&](const std::vector<std::uint8_t>& d) {
        std::lock_guard<std::mutex> lk(cli_mtx);
        cli_received.emplace_back(d.begin(), d.end());
        cli_cv.notify_all();
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);

    ASSERT_EQ(fut_srv_ready.wait_for(3s), std::future_status::ready);
    ASSERT_EQ(fut_cli_ready.wait_for(3s), std::future_status::ready);

    // Dispara 50 mensagens simultaneamente nas duas direcoes (full-duplex)
    std::thread cli_sender([&]() {
        for (int i = 0; i < kMsgsPerDirection; ++i) {
            client.send("C2S-" + std::to_string(i));
        }
    });
    std::thread srv_sender([&]() {
        for (int i = 0; i < kMsgsPerDirection; ++i) {
            server_session->send("S2C-" + std::to_string(i));
        }
    });
    cli_sender.join();
    srv_sender.join();

    {
        std::unique_lock<std::mutex> lk(srv_mtx);
        ASSERT_TRUE(srv_cv.wait_for(lk, 5s, [&]() { return static_cast<int>(srv_received.size()) == kMsgsPerDirection; }));
    }
    {
        std::unique_lock<std::mutex> lk(cli_mtx);
        ASSERT_TRUE(cli_cv.wait_for(lk, 5s, [&]() { return static_cast<int>(cli_received.size()) == kMsgsPerDirection; }));
    }

    for (int i = 0; i < kMsgsPerDirection; ++i) {
        EXPECT_EQ(srv_received[static_cast<std::size_t>(i)], "C2S-" + std::to_string(i));
        EXPECT_EQ(cli_received[static_cast<std::size_t>(i)], "S2C-" + std::to_string(i));
    }

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// =============================================================================
// [US-09 KAN-12] Otimizacao de tempo de resposta do socket (TCP_NODELAY < 100ms)
// =============================================================================
TEST_F(MtlsTransportTest, Test_US09_SocketTcpNoDelay_LowLatencyResponse) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig server_cfg{ca_cert, server_cert, server_key, std::nullopt};
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto server_ssl = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    paping::net::TlsServer server(io_ctx, server_ssl, 0);
    server.start();
    const std::uint16_t port = server.local_port();

    server.set_on_data_received([](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t>& d) {
        session->send(d.data(), d.size());
    });

    paping::net::TlsClient client(io_ctx, client_ssl);
    std::promise<bool> connected;
    auto fut_conn = connected.get_future();
    std::promise<bool> pong;
    auto fut_pong = pong.get_future();

    client.set_on_connected([&](const paping::net::PeerInfo&) { connected.set_value(true); });
    client.set_on_data_received([&](const std::vector<std::uint8_t>&) { pong.set_value(true); });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port);
    ASSERT_EQ(fut_conn.wait_for(3s), std::future_status::ready);

    // Confirma TCP_NODELAY ativo no socket para eliminar atraso do algoritmo de Nagle
    boost::asio::ip::tcp::no_delay nodelay_opt(false);
    boost::system::error_code ec;
    client.session()->lowest_layer().get_option(nodelay_opt, ec);
    ASSERT_FALSE(ec);
    EXPECT_TRUE(nodelay_opt.value());

    auto t0 = std::chrono::steady_clock::now();
    client.send("LATENCY_PING");
    ASSERT_EQ(fut_pong.wait_for(3s), std::future_status::ready);
    auto rtt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(rtt_ms, 100);

    client.disconnect();
    server.stop();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}

// =============================================================================
// [US-12 KAN-13 / KAN-14] Tratamento de timeout e perda de pacote em rede roteada
// =============================================================================
TEST_F(MtlsTransportTest, Test_US12_PacketLossAndTimeout_HandledGracefully) {
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{ca_cert, client_cert, client_key, std::nullopt};
    auto client_ssl = paping::net::TlsContextFactory::create_client_context(client_cfg);

    // Abre socket TCP que aceita fila pendente mas nunca completa handshake (simula rota com perda/blackhole)
    boost::asio::ip::tcp::acceptor silent_acceptor(
        io_ctx, boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    const std::uint16_t port = silent_acceptor.local_endpoint().port();

    paping::net::TlsClient client(io_ctx, client_ssl);
    std::promise<boost::system::error_code> timeout_promise;
    auto timeout_future = timeout_promise.get_future();
    std::atomic<bool> failed_once{false};

    client.set_on_handshake_failed([&](const boost::system::error_code& ec, const boost::asio::ip::tcp::endpoint&) {
        if (!failed_once.exchange(true)) {
            timeout_promise.set_value(ec);
        }
    });

    std::thread runner([&io_ctx]() { io_ctx.run(); });
    client.async_connect("127.0.0.1", port, 250ms);

    ASSERT_EQ(timeout_future.wait_for(3s), std::future_status::ready);
    EXPECT_EQ(timeout_future.get(), boost::asio::error::timed_out);
    EXPECT_FALSE(client.is_connected());

    boost::system::error_code ec;
    silent_acceptor.close(ec);
    client.disconnect();
    io_ctx.stop();
    if (runner.joinable()) runner.join();
}
