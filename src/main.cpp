#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <paping/net/file_transfer.hpp>
#include <paping/net/tls_client.hpp>
#include <paping/net/tls_context_factory.hpp>
#include <paping/net/tls_server.hpp>
#include <string>
#include <thread>
#include <vector>

// Estrutura para rastrear peers conectados no servidor (broadcast)
struct ConnectedPeer
{
    std::shared_ptr<paping::net::TlsSession> session;
    std::string nickname;
    bool nickname_received{false};
    std::string ip;
    std::shared_ptr<paping::net::FileReceiver> file_receiver;
};

// === Helpers de terminal ===

// Retorna a hora atual formatada (HH:MM:SS)
static std::string get_current_time()
{
    auto now = std::chrono::system_clock::now();
    std::time_t now_c = std::chrono::system_clock::to_time_t(now);
    std::tm *now_tm = std::localtime(&now_c);

    char buffer[20];
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", now_tm);
    return std::string(buffer);
}

#ifdef _WIN32
#include <windows.h>
static void enable_ansi_support() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;
    DWORD dwMode = 0;
    if (!GetConsoleMode(hOut, &dwMode)) return;
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);
}
#else
static void enable_ansi_support() {}
#endif

// Processa \n, \t e \e para permitir envio de codigo multi-linha via input
static std::string process_escapes(const std::string& input) {
    std::string result;
    for (size_t i = 0; i < input.length(); ++i) {
        if (input[i] == '\\' && i + 1 < input.length()) {
            if (input[i+1] == 'n') { result += '\n'; ++i; }
            else if (input[i+1] == 't') { result += '\t'; ++i; }
            else if (input[i+1] == 'e') { result += '\033'; ++i; }
            else if (input[i+1] == '\\') { result += '\\'; ++i; }
            else { result += input[i]; }
        } else {
            result += input[i];
        }
    }
    return result;
}

// Limpa a linha atual do terminal
static void clear_current_line()
{
    std::cout << "\r\033[K" << std::flush;
}

// Exibe mensagem de chat interrompendo o prompt, depois reexibe o "> "
static void display_message(const std::string &message)
{
    clear_current_line();
    std::string msg = message;
    bool is_own = false;

    // Identifica se a mensagem é do próprio cliente pelo byte inicial
    if (!msg.empty() && msg[0] == '\x01')
    {
        is_own = true;
        msg = msg.substr(1);
    }

    if (is_own)
    {
        std::cout << "> [" << get_current_time() << "] " << msg << std::endl;
    }
    else
    {
        std::cout << "[" << get_current_time() << "] " << msg << std::endl;
    }
    std::cout << "> " << std::flush;
}

// Localizacao dos certificados mTLS
static std::filesystem::path find_certs_dir()
{
    namespace fs = std::filesystem;
    fs::path certs_dir = "tests/fixtures/certs";
    if (!fs::exists(certs_dir / "ca.crt"))
    {
        fs::path base = fs::current_path();
        while (!fs::exists(base / "tests" / "fixtures" / "certs") &&
               base.has_parent_path() && base != base.parent_path())
        {
            base = base.parent_path();
        }
        certs_dir = base / "tests" / "fixtures" / "certs";
    }
    return certs_dir;
}

// Leitura interativa com valor padrao
static std::string read_input(const std::string &prompt,
                              const std::string &default_val = "")
{
    if (default_val.empty())
    {
        std::cout << prompt;
    }
    else
    {
        std::cout << prompt << " (padrao: " << default_val << "): ";
    }
    std::string input;
    std::getline(std::cin, input);
    if (input.empty() && !default_val.empty())
    {
        return default_val;
    }
    return input;
}

static std::uint16_t read_port(const std::string &prompt,
                               std::uint16_t default_port = 8443)
{
    std::string input = read_input(prompt, std::to_string(default_port));
    try
    {
        int val = std::stoi(input);
        if (val > 0 && val <= 65535)
        {
            return static_cast<std::uint16_t>(val);
        }
    }
    catch (...)
    {
    }
    std::cout << "[AVISO] Porta invalida. Usando padrao: " << default_port
              << std::endl;
    return default_port;
}

// === [US-17] Sincronizador de prompt interativo "[Y/N] Aceitar arquivo?" ===
// Como a thread principal fica lendo std::cin via std::getline, a thread de rede (io_thread)
// solicita a confirmacao por meio desta estrutura e aguarda a resposta ("Y" ou "N") do usuario.
struct InteractiveFilePrompt
{
    std::mutex mtx;
    std::condition_variable cv;
    bool waiting{false};
    bool decision{false};
    bool decided{false};

    bool request_confirmation(const std::string &filename, std::uint64_t total_bytes, const std::atomic<bool> &running)
    {
        std::unique_lock<std::mutex> lk(mtx);
        waiting = true;
        decided = false;
        decision = false;

        clear_current_line();
        std::cout << "[" << get_current_time() << "] [Sistema] Arquivo recebido: '"
                  << filename << "' (" << total_bytes
                  << " bytes). [Y/N] Aceitar arquivo? " << std::flush;

        cv.wait(lk, [&]() { return decided || !running.load(); });
        waiting = false;
        return decision;
    }

    bool try_consume_line(const std::string &line)
    {
        std::unique_lock<std::mutex> lk(mtx);
        if (!waiting)
        {
            return false;
        }
        std::string trimmed = line;
        trimmed.erase(0, trimmed.find_first_not_of(" \t\r\n"));
        if (!trimmed.empty() && (trimmed[0] == 'Y' || trimmed[0] == 'y' || trimmed[0] == 'S' || trimmed[0] == 's'))
        {
            decision = true;
        }
        else
        {
            decision = false;
        }
        decided = true;
        cv.notify_all();
        return true;
    }

    void cancel()
    {
        std::unique_lock<std::mutex> lk(mtx);
        if (waiting)
        {
            decision = false;
            decided = true;
            cv.notify_all();
        }
    }
};

// Extrai o caminho do arquivo e um offset opcional de retomada (--resume <bytes>) do comando /send
static bool parse_send_command(const std::string &line, std::string &out_path, std::uint64_t &out_resume_offset)
{
    out_path.clear();
    out_resume_offset = 0;

    std::string rest = (line.size() > 6) ? line.substr(6) : "";
    auto resume_pos = rest.find(" --resume ");
    if (resume_pos != std::string::npos)
    {
        std::string offset_str = rest.substr(resume_pos + 10);
        rest = rest.substr(0, resume_pos);
        try
        {
            out_resume_offset = std::stoull(offset_str);
        }
        catch (...)
        {
            out_resume_offset = 0;
        }
    }

    auto first = rest.find_first_not_of(" \t\"'");
    if (first == std::string::npos)
    {
        return false;
    }
    auto last = rest.find_last_not_of(" \t\"'");
    out_path = rest.substr(first, last - first + 1);
    return !out_path.empty();
}

// === MODO SERVIDOR — chat com broadcast ===
static int run_server(const std::string &admin_nick, std::uint16_t port,
                      std::size_t max_users,
                      const std::filesystem::path &certs_dir,
                      const std::string &quick_msg)
{
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{certs_dir / "ca.crt",
                                      certs_dir / "server.crt",
                                      certs_dir / "server.key", std::nullopt};

    auto ssl_ctx =
        paping::net::TlsContextFactory::create_server_context(server_cfg);
    paping::net::TlsServer server(io_ctx, ssl_ctx, port);

    std::mutex peers_mtx;
    std::vector<ConnectedPeer> peers;
    std::atomic<bool> running{true};
    InteractiveFilePrompt file_prompt;

    // --- Callback: novo peer conectado (apos handshake mTLS) ---
    server.set_on_peer_connected(
        [&peers_mtx, &peers, &running, &file_prompt,
         max_users](std::shared_ptr<paping::net::TlsSession> session,
                    const paping::net::PeerInfo &peer)
        {
            bool room_full = false;
            {
                std::lock_guard<std::mutex> lk(peers_mtx);
                if (peers.size() >= max_users)
                {
                    room_full = true;
                }
                else
                {
                    // [US-17] Receptor restrito exclusivamente a pasta Downloads
                    auto receiver = std::make_shared<paping::net::FileReceiver>(
                        paping::net::get_downloads_directory(), true);
                    receiver->set_on_file_accept(
                        [&file_prompt, &running](const std::string &filename, std::uint64_t total_bytes) -> bool
                        {
                            return file_prompt.request_confirmation(filename, total_bytes, running);
                        });
                    receiver->set_on_file_completed(
                        [session](const std::filesystem::path &saved_path, std::uint64_t total_bytes)
                        {
                            std::string msg = "[Sistema] Arquivo recebido e salvo em '" +
                                              saved_path.string() + "' (" +
                                              std::to_string(total_bytes) + " bytes).";
                            display_message(msg);
                            session->send(msg);
                        });
                    receiver->set_on_file_error(
                        [](const std::string &err_msg)
                        {
                            display_message(err_msg);
                        });
                    peers.push_back({session, "", false, peer.ip, std::move(receiver)});
                }
            }
            if (room_full)
            {
                session->send("[Sistema] Sala cheia. Conexao recusada.");
                return;
            }
            display_message("[Sistema] Nova conexao de " + peer.ip + ":" +
                            std::to_string(peer.port) + " (CN: " +
                            peer.common_name + "). Aguardando nickname...");
        });

    // --- Callback: dados recebidos de um peer ---
    // A primeira mensagem de cada peer é o nick.
    // As mensagens seguintes são texto (broadcast) ou frames binarios de arquivo.
    server.set_on_data_received(
        [&peers_mtx, &peers](std::shared_ptr<paping::net::TlsSession> session,
                             const std::vector<std::uint8_t> &data)
        {
            std::shared_ptr<paping::net::FileReceiver> peer_receiver;
            {
                std::lock_guard<std::mutex> lk(peers_mtx);
                auto it = std::find_if(peers.begin(), peers.end(),
                                       [&session](const ConnectedPeer &p)
                                       {
                                           return p.session == session;
                                       });

                if (it == peers.end())
                    return;

                if (paping::net::is_file_protocol_frame(data))
                {
                    peer_receiver = it->file_receiver;
                }
                else
                {
                    std::string msg(data.begin(), data.end());

                    if (!it->nickname_received)
                    {
                        // Nickname do peer
                        it->nickname = msg;
                        it->nickname_received = true;

                        std::string join_msg = "[Sistema] " + msg + " entrou na sala.";
                        display_message(join_msg);

                        // Broadcast para os demais
                        for (auto &p : peers)
                        {
                            if (p.nickname_received && p.session != session)
                            {
                                p.session->send(join_msg);
                            }
                        }
                    }
                    else
                    {
                        // Mensagem de chat normal
                        std::string admin_formatted =
                            "[" + it->nickname + "@" + it->ip + "] " + msg;
                        display_message(admin_formatted); // Admin vê o IP

                        std::string public_formatted = "[" + it->nickname + "] " + msg;

                        // Broadcast para todos
                        for (auto &p : peers)
                        {
                            if (p.nickname_received)
                            {
                                if (p.session == session)
                                {
                                    // Envia com o byte \x01 para o remetente identificar que é dele
                                    p.session->send("\x01" + public_formatted);
                                }
                                else
                                {
                                    p.session->send(public_formatted);
                                }
                            }
                        }
                    }
                    return;
                }
            }

            if (peer_receiver)
            {
                peer_receiver->handle_frame(session, data);
            }
        });

    // --- Callback: handshake rejeitado (intruso) ---
    server.set_on_handshake_failed(
        [](const boost::system::error_code &ec,
           const boost::asio::ip::tcp::endpoint &ep)
        {
            display_message("[Sistema] Handshake rejeitado de " +
                            ep.address().to_string() + ":" +
                            std::to_string(ep.port()) +
                            " - " + ec.message());
        });

    // --- Callback: interrupcao abrupta (TCP RST / queda de rede) [US-16] ---
    server.set_on_peer_interrupted(
        [&peers_mtx, &peers](std::shared_ptr<paping::net::TlsSession> session,
                             const boost::system::error_code &ec,
                             const std::string &context)
        {
            std::shared_ptr<paping::net::FileReceiver> peer_receiver;
            std::string nick;
            {
                std::lock_guard<std::mutex> lk(peers_mtx);
                auto it = std::find_if(peers.begin(), peers.end(),
                                       [&session](const ConnectedPeer &p)
                                       {
                                           return p.session == session;
                                       });
                if (it != peers.end())
                {
                    peer_receiver = it->file_receiver;
                    nick = it->nickname;
                }
            }
            if (peer_receiver && peer_receiver->is_transfer_active())
            {
                std::uint64_t stopped_byte = peer_receiver->handle_tcp_rst_interruption(ec);
                display_message("[Sistema] [US-16 TCP RST] Queda abrupta de '" + nick +
                                "' (" + context + ") no byte " + std::to_string(stopped_byte) +
                                ". Servidor ativo aguardando reconexao.");
            }
            else
            {
                display_message("[Sistema] [US-16 TCP RST] Conexao interrompida abruptamente (" +
                                context + ": " + ec.message() + "). Servidor mantido ativo.");
            }
        });

    // --- Callback: peer desconectado ---
    server.set_on_peer_disconnected(
        [&peers_mtx, &peers](std::shared_ptr<paping::net::TlsSession> session)
        {
            std::string nick;
            std::vector<std::shared_ptr<paping::net::TlsSession>> others;
            {
                std::lock_guard<std::mutex> lk(peers_mtx);
                auto it = std::find_if(peers.begin(), peers.end(),
                                       [&session](const ConnectedPeer &p)
                                       {
                                           return p.session == session;
                                       });
                if (it != peers.end())
                {
                    nick = it->nickname;
                    peers.erase(it);
                }
                for (auto &p : peers)
                {
                    if (p.nickname_received)
                    {
                        others.push_back(p.session);
                    }
                }
            }
            if (!nick.empty())
            {
                std::string leave_msg = "[Sistema] " + nick + " saiu da sala.";
                display_message(leave_msg);
                for (auto &s : others)
                {
                    s->send(leave_msg);
                }
            }
        });

    server.start();

    std::cout << std::endl;
    std::cout << "[*] Servidor ativo na porta " << server.local_port()
              << " (max " << max_users << " usuarios)" << std::endl;
    std::cout << "[*] Seu nickname: " << admin_nick << std::endl;
    std::cout << "[*] Digite mensagens, /send <caminho> para enviar arquivo, ou /sair para encerrar."
              << std::endl;
    std::cout << "> " << std::flush;

    // Thread para processamento de rede (io_context)
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    // Loop de input do adm (thread principal)
    std::string line;
    auto last_quick_msg_time =
        std::chrono::steady_clock::now() - std::chrono::seconds(10);

    while (running.load() && std::getline(std::cin, line))
    {
        // Apaga a linha que acabou de ser digitada para evitar duplicidade na tela
        std::cout << "\033[1A\r\033[K" << std::flush;

        // [US-17] Se houver um prompt "[Y/N] Aceitar arquivo?" pendente, consome a resposta aqui
        if (file_prompt.try_consume_line(line))
        {
            continue;
        }

        if (line.empty())
        {
            if (quick_msg.empty())
            {
                std::cout << "> " << std::flush;
                continue;
            }

            auto now = std::chrono::steady_clock::now();
            if (now - last_quick_msg_time < std::chrono::milliseconds(500))
            {
                std::cout << "> " << std::flush;
                continue; // Bloqueia o spam de segurar Enter
            }
            last_quick_msg_time = now;

            line = quick_msg;
        }
        if (line == "/sair")
        {
            running.store(false);
            file_prompt.cancel();
            break;
        }
        if (line == "/send" || line.rfind("/send ", 0) == 0)
        {
            std::string raw_path;
            std::uint64_t resume_offset = 0;

            if (!parse_send_command(line, raw_path, resume_offset))
            {
                display_message("[AVISO] Uso: /send <caminho_do_arquivo> [--resume <offset_bytes>]");
                continue;
            }

            std::vector<std::shared_ptr<paping::net::TlsSession>> target_sessions;
            {
                std::lock_guard<std::mutex> lk(peers_mtx);
                for (auto &p : peers)
                {
                    if (p.nickname_received)
                    {
                        target_sessions.push_back(p.session);
                    }
                }
            }

            if (target_sessions.empty())
            {
                display_message("[AVISO] Nenhum usuario conectado para receber o arquivo.");
                continue;
            }

            for (auto &s : target_sessions)
            {
                std::string err;
                if (!paping::net::async_send_file(
                        s, raw_path, err,
                        [](bool ok, const std::string &detail)
                        {
                            if (ok)
                            {
                                display_message("[Sistema] Arquivo '" + detail + "' enviado com sucesso.");
                            }
                            else
                            {
                                display_message("[ERRO] " + detail);
                            }
                        },
                        paping::net::DEFAULT_FILE_CHUNK_SIZE,
                        resume_offset))
                {
                    display_message("[ERRO] " + err);
                    break;
                }
            }
            continue;
        }

        // Formata e faz broadcast da mensagem do adm
        std::string admin_formatted = "[" + admin_nick + "@Local] " + line;
        std::string public_formatted = "[" + admin_nick + "] " + line;
        std::string formatted = "[" + admin_nick + "] " + process_escapes(line);
        {
            std::lock_guard<std::mutex> lk(peers_mtx);
            for (auto &p : peers)
            {
                if (p.nickname_received)
                {
                    p.session->send(public_formatted);
                }
            }
        }
        // Exibe localmente para o admin ver o timestamp e a msg automatica
        display_message("\x01" + admin_formatted);
    }

    std::cout << "\n[*] Encerrando servidor..." << std::endl;
    file_prompt.cancel();

    // Fecha todas as sessões ativas
    std::vector<std::shared_ptr<paping::net::TlsSession>> to_close;
    {
        std::lock_guard<std::mutex> lk(peers_mtx);
        for (auto &p : peers)
        {
            to_close.push_back(p.session);
        }
        peers.clear();
    }
    for (auto &s : to_close)
    {
        s->close();
    }

    server.stop();
    io_ctx.stop();
    if (io_thread.joinable())
        io_thread.join();

    // [US-18] Garante que nenhum arquivo temporario (.tmp) seja deixado em cache ao encerrar
    (void)paping::net::cleanup_temp_files_in_dir(paping::net::get_downloads_directory());

    return 0;
}

// === MODO CLIENTE — conecta ao servidor e entra no chat ===
static int run_client(const std::string &nickname, const std::string &host,
                      std::uint16_t port,
                      const std::filesystem::path &certs_dir,
                      const std::string &quick_msg)
{
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig client_cfg{certs_dir / "ca.crt",
                                      certs_dir / "client.crt",
                                      certs_dir / "client.key", std::nullopt};

    auto ssl_ctx =
        paping::net::TlsContextFactory::create_client_context(client_cfg);
    paping::net::TlsClient client(io_ctx, ssl_ctx);
    std::atomic<bool> connected{false};
    std::atomic<bool> running{true};
    InteractiveFilePrompt file_prompt;

    // [US-17] Receptor do cliente restrito exclusivamente a pasta Downloads
    paping::net::FileReceiver file_receiver(paping::net::get_downloads_directory(), true);
    file_receiver.set_on_file_accept(
        [&file_prompt, &running](const std::string &filename, std::uint64_t total_bytes) -> bool
        {
            return file_prompt.request_confirmation(filename, total_bytes, running);
        });
    file_receiver.set_on_file_completed(
        [](const std::filesystem::path &saved_path, std::uint64_t total_bytes)
        {
            display_message("[Sistema] Arquivo recebido e salvo em '" +
                            saved_path.string() + "' (" +
                            std::to_string(total_bytes) + " bytes).");
        });
    file_receiver.set_on_file_error(
        [&running](const std::string &err_msg)
        {
            display_message(err_msg);
            if (err_msg.find("Envio Recusado") == std::string::npos)
            {
                running.store(false);
            }
        });

    std::promise<bool> conn_promise;
    auto conn_future = conn_promise.get_future();
    std::atomic<bool> promise_set{false};

    // --- Callback: conectado ao servidor com sucesso ---
    client.set_on_connected(
        [&client, &connected, &nickname, &conn_promise, &promise_set](const paping::net::PeerInfo &peer)
        {
            connected.store(true);

            if (!promise_set.exchange(true)) {
                conn_promise.set_value(true);
            }

            clear_current_line();
            std::cout << "[*] Conectado ao servidor (CN: "
                      << peer.common_name << ")" << std::endl;
            std::cout << "[*] Digite mensagens, /send <caminho> para enviar arquivo, ou /sair para encerrar."
                      << std::endl;
            std::cout << "> " << std::flush;
            client.send(nickname);
        });

    // --- Callback: dados recebidos do servidor ---
    client.set_on_data_received(
        [&client, &file_receiver](const std::vector<std::uint8_t> &data)
        {
            if (paping::net::is_file_protocol_frame(data))
            {
                file_receiver.handle_frame(client.session(), data);
                return;
            }
            std::string msg(data.begin(), data.end());
            display_message(msg);
        });

    // --- Callback: falha no handshake mTLS ---
    client.set_on_handshake_failed(
        [&running, &io_ctx, &conn_promise, &promise_set](const boost::system::error_code &ec,
                            const boost::asio::ip::tcp::endpoint &)
        {
            if (!promise_set.exchange(true))
            {
                conn_promise.set_value(false);
            }

            std::cerr << "[ERRO] Falha no handshake mTLS: "
                      << ec.message() << std::endl;
            running.store(false);
            io_ctx.stop();
        });

    // --- Callback: interrupcao abrupta (TCP RST / queda de cabo) [US-16] ---
    client.set_on_interrupted(
        [](const boost::system::error_code &ec, const std::string &context)
        {
            display_message("[Sistema] [US-16 TCP RST] Conexao interrompida abruptamente (" +
                            context + ": " + ec.message() + "). Encerramento seguro sem crash.");
        });

    // --- Callback: desconectado do servidor ---
    client.set_on_disconnected(
        [&running, &conn_promise, &promise_set]()
        {
            if (!promise_set.exchange(true)) {
                    conn_promise.set_value(false);
            }

            if (running.load())
            {
                display_message("[*] Desconectado do servidor.");
                running.store(false);
            }
        });

    std::cout << "[*] Conectando a " << host << ":" << port
              << "..." << std::endl;
    client.async_connect(host, port);

    // Thread para processamento de rede (io_context)
    std::thread io_thread([&io_ctx](){ io_ctx.run(); });

    bool connection_ok = conn_future.get();

    if (!connection_ok) {
        client.disconnect();
        io_ctx.stop();

        if (io_thread.joinable()) {
            io_thread.join();
        }

        return 1;
    }

    // Loop de input do cliente (thread principal)
    std::string line;
    auto last_quick_msg_time =
        std::chrono::steady_clock::now() - std::chrono::seconds(10);

    while (running.load() && std::getline(std::cin, line))
    {
        // Apaga a linha que acabou de ser digitada para evitar duplicidade na tela
        std::cout << "\033[1A\r\033[K" << std::flush;

        // [US-17] Se houver um prompt "[Y/N] Aceitar arquivo?" pendente, consome a resposta aqui
        if (file_prompt.try_consume_line(line))
        {
            continue;
        }

        if (line.empty())
        {
            if (quick_msg.empty())
            {
                std::cout << "> " << std::flush;
                continue;
            }

            auto now = std::chrono::steady_clock::now();
            if (now - last_quick_msg_time < std::chrono::milliseconds(500))
            {
                std::cout << "> " << std::flush;
                continue; // Bloqueia o spam de segurar Enter
            }
            last_quick_msg_time = now;

            line = quick_msg;
        }
        if (line == "/sair")
        {
            running.store(false);
            file_prompt.cancel();
            break;
        }
        if (line == "/send" || line.rfind("/send ", 0) == 0)
        {
            std::string raw_path;
            std::uint64_t resume_offset = 0;

            if (!parse_send_command(line, raw_path, resume_offset))
            {
                display_message("[AVISO] Uso: /send <caminho_do_arquivo> [--resume <offset_bytes>]");
                continue;
            }

            if (connected.load() && client.session())
            {
                std::string err;
                if (!paping::net::async_send_file(
                        client.session(), raw_path, err,
                        [](bool ok, const std::string &detail)
                        {
                            if (ok)
                            {
                                display_message("[Sistema] Arquivo '" + detail + "' enviado pelo tunel mTLS.");
                            }
                            else
                            {
                                display_message("[ERRO] " + detail);
                            }
                        },
                        paping::net::DEFAULT_FILE_CHUNK_SIZE,
                        resume_offset))
                {
                    display_message("[ERRO] " + err);
                }
            }
            continue;
        }
        if (connected.load())
        {
            client.send(process_escapes(line));
        }
        std::cout << "> " << std::flush;
    }

    std::cout << "\n[*] Encerrando..." << std::endl;
    file_prompt.cancel();
    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable())
        io_thread.join();

    // [US-18] Garante que nenhum arquivo temporario (.tmp) seja deixado em cache ao encerrar
    (void)paping::net::cleanup_temp_files_in_dir(paping::net::get_downloads_directory());

    return 0;
}

// === MODO BROADCASTER — dispara para multiplos IPs ===
static void broadcast_to_ip(const std::string& ip, std::uint16_t port, const std::string& message, const std::filesystem::path& certs_dir, std::mutex& print_mtx)
{
    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{
        certs_dir / "ca.crt",
        certs_dir / "client.crt",
        certs_dir / "client.key",
        std::nullopt};

    auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
    paping::net::TlsClient client(io_ctx, ssl_ctx);

    std::promise<bool> conn_promise;
    auto conn_future = conn_promise.get_future();
    std::atomic<bool> promise_set{false};

    client.set_on_connected([&](const paping::net::PeerInfo& /*peer*/)
                            {
        if (!promise_set.exchange(true)) {
            conn_promise.set_value(true);
        } });

    client.set_on_handshake_failed([&](const boost::system::error_code& /*ec*/, const boost::asio::ip::tcp::endpoint&)
                                   {
        if (!promise_set.exchange(true)) {
            conn_promise.set_value(false);
        } });

    client.set_on_disconnected([&]()
                               {
        if (!promise_set.exchange(true)) {
            conn_promise.set_value(false);
        } });

    client.async_connect(ip, port, std::chrono::milliseconds(3000));

    std::thread io_thread([&io_ctx](){ io_ctx.run(); });

    bool ok = false;
    try
    {
        ok = conn_future.get();
    }
    catch (...)
    {
    }

    if (ok)
    {
        client.send("Broadcaster");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        client.send(message);

        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        {
            std::lock_guard<std::mutex> lk(print_mtx);
            std::cout << "[OK] Mensagem enviada para " << ip << ":" << port << std::endl;
        }
    }
    else
    {
        std::lock_guard<std::mutex> lk(print_mtx);
        std::cout << "[FALHA] Nao foi possivel conectar a " << ip << ":" << port << std::endl;
    }

    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable()) io_thread.join();
}

static int run_broadcaster(const std::filesystem::path& certs_dir)
{
    std::string ips_str = read_input("IPs alvo (separados por virgula): ");
    if (ips_str.empty())
    {
        std::cerr << "[AVISO] Lista de IPs vazia." << std::endl;
        return 1;
    }
    std::uint16_t port = read_port("Porta alvo", 8443);
    std::string message = read_input("Mensagem de broadcast: ");
    if (message.empty())
    {
        std::cerr << "[AVISO] Mensagem vazia." << std::endl;
        return 1;
    }

    message = process_escapes(message);
    
    std::vector<std::string> ips;
    std::stringstream ss(ips_str);
    std::string token;
    while(std::getline(ss, token, ','))
    {
        token.erase(0, token.find_first_not_of(" \t\r\n"));
        token.erase(token.find_last_not_of(" \t\r\n") + 1);
        if (!token.empty()) ips.push_back(token);
    }

    std::cout << "\n[*] Iniciando disparo LAN para " << ips.size() << " IPs..." << std::endl;

    std::vector<std::thread> threads;
    std::mutex print_mtx;

    for (const auto& ip : ips)
    {
        threads.emplace_back([ip, port, message, certs_dir, &print_mtx]()
                             { broadcast_to_ip(ip, port, message, certs_dir, print_mtx); });
    }

    for (auto& t : threads)
    {
        if (t.joinable()) t.join();
    }

    std::cout << "[*] Disparo concluido." << std::endl;
    return 0;
}

// === [US-13 / US-15 / US-16] MODO DAEMON HEADLESS (systemd / Raspberry Pi ARM) ===
static int run_daemon(std::uint16_t port,
                      const std::filesystem::path &certs_dir,
                      bool lightweight)
{
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{
        certs_dir / "ca.crt",
        certs_dir / "server.crt",
        certs_dir / "server.key",
        std::nullopt,
        lightweight};

    auto ssl_ctx = paping::net::TlsContextFactory::create_server_context(server_cfg);
    auto ssl_info = paping::net::TlsContextFactory::inspect_context_optimizations(ssl_ctx, lightweight);

    paping::net::TlsServer server(io_ctx, ssl_ctx, port);

    server.set_on_peer_connected(
        [](std::shared_ptr<paping::net::TlsSession> session, const paping::net::PeerInfo &peer)
        {
            std::cout << "[Daemon] Peer conectado: " << peer.ip << ":" << peer.port
                      << " (CN: " << peer.common_name
                      << " | Cipher: " << session->negotiated_cipher()
                      << " | SO_SNDBUF: " << session->socket_send_buffer_size()
                      << " B | SO_RCVBUF: " << session->socket_receive_buffer_size() << " B)"
                      << std::endl;
        });

    server.set_on_data_received(
        [](std::shared_ptr<paping::net::TlsSession> session, const std::vector<std::uint8_t> &data)
        {
            std::string msg(data.begin(), data.end());
            if (msg == "PING")
            {
                std::cout << "[Daemon] Trigger 'PING' recebido de " << session->peer_info().ip
                          << " -> respondendo 'PONG' (Cipher: " << session->negotiated_cipher() << ")"
                          << std::endl;
                session->send("PONG");
            }
            else
            {
                std::cout << "[Daemon] Comando recebido de " << session->peer_info().ip
                          << ": " << msg << std::endl;
                session->send("ACK:" + msg);
            }
        });

    server.set_on_peer_interrupted(
        [](std::shared_ptr<paping::net::TlsSession>,
           const boost::system::error_code &ec,
           const std::string &context)
        {
            std::cerr << "[Daemon] [US-16 TCP RST] Interrupcao tratada com seguranca ("
                      << context << ": " << ec.message() << "). Servico continua ativo."
                      << std::endl;
        });

    server.set_on_handshake_failed(
        [](const boost::system::error_code &ec, const boost::asio::ip::tcp::endpoint &ep)
        {
            std::cerr << "[Daemon] Handshake rejeitado de " << ep.address().to_string()
                      << ":" << ep.port() << " - " << ec.message() << std::endl;
        });

    boost::asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
    signals.async_wait([&server, &io_ctx](const boost::system::error_code &, int sig)
                       {
        std::cout << "\n[Daemon] Sinal " << sig << " recebido. Encerrando servico com seguranca..." << std::endl;
        server.stop();
        io_ctx.stop(); });

    server.start();

    std::cout << "[Daemon] Servico PaPing ativo na porta " << server.local_port() << std::endl;
    std::cout << "[Daemon] Perfil SSL leve (US-13): " << (ssl_info.lightweight_profile ? "ATIVADO" : "PADRAO")
              << " | Ciphers: " << ssl_info.preferred_ciphersuites
              << " | ReleaseBuffers: " << (ssl_info.release_buffers_enabled ? "ON" : "OFF")
              << " | NoCompression: " << (ssl_info.no_compression_enabled ? "ON" : "OFF")
              << std::endl;

    io_ctx.run();
    (void)paping::net::cleanup_temp_files_in_dir(paping::net::get_downloads_directory());
    return 0;
}

// === [US-13 / US-15] MODO PING — Envia trigger PING mTLS e exibe PONG, Cipher e Buffers ===
static int run_ping(const std::string &host,
                    std::uint16_t port,
                    const std::filesystem::path &certs_dir,
                    bool lightweight)
{
    boost::asio::io_context io_ctx;

    paping::net::TlsConfig client_cfg{
        certs_dir / "ca.crt",
        certs_dir / "client.crt",
        certs_dir / "client.key",
        std::nullopt,
        lightweight};

    auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
    paping::net::TlsClient client(io_ctx, ssl_ctx);

    std::promise<std::string> pong_promise;
    auto pong_future = pong_promise.get_future();
    std::atomic<bool> done{false};
    auto start_time = std::chrono::steady_clock::now();

    std::string negotiated_cipher;
    int sndbuf = 0;
    int rcvbuf = 0;

    client.set_on_connected([&](const paping::net::PeerInfo &peer)
                            {
        if (auto sess = client.session())
        {
            negotiated_cipher = sess->negotiated_cipher();
            sndbuf = sess->socket_send_buffer_size();
            rcvbuf = sess->socket_receive_buffer_size();
        }
        std::cout << "[PING] Conectado a " << host << ":" << port
                  << " (CN: " << peer.common_name << ")" << std::endl;
        start_time = std::chrono::steady_clock::now();
        client.send("PING"); });

    client.set_on_data_received([&](const std::vector<std::uint8_t> &data)
                                {
        if (!done.exchange(true))
        {
            pong_promise.set_value(std::string(data.begin(), data.end()));
        } });

    client.set_on_handshake_failed([&](const boost::system::error_code &ec, const boost::asio::ip::tcp::endpoint &)
                                   {
        if (!done.exchange(true))
        {
            pong_promise.set_value("ERRO:" + ec.message());
        } });

    client.set_on_disconnected([&]()
                               {
        if (!done.exchange(true))
        {
            pong_promise.set_value("ERRO:Desconectado antes da resposta.");
        } });

    client.async_connect(host, port, std::chrono::milliseconds(3000));
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    std::string reply = "ERRO:Timeout";
    if (pong_future.wait_for(std::chrono::seconds(5)) == std::future_status::ready)
    {
        reply = pong_future.get();
    }

    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - start_time)
                          .count();

    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable())
        io_thread.join();

    if (reply == "PONG")
    {
        std::cout << "[PONG] Resposta recebida em " << elapsed_ms << " ms"
                  << " | Cipher TLS 1.3: " << negotiated_cipher
                  << " | SO_SNDBUF: " << sndbuf << " B"
                  << " | SO_RCVBUF: " << rcvbuf << " B" << std::endl;
        return 0;
    }

    std::cerr << "[ERRO] Falha no trigger PING: " << reply << std::endl;
    return 1;
}

// === MAIN — Menu interativo ===
int main(int argc, char *argv[])
{
    enable_ansi_support();

    // Parse previo de flags opcionais globais (--certs <dir>, --lightweight, --port <porta>)
    std::filesystem::path custom_certs_dir;
    bool lightweight_flag = false;
    std::uint16_t flag_port = 8443;
    for (int i = 1; i < argc; ++i)
    {
        std::string arg = argv[i];
        if (arg == "--lightweight" || arg == "--low-power")
        {
            lightweight_flag = true;
        }
        else if (arg == "--certs" && i + 1 < argc)
        {
            custom_certs_dir = argv[++i];
        }
        else if (arg == "--port" && i + 1 < argc)
        {
            try
            {
                int pv = std::stoi(argv[++i]);
                if (pv > 0 && pv <= 65535)
                {
                    flag_port = static_cast<std::uint16_t>(pv);
                }
            }
            catch (...)
            {
            }
        }
    }

    std::cout << "========================================" << std::endl;
    std::cout << "   PaPing v0.1.0 - Comunicacao mTLS LAN " << std::endl;
    std::cout << "========================================" << std::endl;

    // Localiza certificados mTLS
    auto certs_dir = custom_certs_dir.empty() ? find_certs_dir() : custom_certs_dir;
    if (!std::filesystem::exists(certs_dir / "ca.crt"))
    {
        std::cerr << "[AVISO] Certificados nao encontrados em " << certs_dir
                  << ". Execute 'python3 scripts/generate_test_certs.py'"
                  << " primeiro." << std::endl;
        return 1;
    }

    try
    {
        // === Modo com argumentos de linha de comando ===
        if (argc >= 2)
        {
            std::string mode = argv[1];
            if (mode == "--help" || mode == "-h")
            {
                std::cout << "Uso:" << std::endl;
                std::cout << "  paping --server [porta]"
                          << "                    Inicia o servidor mTLS interativo" << std::endl;
                std::cout << "  paping --daemon [--port N] [--lightweight]"
                          << " Inicia o servidor headless (systemd/ARM)" << std::endl;
                std::cout << "  paping --ping <host> [porta] [--lightweight]"
                          << " Envia trigger PING mTLS e valida PONG" << std::endl;
                std::cout << "  paping --client <host> [porta]"
                          << "             Conecta ao servidor" << std::endl;
                std::cout << "  paping --broadcast"
                          << "                         Dispara mensagens em lote" << std::endl;
                std::cout << "  paping"
                          << "                                     Menu interativo"
                          << std::endl;
                return 0;
            }

            if (mode == "--daemon")
            {
                return run_daemon(flag_port, certs_dir, lightweight_flag || paping::net::TlsContextFactory::is_arm_hardware());
            }

            if (mode == "--ping")
            {
                if (argc < 3)
                {
                    std::cerr << "[ERRO] Host obrigatorio. Ex: paping --ping 127.0.0.1 8443 --lightweight"
                              << std::endl;
                    return 1;
                }
                std::string host = argv[2];
                std::uint16_t port = flag_port;
                if (argc >= 4 && argv[3][0] != '-')
                {
                    int pv = std::stoi(argv[3]);
                    if (pv > 0 && pv <= 65535)
                    {
                        port = static_cast<std::uint16_t>(pv);
                    }
                }
                return run_ping(host, port, certs_dir, lightweight_flag);
            }

            if (mode == "--broadcast")
            {
                return run_broadcaster(certs_dir);
            }

            if (mode == "--server")
            {
                std::uint16_t port = 8443;
                if (argc >= 3)
                {
                    int pv = std::stoi(argv[2]);
                    if (pv > 0 && pv <= 65535)
                    {
                        port = static_cast<std::uint16_t>(pv);
                    }
                }
                std::string nick = read_input("Seu nickname: ");
                if (nick.empty())
                    nick = "Admin";

                std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

                std::string max_str = read_input("Max usuarios", "10");
                std::size_t max_users = 10;
                try
                {
                    int mv = std::stoi(max_str);
                    if (mv > 0)
                    {
                        max_users = static_cast<std::size_t>(mv);
                    }
                }
                catch (...)
                {
                }

                return run_server(nick, port, max_users, certs_dir, quick_msg);
            }

            if (mode == "--client")
            {
                if (argc < 3)
                {
                    std::cerr << "[ERRO] Host obrigatorio."
                              << " Ex: paping --client 127.0.0.1 8443"
                              << std::endl;
                    return 1;
                }
                std::string host = argv[2];
                std::uint16_t port = 8443;
                if (argc >= 4)
                {
                    int pv = std::stoi(argv[3]);
                    if (pv > 0 && pv <= 65535)
                    {
                        port = static_cast<std::uint16_t>(pv);
                    }
                }
                std::string nick = read_input("Seu nickname: ");
                if (nick.empty())
                    nick = "Usuario";

                std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

                return run_client(nick, host, port, certs_dir, quick_msg);
            }

            std::cerr << "[ERRO] Opcao desconhecida: " << mode << std::endl;
            return 1;
        }

        // === Modo interativo — Menu principal ===
        std::cout << std::endl;
        std::cout << "  [1] Iniciar Servidor (Admin)" << std::endl;
        std::cout << "  [2] Conectar a um Servidor" << std::endl;
        std::cout << "  [3] Disparar Avisos em Lote (Broadcast LAN)" << std::endl;
        std::cout << "  [0] Sair" << std::endl;
        std::cout << std::endl;

        std::string choice = read_input("Escolha: ");

        if (choice == "1")
        {
            std::string nick = read_input("Seu nickname: ");
            if (nick.empty())
                nick = "Admin";

            std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

            std::uint16_t port = read_port("Porta", 8443);

            std::string max_str = read_input("Max usuarios", "10");
            std::size_t max_users = 10;
            try
            {
                int mv = std::stoi(max_str);
                if (mv > 0)
                {
                    max_users = static_cast<std::size_t>(mv);
                }
            }
            catch (...)
            {
            }

            return run_server(nick, port, max_users, certs_dir, quick_msg);
        }

        if (choice == "2")
        {
            std::string nick = read_input("Seu nickname: ");
            if (nick.empty())
                nick = "Usuario";

            std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

            std::string host = read_input("IP do servidor: ");
            if (host.empty())
                host = "127.0.0.1";

            std::uint16_t port = read_port("Porta", 8443);

            return run_client(nick, host, port, certs_dir, quick_msg);
        }

        if (choice == "3")
        {
            return run_broadcaster(certs_dir);
        }

        if (choice == "0" || choice.empty())
        {
            std::cout << "Ate mais!" << std::endl;
            return 0;
        }

        std::cerr << "[ERRO] Opcao invalida." << std::endl;
        return 1;
    }
    catch (const std::exception &e)
    {
        std::cerr << "[ERRO] Excecao: " << e.what() << std::endl;
        return 1;
    }
}