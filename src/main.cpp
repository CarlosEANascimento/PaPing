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
#include <boost/asio/signal_set.hpp>
#include <paping/common/alias_resolver.hpp>
#include <paping/common/cli_parser.hpp>
#include <paping/common/json_payload.hpp>
#include <paping/common/stdin_reader.hpp>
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

// Retorna a hora atual formatada (HH:MM:SS) de forma thread-safe
static std::string get_current_time()
{
    auto now = std::chrono::system_clock::now();
    std::time_t now_c = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#if defined(_WIN32)
    localtime_s(&tm_buf, &now_c);
#else
    localtime_r(&now_c, &tm_buf);
#endif

    char buffer[20] = {0};
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &tm_buf);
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

// [US-05 KAN-9] Limpa toda a tela e o historico visivel (scrollback) do terminal apos leitura
static void clear_terminal_screen()
{
    std::cout << "\033[3J\033[2J\033[H" << std::flush;
    std::cout << "[*] Tela limpa (nenhum historico gravado em disco)." << std::endl;
    std::cout << "> " << std::flush;
}

// [US-05 KAN-8] Bloqueia gravacao de log/historico no OS para a sessao do processo
static void block_os_history_logging() noexcept
{
#ifndef _WIN32
    setenv("HISTFILE", "/dev/null", 1);
    setenv("HISTSIZE", "0", 1);
    setenv("LESSHISTFILE", "/dev/null", 1);
    setenv("RLWRAP_HOME", "/dev/null", 1);
#endif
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

// === [US-23] Auditoria do nivel de encriptacao TLS 1.3 obrigatorio ===
// Le diretamente do OpenSSL a configuracao do contexto e recusa iniciar se TLS 1.3 nao for o unico protocolo.
static bool audit_tls_or_abort(boost::asio::ssl::context &ssl_ctx, const std::string &role)
{
    auto report = paping::net::TlsContextFactory::audit_context(ssl_ctx);
    std::cout << "[Auditoria TLS " << role << "] " << report.summary() << std::endl;
    if (!report.tls13_only)
    {
        std::cerr << "[ERRO] Auditoria TLS reprovada: a aplicacao exige TLS 1.3 obrigatorio. Encerrando."
                  << std::endl;
        return false;
    }
    return true;
}

// Descreve o canal criptografado negociado com um peer (ex: "TLSv1.3, TLS_AES_256_GCM_SHA384")
static std::string describe_tls_channel(const paping::net::PeerInfo &peer)
{
    return (peer.tls_version.empty() ? std::string("TLS ?") : peer.tls_version) + ", " +
           (peer.cipher_suite.empty() ? std::string("cipher ?") : peer.cipher_suite);
}

// === [US-14] Exibicao da barra de progresso em % visual no terminal ===
static void display_transfer_progress(
    const std::string &label,
    std::uint64_t transferred_bytes,
    std::uint64_t total_bytes)
{
    clear_current_line();
    std::cout << "[" << get_current_time() << "] [Progresso] " << label << " "
              << paping::net::format_progress_bar(transferred_bytes, total_bytes)
              << std::flush;
    if (total_bytes == 0 || transferred_bytes >= total_bytes)
    {
        std::cout << std::endl << "> " << std::flush;
    }
}

// === [US-22] Exibicao dos hashes MD5/SHA256 calculados no carregamento/recebimento ===
static void display_file_hashes(const paping::net::FileHashes &hashes, bool verified_with_sender)
{
    if (hashes.empty())
    {
        return;
    }
    display_message("[Integridade] MD5:    " + hashes.md5);
    display_message("[Integridade] SHA256: " + hashes.sha256 +
                    (verified_with_sender ? "  (Integridade Verificada - conferido com o remetente: OK)" : ""));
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

// Tag binario para comandos direcionais (US-20) e alertas de pipe/STDIN em texto puro (US-21)
static constexpr std::uint8_t TEXT_COMMAND_FRAME_TAG = 0x09;

static bool is_text_command_frame(const std::vector<std::uint8_t> &data) noexcept
{
    return data.size() >= 2 && data[0] == TEXT_COMMAND_FRAME_TAG;
}

// === MODO SERVIDOR — chat com broadcast ===
static int run_server(const std::string &admin_nick, std::uint16_t port,
                      std::size_t max_users,
                      const std::filesystem::path &certs_dir,
                      const std::string &quick_msg,
                      bool is_headless = false,
                      const std::filesystem::path &storage_dir = {})
{
    const bool use_custom_storage = is_headless && !storage_dir.empty();
    const std::filesystem::path effective_storage =
        use_custom_storage ? storage_dir : paping::net::get_downloads_directory();
    const bool restrict_downloads = !use_custom_storage;

    boost::asio::io_context io_ctx;

    paping::net::TlsConfig server_cfg{certs_dir / "ca.crt",
                                      certs_dir / "server.crt",
                                      certs_dir / "server.key", std::nullopt};

    auto ssl_ctx =
        paping::net::TlsContextFactory::create_server_context(server_cfg);
    if (!audit_tls_or_abort(ssl_ctx, "Servidor"))
    {
        return 1;
    }
    paping::net::TlsServer server(io_ctx, ssl_ctx, port);

    std::mutex peers_mtx;
    std::vector<ConnectedPeer> peers;
    std::atomic<bool> running{true};
    InteractiveFilePrompt file_prompt;

    // --- Callback: novo peer conectado (apos handshake mTLS) ---
    server.set_on_peer_connected(
        [&peers_mtx, &peers, &running, &file_prompt,
         max_users, is_headless, effective_storage, restrict_downloads](std::shared_ptr<paping::net::TlsSession> session,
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
                    // [US-17 / US-10] Restrito a Downloads no modo interativo; configuravel (--storage) no NAS headless
                    auto receiver = std::make_shared<paping::net::FileReceiver>(
                        effective_storage, restrict_downloads);
                    std::weak_ptr<paping::net::FileReceiver> weak_receiver = receiver;

                    if (is_headless)
                    {
                        // [US-10 Headless/NAS] Sem interacao humana: auto-aceite e salvamento direto
                        receiver->set_on_file_accept(
                            [](const std::string &filename, std::uint64_t total_bytes) -> bool
                            {
                                display_message("[NAS Daemon] Aceitando automaticamente arquivo: '" +
                                                paping::net::mask_filename(filename) + "' (" +
                                                std::to_string(total_bytes) + " bytes).");
                                return true;
                            });
                    }
                    else
                    {
                        receiver->set_on_file_accept(
                            [&file_prompt, &running](const std::string &filename, std::uint64_t total_bytes) -> bool
                            {
                                // [US-18] O terminal do servidor nunca exibe o nome original do arquivo
                                return file_prompt.request_confirmation(
                                    paping::net::mask_filename(filename), total_bytes, running);
                            });
                    }
                    receiver->set_on_file_completed(
                        [session, weak_receiver](const std::filesystem::path &saved_path, std::uint64_t total_bytes)
                        {
                            const std::string size_info = " (" + std::to_string(total_bytes) + " bytes).";
                            // [US-18] Exibicao local com nome mascarado
                            std::filesystem::path masked_path =
                                saved_path.parent_path() / paping::net::mask_filename(saved_path.filename().string());
                            display_message("[Sistema] Arquivo recebido e salvo em '" + masked_path.string() + "'" + size_info);

                            // [US-22] Hashes MD5/SHA256 conferidos fim-a-fim com o remetente
                            if (auto r = weak_receiver.lock())
                            {
                                display_file_hashes(r->last_file_hashes(), r->last_hash_verified());
                            }

                            // O remetente (que ja conhece o nome) recebe a confirmacao com o nome original
                            session->send("[Sistema] Arquivo recebido e salvo em '" + saved_path.string() + "'" + size_info);
                        });
                    receiver->set_on_file_error(
                        [](const std::string &err_msg)
                        {
                            // [US-18] Mensagens de erro/recusa tambem tem o nome do arquivo mascarado
                            display_message(paping::net::mask_filenames_in_message(err_msg));
                        });
                    receiver->set_on_file_progress(
                        [](std::uint64_t done_bytes, std::uint64_t total_bytes, int /*pct*/)
                        {
                            display_transfer_progress("Recebendo", done_bytes, total_bytes);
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
                            peer.common_name + ", " + describe_tls_channel(peer) +
                            "). Aguardando nickname...");
        });

    // --- Callback: dados recebidos de um peer ---
    // A primeira mensagem de cada peer é o nick.
    // As mensagens seguintes são texto (broadcast) ou frames binarios de arquivo.
    server.set_on_data_received(
        [&peers_mtx, &peers](std::shared_ptr<paping::net::TlsSession> session,
                             const std::vector<std::uint8_t> &data)
        {
            std::shared_ptr<paping::net::FileReceiver> peer_receiver;
            bool is_json_frame = false;
            bool is_cmd_frame = false;
            std::string json_peer_ip;
            std::string json_peer_nick;
            std::vector<std::shared_ptr<paping::net::TlsSession>> json_forward_targets;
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
                else if (paping::common::is_json_payload_frame(data))
                {
                    is_json_frame = true;
                    json_peer_ip = it->ip;
                    json_peer_nick = it->nickname;
                    if (it->nickname_received)
                    {
                        for (auto &p : peers)
                        {
                            if (p.nickname_received && p.session != session)
                            {
                                json_forward_targets.push_back(p.session);
                            }
                        }
                    }
                }
                else if (is_text_command_frame(data))
                {
                    is_cmd_frame = true;
                    json_peer_ip = it->ip;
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
            else if (is_json_frame)
            {
                // [US-04] Revalidacao estruturada fora do lock de peers_mtx
                auto validation = paping::common::decode_and_validate_json_frame(data);
                if (!validation.valid)
                {
                    display_message("[JSON Rejeitado@" + json_peer_ip + "] " + validation.error_message);
                    auto nack = paping::common::make_json_ack_frame(
                        false, validation.error_message, std::nullopt, validation.error_code);
                    session->send(nack.data(), nack.size());
                    return;
                }

                std::string sender_label = validation.payload.agent_id.has_value()
                    ? *validation.payload.agent_id
                    : (!json_peer_nick.empty() ? json_peer_nick : "agent");
                display_message("[JSON] [" + sender_label + "@" + json_peer_ip + "] " +
                                validation.payload.canonical_json);

                auto ack = paping::common::make_json_ack_frame(
                    true, "Payload JSON recebido e validado.", validation.payload.correlation_id);
                session->send(ack.data(), ack.size());

                if (!json_forward_targets.empty())
                {
                    auto wire = paping::common::encode_json_payload_frame(validation.payload);
                    for (auto &target_sess : json_forward_targets)
                    {
                        target_sess->send(wire.data(), wire.size());
                    }
                    paping::common::secure_memzero(wire.data(), wire.size());
                }

                validation.payload.clear_sensitive();
            }
            else if (is_cmd_frame)
            {
                std::string text(reinterpret_cast<const char *>(data.data() + 1), data.size() - 1);
                display_message("[Alerta/Cmd@" + json_peer_ip + "] " + text);
                session->send("ACK:" + text);
                paping::common::secure_memzero(text.data(), text.size());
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

    // Thread para processamento de rede (io_context)
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    if (is_headless)
    {
        std::cout << std::endl;
        std::cout << "==========================================================" << std::endl;
        std::cout << "[*] [US-10] Servidor NAS em execucao HEADLESS na porta " << server.local_port()
                  << " (max " << max_users << " usuarios)" << std::endl;
        std::cout << "[*] Nickname: " << admin_nick << std::endl;
        std::cout << "[*] Menus interativos e solicitacoes de teclado: DESATIVADOS" << std::endl;
        std::cout << "[*] Conexoes persistentes com TCP Keep-Alive ativo." << std::endl;
        std::cout << "[*] Arquivos recebidos serao salvos em: " << effective_storage.string() << std::endl;
        std::cout << "[*] Servidor ativo em background. Pressione Ctrl+C para encerrar." << std::endl;
        std::cout << "==========================================================" << std::endl;

        boost::asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
        signals.async_wait(
            [&](const boost::system::error_code &ec, int sig)
            {
                if (!ec)
                {
                    std::cout << "\n[*] Sinal de interrupcao (" << sig << ") recebido. Parando servidor NAS..." << std::endl;
                    running.store(false);
                    file_prompt.cancel();
                    server.stop();
                    io_ctx.stop();
                }
            });

        if (io_thread.joinable())
        {
            io_thread.join();
        }
    }
    else
    {
        std::cout << std::endl;
        std::cout << "[*] Servidor ativo na porta " << server.local_port()
                  << " (max " << max_users << " usuarios)" << std::endl;
        std::cout << "[*] Seu nickname: " << admin_nick << std::endl;
        std::cout << "[*] Digite mensagens, /send <caminho> para enviar arquivo, /limpar para limpar tela, ou /sair para encerrar."
                  << std::endl;
        std::cout << "> " << std::flush;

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
            if (line == "/limpar" || line == "/clear")
            {
                clear_terminal_screen();
                continue;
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

                // [US-18] No terminal do servidor o arquivo e referenciado apenas pelo nome mascarado
                const std::string masked_name =
                    paping::net::mask_filename(std::filesystem::path(raw_path).filename().string());
                display_message("[Sistema] Carregando '" + masked_name + "' e calculando MD5/SHA256 para " +
                                std::to_string(target_sessions.size()) + " destinatario(s)...");

                for (auto &s : target_sessions)
                {
                    std::string err;
                    // [US-22] Estatisticas recebem os hashes calculados durante o carregamento em blocos
                    auto stats = std::make_shared<paping::net::FileTransferStats>();
                    if (!paping::net::async_send_file(
                            s, raw_path, err,
                            [masked_name, stats](bool ok, const std::string &detail)
                            {
                                if (ok)
                                {
                                    display_message("[Sistema] Arquivo '" + masked_name + "' enviado com sucesso.");
                                    display_file_hashes(stats->hashes, false);
                                }
                                else
                                {
                                    display_message("[ERRO] " + paping::net::mask_filenames_in_message(detail));
                                }
                            },
                            paping::net::DEFAULT_FILE_CHUNK_SIZE,
                            resume_offset,
                            {},
                            stats,
                            [masked_name](std::uint64_t done_bytes, std::uint64_t total_bytes, int /*pct*/)
                            {
                                display_transfer_progress("Enviando '" + masked_name + "'", done_bytes, total_bytes);
                            }))
                    {
                        // A mensagem original do erro contem o caminho completo; exibe apenas o nome mascarado
                        display_message("[ERRO] Nao foi possivel carregar o arquivo '" + masked_name + "'.");
                        break;
                    }
                }
                continue;
            }
            if (line == "/json" || line.rfind("/json ", 0) == 0)
            {
                std::string raw_arg = (line.size() > 6) ? line.substr(6) : "";
                auto validation = paping::common::parse_json_input_argument(raw_arg);
                if (!validation.valid)
                {
                    display_message("[ERRO JSON] " + validation.error_message +
                                    " | Uso: /json {\"chave\":\"valor\"} ou /json @arquivo.json");
                    paping::common::secure_memzero(line.data(), line.size());
                    continue;
                }

                auto frame = paping::common::encode_json_payload_frame(validation.payload);
                std::size_t sent_count = 0;
                {
                    std::lock_guard<std::mutex> lk(peers_mtx);
                    for (auto &p : peers)
                    {
                        if (p.nickname_received)
                        {
                            p.session->send(frame.data(), frame.size());
                            ++sent_count;
                        }
                    }
                }
                display_message("\x01[JSON] [" + admin_nick + "@Local] " +
                                validation.payload.canonical_json + " (enviado para " +
                                std::to_string(sent_count) + " peer(s))");
                paping::common::secure_memzero(frame.data(), frame.size());
                validation.payload.clear_sensitive();
                paping::common::secure_memzero(line.data(), line.size());
                continue;
            }

            // [US-11] Formata com suporte a ANSI escape codes (\n, \t, \e) e faz broadcast da mensagem do adm
            std::string processed_line = process_escapes(line);
            std::string admin_formatted = "[" + admin_nick + "@Local] " + processed_line;
            std::string public_formatted = "[" + admin_nick + "] " + processed_line;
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

            // [US-23] Higiene de RAM: limpa strings temporarias de mensagem apos transmissao
            paping::common::secure_memzero(line.data(), line.size());
            paping::common::secure_memzero(processed_line.data(), processed_line.size());
            paping::common::secure_memzero(admin_formatted.data(), admin_formatted.size());
            paping::common::secure_memzero(public_formatted.data(), public_formatted.size());
        }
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
    (void)paping::net::cleanup_temp_files_in_dir(effective_storage);

    // [US-05] Ao encerrar o modo interativo, limpa a tela e o scrollback do terminal
    if (!is_headless)
    {
        std::cout << "\033[3J\033[2J\033[H" << std::flush;
    }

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
    if (!audit_tls_or_abort(ssl_ctx, "Cliente"))
    {
        return 1;
    }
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
        [&file_receiver](const std::filesystem::path &saved_path, std::uint64_t total_bytes)
        {
            display_message("[Sistema] Arquivo recebido e salvo em '" +
                            saved_path.string() + "' (" +
                            std::to_string(total_bytes) + " bytes).");
            // [US-22] Hashes MD5/SHA256 do arquivo recebido (conferidos com os do remetente)
            display_file_hashes(file_receiver.last_file_hashes(), file_receiver.last_hash_verified());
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
    file_receiver.set_on_file_progress(
        [](std::uint64_t done_bytes, std::uint64_t total_bytes, int /*pct*/)
        {
            display_transfer_progress("Recebendo", done_bytes, total_bytes);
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
                      << peer.common_name << ", " << describe_tls_channel(peer) << ")" << std::endl;
            std::cout << "[*] Digite mensagens, /send <caminho> para enviar arquivo, /limpar para limpar tela, ou /sair para encerrar."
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
            if (paping::common::is_json_payload_frame(data))
            {
                auto validation = paping::common::decode_and_validate_json_frame(data);
                if (validation.valid)
                {
                    display_message("[JSON] " + validation.payload.canonical_json);
                    validation.payload.clear_sensitive();
                }
                else
                {
                    display_message("[ERRO JSON] Payload invalido recebido: " + validation.error_message);
                }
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
        if (line == "/limpar" || line == "/clear")
        {
            clear_terminal_screen();
            continue;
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
                // [US-22] Hashes MD5/SHA256 calculados durante o carregamento do arquivo
                auto stats = std::make_shared<paping::net::FileTransferStats>();
                if (!paping::net::async_send_file(
                        client.session(), raw_path, err,
                        [stats](bool ok, const std::string &detail)
                        {
                            if (ok)
                            {
                                display_message("[Sistema] Arquivo '" + detail + "' enviado pelo tunel mTLS.");
                                display_file_hashes(stats->hashes, false);
                            }
                            else
                            {
                                display_message("[ERRO] " + detail);
                            }
                        },
                        paping::net::DEFAULT_FILE_CHUNK_SIZE,
                        resume_offset,
                        {},
                        stats,
                        [](std::uint64_t done_bytes, std::uint64_t total_bytes, int /*pct*/)
                        {
                            display_transfer_progress("Enviando", done_bytes, total_bytes);
                        }))
                {
                    display_message("[ERRO] " + err);
                }
            }
            continue;
        }
        if (line == "/json" || line.rfind("/json ", 0) == 0)
        {
            std::string raw_arg = (line.size() > 6) ? line.substr(6) : "";
            auto validation = paping::common::parse_json_input_argument(raw_arg);
            if (!validation.valid)
            {
                display_message("[ERRO JSON] " + validation.error_message +
                                " | Uso: /json {\"chave\":\"valor\"} ou /json @arquivo.json");
                paping::common::secure_memzero(line.data(), line.size());
                continue;
            }

            if (connected.load() && client.session())
            {
                auto frame = paping::common::encode_json_payload_frame(validation.payload);
                client.send(frame.data(), frame.size());
                paping::common::secure_memzero(frame.data(), frame.size());
                display_message("\x01[JSON] " + validation.payload.canonical_json);
            }
            validation.payload.clear_sensitive();
            paping::common::secure_memzero(line.data(), line.size());
            continue;
        }
        if (connected.load())
        {
            std::string processed = process_escapes(line);
            client.send(processed);
            paping::common::secure_memzero(processed.data(), processed.size());
        }
        paping::common::secure_memzero(line.data(), line.size());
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

    // [US-05] Ao encerrar, limpa a tela e o scrollback do terminal para nao deixar dados sensiveis visiveis
    std::cout << "\033[3J\033[2J\033[H" << std::flush;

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
        auto sess = client.session();
        std::promise<bool> sent_promise;
        auto sent_future = sent_promise.get_future();
        std::atomic<bool> sent_set{false};

        if (sess)
        {
            const std::string nick = "Broadcaster";
            sess->send(nick);
            sess->send_with_callback(
                message.data(),
                message.size(),
                [&sent_promise, &sent_set](const boost::system::error_code &ec)
                {
                    if (!sent_set.exchange(true))
                    {
                        sent_promise.set_value(!ec);
                    }
                });
        }
        else
        {
            sent_promise.set_value(false);
        }

        bool write_ok = false;
        if (sent_future.wait_for(std::chrono::seconds(3)) == std::future_status::ready)
        {
            write_ok = sent_future.get();
        }

        std::lock_guard<std::mutex> lk(print_mtx);
        if (write_ok)
        {
            std::cout << "[OK] Mensagem enviada para " << ip << ":" << port << std::endl;
        }
        else
        {
            std::cout << "[FALHA] Erro ao transmitir mensagem para " << ip << ":" << port << std::endl;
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
        if (!token.empty())
        {
            // [US-03] Resolucao de Alias para cada endereco informado
            std::string resolved = paping::common::resolve_alias_or_ip(token);
            ips.push_back(resolved);
        }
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
            if (paping::common::is_json_payload_frame(data))
            {
                auto validation = paping::common::decode_and_validate_json_frame(data);
                if (validation.valid)
                {
                    std::cout << "[Daemon] [JSON] Payload valido de " << session->peer_info().ip
                              << " (nos: " << validation.payload.node_count
                              << ", profundidade: " << validation.payload.depth << "): "
                              << validation.payload.canonical_json << std::endl;
                    auto ack = paping::common::make_json_ack_frame(
                        true, "Payload JSON recebido e validado pelo daemon.",
                        validation.payload.correlation_id);
                    session->send(ack.data(), ack.size());
                    validation.payload.clear_sensitive();
                }
                else
                {
                    std::cerr << "[Daemon] [JSON Rejeitado] de " << session->peer_info().ip
                              << ": " << validation.error_message << std::endl;
                    auto nack = paping::common::make_json_ack_frame(
                        false, validation.error_message, std::nullopt, validation.error_code);
                    session->send(nack.data(), nack.size());
                }
                return;
            }

            if (is_text_command_frame(data))
            {
                std::string text(reinterpret_cast<const char *>(data.data() + 1), data.size() - 1);
                std::cout << "[Daemon] [Pipe/Cmd] Recebido de " << session->peer_info().ip
                          << ": " << text << std::endl;
                session->send("ACK:" + text);
                paping::common::secure_memzero(text.data(), text.size());
                return;
            }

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

// === [US-04] MODO AUTOMACAO JSON — Entrada, validacao estruturada e envio silencioso via mTLS ===
static int run_json_send(const std::string &raw_target,
                         std::uint16_t port,
                         const std::string &json_input_arg,
                         const std::filesystem::path &certs_dir,
                         bool silent,
                         bool strict_schema,
                         bool lightweight)
{
    auto options = strict_schema
        ? paping::common::JsonValidationOptions::strict_agent_envelope()
        : paping::common::JsonValidationOptions::standard();

    // 1. Valida estruturalmente o payload JSON ANTES de abrir qualquer socket de rede
    auto validation = paping::common::parse_json_input_argument(json_input_arg, options, &std::cin);
    if (!validation.valid)
    {
        if (!silent)
        {
            std::cerr << "[ERRO JSON] (" << paping::common::json_validation_error_name(validation.error_code)
                      << ") " << validation.error_message << std::endl;
        }
        return 2;
    }

    if (!std::filesystem::exists(certs_dir / "ca.crt"))
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Certificados mTLS nao encontrados em " << certs_dir << std::endl;
        }
        validation.payload.clear_sensitive();
        return 1;
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{
        certs_dir / "ca.crt",
        certs_dir / "client.crt",
        certs_dir / "client.key",
        std::nullopt,
        lightweight};

    auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
    auto audit = paping::net::TlsContextFactory::audit_context(ssl_ctx);
    if (!audit.tls13_only)
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Auditoria TLS 1.3 reprovada: " << audit.summary() << std::endl;
        }
        validation.payload.clear_sensitive();
        return 1;
    }

    std::string host = paping::common::resolve_alias_or_ip(raw_target, "aliases.json", silent);
    if (host.empty())
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Endereco alvo invalido ou vazio." << std::endl;
        }
        validation.payload.clear_sensitive();
        return 2;
    }

    auto wire_frame = paping::common::encode_json_payload_frame(validation.payload);

    paping::net::TlsClient client(io_ctx, ssl_ctx);
    std::promise<std::pair<bool, std::string>> ack_promise;
    auto ack_future = ack_promise.get_future();
    std::atomic<bool> finished{false};

    auto finish_once = [&](bool ok, std::string detail)
    {
        if (!finished.exchange(true))
        {
            ack_promise.set_value({ok, std::move(detail)});
        }
    };

    client.set_on_connected([&](const paping::net::PeerInfo & /*peer*/)
                            { client.send(wire_frame.data(), wire_frame.size()); });

    client.set_on_data_received([&](const std::vector<std::uint8_t> &data)
                                {
        if (paping::common::is_json_payload_frame(data))
        {
            auto ack_res = paping::common::decode_and_validate_json_frame(data);
            if (ack_res.valid && ack_res.payload.document.contains("status") &&
                ack_res.payload.document.at("status").is_string())
            {
                bool ok = (ack_res.payload.document.at("status").get<std::string>() == "ok");
                std::string detail = ack_res.payload.document.value("detail", ack_res.payload.canonical_json);
                ack_res.payload.clear_sensitive();
                finish_once(ok, std::move(detail));
                return;
            }
            finish_once(false, "Resposta JSON de confirmacao invalida.");
            return;
        }
        std::string text(data.begin(), data.end());
        finish_once(false, "Resposta inesperada do servidor: " + text); });

    client.set_on_handshake_failed([&](const boost::system::error_code &ec, const boost::asio::ip::tcp::endpoint &)
                                   { finish_once(false, "Falha de conexao/handshake mTLS: " + ec.message()); });

    client.set_on_interrupted([&](const boost::system::error_code &ec, const std::string &ctx)
                              { finish_once(false, "Interrupcao de rede (" + ctx + "): " + ec.message()); });

    client.set_on_disconnected([&]()
                               { finish_once(false, "Conexao encerrada antes da confirmacao do servidor."); });

    client.async_connect(host, port, std::chrono::milliseconds(5000));
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    std::pair<bool, std::string> result{false, "Timeout aguardando confirmacao do servidor."};
    if (ack_future.wait_for(std::chrono::seconds(6)) == std::future_status::ready)
    {
        result = ack_future.get();
    }

    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable())
    {
        io_thread.join();
    }

    paping::common::secure_memzero(wire_frame.data(), wire_frame.size());
    validation.payload.clear_sensitive();

    if (result.first)
    {
        if (!silent)
        {
            std::cout << "[OK] Payload JSON entregue a " << host << ":" << port
                      << " - " << result.second << std::endl;
        }
        return paping::common::to_exit_status(paping::common::ExitCode::Success);
    }

    if (!silent)
    {
        std::cerr << "[ERRO] Falha no envio JSON para " << host << ":" << port
                  << " - " << result.second << std::endl;
    }
    return paping::common::to_exit_status(paping::common::ExitCode::NetworkOrTlsError);
}

// === [US-20 / US-21] MODO TUNEL PERSISTENTE (Keep-Alive TCP + zero re-handshake via STDIN) ===
static int run_persistent_tunnel(const std::string &raw_target,
                                 std::uint16_t port,
                                 const std::filesystem::path &certs_dir,
                                 bool silent,
                                 bool strict_schema,
                                 bool lightweight)
{
    using paping::common::ExitCode;
    using paping::common::to_exit_status;

    if (!std::filesystem::exists(certs_dir / "ca.crt"))
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Certificados mTLS nao encontrados em " << certs_dir << std::endl;
        }
        return to_exit_status(ExitCode::NetworkOrTlsError);
    }

    std::string host = paping::common::resolve_alias_or_ip(raw_target, "aliases.json", silent);
    if (host.empty())
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Endereco alvo invalido ou vazio." << std::endl;
        }
        return to_exit_status(ExitCode::CliOrValidationError);
    }

    auto options = strict_schema
        ? paping::common::JsonValidationOptions::strict_agent_envelope()
        : paping::common::JsonValidationOptions::standard();

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{
        certs_dir / "ca.crt",
        certs_dir / "client.crt",
        certs_dir / "client.key",
        std::nullopt,
        lightweight};

    auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
    auto audit = paping::net::TlsContextFactory::audit_context(ssl_ctx);
    if (!audit.tls13_only)
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Auditoria TLS 1.3 reprovada: " << audit.summary() << std::endl;
        }
        return to_exit_status(ExitCode::SecurityAuditError);
    }

    paping::net::TlsClient client(io_ctx, ssl_ctx);
    std::promise<bool> conn_promise;
    auto conn_future = conn_promise.get_future();
    std::atomic<bool> conn_resolved{false};
    std::atomic<bool> tunnel_alive{true};

    std::mutex ack_mtx;
    std::condition_variable ack_cv;
    bool ack_ready{false};
    bool ack_ok{false};
    std::string ack_detail;

    client.set_on_connected([&](const paping::net::PeerInfo &peer)
                            {
        if (!conn_resolved.exchange(true)) {
            conn_promise.set_value(true);
        }
        if (!silent) {
            bool ka = client.session() && client.session()->is_keepalive_enabled();
            std::cout << "[Tunel US-20] Conectado a " << host << ":" << port
                      << " (" << describe_tls_channel(peer)
                      << ", KeepAlive=" << (ka ? "ON" : "OFF")
                      << "). Aguardando payloads via STDIN..." << std::endl;
        } });

    client.set_on_data_received([&](const std::vector<std::uint8_t> &data)
                                {
        bool ok = false;
        std::string detail;
        if (paping::common::is_json_payload_frame(data))
        {
            auto ack_res = paping::common::decode_and_validate_json_frame(data);
            if (ack_res.valid && ack_res.payload.document.contains("status") &&
                ack_res.payload.document.at("status").is_string())
            {
                ok = (ack_res.payload.document.at("status").get<std::string>() == "ok");
                detail = ack_res.payload.document.value("detail", ack_res.payload.canonical_json);
                ack_res.payload.clear_sensitive();
            }
            else
            {
                detail = "Resposta JSON de confirmacao invalida.";
            }
        }
        else
        {
            ok = true;
            detail.assign(data.begin(), data.end());
        }

        {
            std::lock_guard<std::mutex> lk(ack_mtx);
            ack_ok = ok;
            ack_detail = std::move(detail);
            ack_ready = true;
        }
        ack_cv.notify_all(); });

    client.set_on_handshake_failed([&](const boost::system::error_code &ec, const boost::asio::ip::tcp::endpoint &)
                                   {
        if (!conn_resolved.exchange(true)) {
            conn_promise.set_value(false);
        }
        tunnel_alive.store(false);
        if (!silent) {
            std::cerr << "[Tunel ERRO] Falha no handshake mTLS: " << ec.message() << std::endl;
        }
        ack_cv.notify_all(); });

    client.set_on_interrupted([&](const boost::system::error_code &ec, const std::string &ctx)
                              {
        tunnel_alive.store(false);
        if (!silent) {
            std::cerr << "[Tunel US-16] Interrupcao de rede (" << ctx << "): " << ec.message() << std::endl;
        }
        ack_cv.notify_all(); });

    client.set_on_disconnected([&]()
                               {
        if (!conn_resolved.exchange(true)) {
            conn_promise.set_value(false);
        }
        tunnel_alive.store(false);
        ack_cv.notify_all(); });

    client.async_connect(host, port, std::chrono::milliseconds(5000));
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    bool connected = false;
    if (conn_future.wait_for(std::chrono::seconds(6)) == std::future_status::ready)
    {
        connected = conn_future.get();
    }

    if (!connected)
    {
        client.disconnect();
        io_ctx.stop();
        if (io_thread.joinable())
        {
            io_thread.join();
        }
        return to_exit_status(ExitCode::NetworkOrTlsError);
    }

    // Loop persistente: le cada linha de STDIN (US-21) e envia pelo mesmo tunel mTLS (US-20)
    // sem reabrir conexao nem refazer handshake apos a 1a conexao!
    std::size_t messages_sent = 0;
    ExitCode final_code = ExitCode::Success;
    std::string line;
    std::string stdin_err;

    while (tunnel_alive.load() &&
           paping::common::read_stdin_line(std::cin, line, paping::common::DEFAULT_STDIN_MAX_BYTES, stdin_err))
    {
        if (line.empty())
        {
            continue;
        }
        if (line == "/sair")
        {
            break;
        }

        auto cmd_start = std::chrono::steady_clock::now();
        std::vector<std::uint8_t> wire_frame;

        const bool looks_like_json = (!line.empty() && line.front() == '{');
        if (strict_schema || looks_like_json)
        {
            auto validation = paping::common::parse_and_validate_json(line, options);
            if (!validation.valid)
            {
                if (!silent)
                {
                    std::cerr << "[ERRO JSON] (" << paping::common::json_validation_error_name(validation.error_code)
                              << ") " << validation.error_message << std::endl;
                }
                final_code = ExitCode::CliOrValidationError;
                continue;
            }
            wire_frame = paping::common::encode_json_payload_frame(validation.payload);
            validation.payload.clear_sensitive();
        }
        else
        {
            // [US-20] Comandos direcionais/texto puro em baixa latencia (ex: "Frente", "Tras", "Esquerda")
            wire_frame.resize(1 + line.size());
            wire_frame[0] = TEXT_COMMAND_FRAME_TAG;
            std::memcpy(wire_frame.data() + 1, line.data(), line.size());
        }

        {
            std::lock_guard<std::mutex> lk(ack_mtx);
            ack_ready = false;
            ack_ok = false;
            ack_detail.clear();
        }

        client.send(wire_frame.data(), wire_frame.size());
        paping::common::secure_memzero(wire_frame.data(), wire_frame.size());
        paping::common::secure_memzero(line.data(), line.size());

        std::unique_lock<std::mutex> lk(ack_mtx);
        bool got_ack = ack_cv.wait_for(lk, std::chrono::seconds(5), [&]()
                                       { return ack_ready || !tunnel_alive.load(); });
        auto rtt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - cmd_start)
                          .count();
        if (!got_ack || !ack_ready)
        {
            if (!silent)
            {
                std::cerr << "[Tunel ERRO] Conexao perdida ou timeout aguardando ACK." << std::endl;
            }
            final_code = ExitCode::NetworkOrTlsError;
            break;
        }
        if (!ack_ok)
        {
            if (!silent)
            {
                std::cerr << "[Tunel ERRO] Servidor rejeitou payload: " << ack_detail << std::endl;
            }
            final_code = ExitCode::CliOrValidationError;
        }
        else
        {
            ++messages_sent;
            if (!silent)
            {
                std::cout << "[Tunel OK #" << messages_sent << "] " << ack_detail
                          << " (" << rtt_ms << " ms)" << std::endl;
            }
        }
    }

    if (!stdin_err.empty())
    {
        if (!silent)
        {
            std::cerr << "[ERRO STDIN] " << stdin_err << std::endl;
        }
        final_code = ExitCode::StdinIoError;
    }

    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable())
    {
        io_thread.join();
    }

    return to_exit_status(final_code);
}

// === [US-21] MODO PIPE — Le relatorio/alerta da STDIN (texto puro ou JSON), envia via mTLS e retorna Exit Code ===
static int run_pipe_send(const std::string &raw_target,
                         std::uint16_t port,
                         const std::filesystem::path &certs_dir,
                         bool silent,
                         bool lightweight)
{
    using paping::common::ExitCode;
    using paping::common::to_exit_status;

    auto stdin_res = paping::common::read_stdin_all(
        std::cin, paping::common::DEFAULT_STDIN_MAX_BYTES, true);
    if (!stdin_res.ok)
    {
        if (!silent)
        {
            std::cerr << "[ERRO STDIN] " << stdin_res.error_message << std::endl;
        }
        return to_exit_status(ExitCode::StdinIoError);
    }

    if (!std::filesystem::exists(certs_dir / "ca.crt"))
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Certificados mTLS nao encontrados em " << certs_dir << std::endl;
        }
        paping::common::secure_memzero(stdin_res.data.data(), stdin_res.data.size());
        return to_exit_status(ExitCode::NetworkOrTlsError);
    }

    std::string host = paping::common::resolve_alias_or_ip(raw_target, "aliases.json", silent);
    if (host.empty())
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Endereco alvo invalido ou vazio." << std::endl;
        }
        paping::common::secure_memzero(stdin_res.data.data(), stdin_res.data.size());
        return to_exit_status(ExitCode::CliOrValidationError);
    }

    boost::asio::io_context io_ctx;
    paping::net::TlsConfig client_cfg{
        certs_dir / "ca.crt",
        certs_dir / "client.crt",
        certs_dir / "client.key",
        std::nullopt,
        lightweight};

    auto ssl_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
    auto audit = paping::net::TlsContextFactory::audit_context(ssl_ctx);
    if (!audit.tls13_only)
    {
        if (!silent)
        {
            std::cerr << "[ERRO] Auditoria TLS 1.3 reprovada: " << audit.summary() << std::endl;
        }
        paping::common::secure_memzero(stdin_res.data.data(), stdin_res.data.size());
        return to_exit_status(ExitCode::SecurityAuditError);
    }

    std::vector<std::uint8_t> wire_frame(1 + stdin_res.data.size());
    wire_frame[0] = TEXT_COMMAND_FRAME_TAG;
    std::memcpy(wire_frame.data() + 1, stdin_res.data.data(), stdin_res.data.size());
    paping::common::secure_memzero(stdin_res.data.data(), stdin_res.data.size());

    paping::net::TlsClient client(io_ctx, ssl_ctx);
    std::promise<std::pair<bool, std::string>> ack_promise;
    auto ack_future = ack_promise.get_future();
    std::atomic<bool> finished{false};

    auto finish_once = [&](bool ok, std::string detail)
    {
        if (!finished.exchange(true))
        {
            ack_promise.set_value({ok, std::move(detail)});
        }
    };

    client.set_on_connected([&](const paping::net::PeerInfo &)
                            { client.send(wire_frame.data(), wire_frame.size()); });

    client.set_on_data_received([&](const std::vector<std::uint8_t> &data)
                                {
        std::string reply(data.begin(), data.end());
        bool ok = (reply.rfind("ACK:", 0) == 0);
        finish_once(ok, std::move(reply)); });

    client.set_on_handshake_failed([&](const boost::system::error_code &ec, const boost::asio::ip::tcp::endpoint &)
                                   { finish_once(false, "Falha de conexao/handshake mTLS: " + ec.message()); });

    client.set_on_interrupted([&](const boost::system::error_code &ec, const std::string &ctx)
                              { finish_once(false, "Interrupcao de rede (" + ctx + "): " + ec.message()); });

    client.set_on_disconnected([&]()
                               { finish_once(false, "Conexao encerrada antes da confirmacao do servidor."); });

    client.async_connect(host, port, std::chrono::milliseconds(5000));
    std::thread io_thread([&io_ctx]()
                          { io_ctx.run(); });

    std::pair<bool, std::string> result{false, "Timeout aguardando confirmacao do servidor."};
    if (ack_future.wait_for(std::chrono::seconds(6)) == std::future_status::ready)
    {
        result = ack_future.get();
    }

    client.disconnect();
    io_ctx.stop();
    if (io_thread.joinable())
    {
        io_thread.join();
    }

    paping::common::secure_memzero(wire_frame.data(), wire_frame.size());

    if (result.first)
    {
        if (!silent)
        {
            std::cout << "[OK] Conteudo da STDIN entregue a " << host << ":" << port
                      << " (recebimento confirmado)." << std::endl;
        }
        return to_exit_status(ExitCode::Success);
    }

    if (!silent)
    {
        std::cerr << "[ERRO] Falha ao enviar STDIN para " << host << ":" << port
                  << " - " << result.second << std::endl;
    }
    return to_exit_status(ExitCode::NetworkOrTlsError);
}

// === MAIN — Argparse CLI (US-04) + Menu interativo ===
int main(int argc, char *argv[])
{
    block_os_history_logging();
    enable_ansi_support();

    using paping::common::CliMode;
    using paping::common::ExitCode;
    using paping::common::to_exit_status;

    const auto opts = paping::common::parse_cli_args(argc, argv);

    if (!opts.silent)
    {
        std::cout << "========================================" << std::endl;
        std::cout << "   PaPing v0.1.0 - Comunicacao mTLS LAN " << std::endl;
        std::cout << "========================================" << std::endl;
    }

    if (!opts.valid)
    {
        if (!opts.silent)
        {
            std::cerr << "[ERRO] " << opts.error_message << std::endl;
        }
        return to_exit_status(opts.exit_code);
    }

    if (opts.mode == CliMode::Help)
    {
        if (!opts.silent)
        {
            std::cout << paping::common::cli_usage_text();
        }
        return to_exit_status(ExitCode::Success);
    }

    // [US-04 / US-21] Validacao estruturada offline de payload JSON (nao exige certificados nem rede)
    if (opts.mode == CliMode::ValidateJson)
    {
        auto json_opts = opts.strict_json
            ? paping::common::JsonValidationOptions::strict_agent_envelope()
            : paping::common::JsonValidationOptions::standard();
        auto res = paping::common::parse_json_input_argument(opts.data_arg, json_opts, &std::cin);
        if (res.valid)
        {
            if (!opts.silent)
            {
                std::cout << "[JSON OK] Valido (nos: " << res.payload.node_count
                          << ", profundidade: " << res.payload.depth
                          << ", bytes: " << res.payload.canonical_json.size() << ")" << std::endl;
                std::cout << res.payload.canonical_json << std::endl;
            }
            res.payload.clear_sensitive();
            return to_exit_status(ExitCode::Success);
        }
        if (!opts.silent)
        {
            std::cerr << "[ERRO JSON] (" << paping::common::json_validation_error_name(res.error_code)
                      << ") " << res.error_message << std::endl;
        }
        return to_exit_status(ExitCode::CliOrValidationError);
    }

    // Localiza certificados mTLS
    auto certs_dir = opts.certs_dir.empty() ? find_certs_dir() : opts.certs_dir;
    if (!std::filesystem::exists(certs_dir / "ca.crt"))
    {
        if (!opts.silent)
        {
            std::cerr << "[AVISO] Certificados nao encontrados em " << certs_dir
                      << ". Execute 'python3 scripts/generate_test_certs.py'"
                      << " primeiro." << std::endl;
        }
        return to_exit_status(ExitCode::NetworkOrTlsError);
    }

    try
    {
        switch (opts.mode)
        {
            case CliMode::SendJson:
                return run_json_send(
                    opts.target, opts.port, opts.data_arg, certs_dir,
                    opts.silent, opts.strict_json, opts.lightweight);

            case CliMode::Tunnel:
                return run_persistent_tunnel(
                    opts.target, opts.port, certs_dir,
                    opts.silent, opts.strict_json, opts.lightweight);

            case CliMode::Pipe:
                return run_pipe_send(
                    opts.target, opts.port, certs_dir,
                    opts.silent, opts.lightweight);

            case CliMode::Daemon:
                return run_daemon(
                    opts.port, certs_dir,
                    opts.lightweight || paping::net::TlsContextFactory::is_arm_hardware());

            case CliMode::Ping:
                return run_ping(opts.target, opts.port, certs_dir, opts.lightweight);

            case CliMode::AuditTls:
            {
                paping::net::TlsConfig server_cfg{certs_dir / "ca.crt", certs_dir / "server.crt",
                                                  certs_dir / "server.key", std::nullopt};
                paping::net::TlsConfig client_cfg{certs_dir / "ca.crt", certs_dir / "client.crt",
                                                  certs_dir / "client.key", std::nullopt};
                auto server_ctx = paping::net::TlsContextFactory::create_server_context(server_cfg);
                auto client_ctx = paping::net::TlsContextFactory::create_client_context(client_cfg);
                if (opts.silent)
                {
                    auto s_rep = paping::net::TlsContextFactory::audit_context(server_ctx);
                    auto c_rep = paping::net::TlsContextFactory::audit_context(client_ctx);
                    return to_exit_status((s_rep.tls13_only && c_rep.tls13_only)
                                              ? ExitCode::Success
                                              : ExitCode::SecurityAuditError);
                }
                bool server_ok = audit_tls_or_abort(server_ctx, "Servidor");
                bool client_ok = audit_tls_or_abort(client_ctx, "Cliente");
                return to_exit_status((server_ok && client_ok)
                                          ? ExitCode::Success
                                          : ExitCode::SecurityAuditError);
            }

            case CliMode::Broadcast:
                return run_broadcaster(certs_dir);

            case CliMode::Headless:
            {
                std::size_t max_users = (opts.max_users > 0) ? opts.max_users : 20;
                return run_server("NAS-Storage", opts.port, max_users, certs_dir, "", true, opts.storage_dir);
            }

            case CliMode::Server:
            {
                if (opts.headless_flag)
                {
                    std::size_t max_users = (opts.max_users > 0) ? opts.max_users : 20;
                    return run_server("NAS-Storage", opts.port, max_users, certs_dir, "", true, opts.storage_dir);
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

                return run_server(nick, opts.port, max_users, certs_dir, quick_msg, false);
            }

            case CliMode::Client:
            {
                // [US-03] Resolucao de Alias para o IP correspondente via aliases.json
                std::string host = paping::common::resolve_alias_or_ip(opts.target, "aliases.json", opts.silent);

                std::string nick = read_input("Seu nickname: ");
                if (nick.empty())
                    nick = "Usuario";

                std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

                return run_client(nick, host, opts.port, certs_dir, quick_msg);
            }

            case CliMode::Help:
            case CliMode::ValidateJson:
            case CliMode::Interactive:
                break;
        }

        // === Modo interativo — Menu principal ===
        std::cout << std::endl;
        std::cout << "  [1] Iniciar Servidor (Admin)" << std::endl;
        std::cout << "  [2] Conectar a um Servidor (suporta Alias)" << std::endl;
        std::cout << "  [3] Disparar Avisos em Lote (Broadcast LAN)" << std::endl;
        std::cout << "  [4] Iniciar Servidor Headless (NAS Daemon, US-10)" << std::endl;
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

            return run_server(nick, port, max_users, certs_dir, quick_msg, false);
        }

        if (choice == "2")
        {
            std::string nick = read_input("Seu nickname: ");
            if (nick.empty())
                nick = "Usuario";

            std::string quick_msg = read_input("Mensagem rapida (Enter vazio): ");

            std::string raw_host = read_input("IP ou Alias do servidor: ");
            if (raw_host.empty())
                raw_host = "127.0.0.1";

            // [US-03] Resolucao de Alias para IP via aliases.json
            std::string host = paping::common::resolve_alias_or_ip(raw_host);

            std::uint16_t port = read_port("Porta", 8443);

            return run_client(nick, host, port, certs_dir, quick_msg);
        }

        if (choice == "3")
        {
            return run_broadcaster(certs_dir);
        }

        if (choice == "4")
        {
            std::uint16_t port = read_port("Porta de escuta do NAS", 8443);
            return run_server("NAS-Storage", port, 20, certs_dir, "", true);
        }

        if (choice == "0" || choice.empty())
        {
            std::cout << "Ate mais!" << std::endl;
            return to_exit_status(ExitCode::Success);
        }

        std::cerr << "[ERRO] Opcao invalida." << std::endl;
        return to_exit_status(ExitCode::CliOrValidationError);
    }
    catch (const std::exception &e)
    {
        if (!opts.silent)
        {
            std::cerr << "[ERRO] Excecao: " << e.what() << std::endl;
        }
        return to_exit_status(ExitCode::NetworkOrTlsError);
    }
}