#include <paping/net/file_transfer.hpp>
#include <paping/common/memory_utils.hpp>

#include <cstring>
#include <iostream>

namespace paping::net {

    bool read_binary_file(
        const std::filesystem::path& filepath,
        std::vector<std::uint8_t>& out_bytes,
        std::string& out_error
    ) {
        std::error_code ec;
        if (!std::filesystem::exists(filepath, ec) || !std::filesystem::is_regular_file(filepath, ec)) {
            out_error = "Arquivo invalido ou inexistente: " + filepath.string();
            return false;
        }

        auto file_size = std::filesystem::file_size(filepath, ec);
        if (ec) {
            out_error = "Nao foi possivel obter o tamanho do arquivo: " + filepath.string();
            return false;
        }

        std::FILE* fp = std::fopen(filepath.string().c_str(), "rb");
        if (fp == nullptr) {
            out_error = "Nao foi possivel abrir o arquivo para leitura binaria ('rb'): " + filepath.string();
            return false;
        }

        out_bytes.resize(static_cast<std::size_t>(file_size));
        if (file_size > 0) {
            std::size_t read_count = std::fread(out_bytes.data(), 1, static_cast<std::size_t>(file_size), fp);
            if (read_count != static_cast<std::size_t>(file_size)) {
                std::fclose(fp);
                paping::common::secure_memzero(out_bytes.data(), out_bytes.size());
                out_bytes.clear();
                out_error = "Erro de I/O ao ler os bytes do arquivo: " + filepath.string();
                return false;
            }
        }

        std::fclose(fp);
        return true;
    }

    namespace {
        struct StreamContext : public std::enable_shared_from_this<StreamContext> {
            std::shared_ptr<TlsSession> session;
            std::FILE* fp{nullptr};
            std::string filename;
            std::size_t chunk_size{64 * 1024};
            std::vector<std::uint8_t> chunk_buf;
            std::function<void(bool, const std::string&)> on_finished;

            ~StreamContext() {
                close_file();
                if (!chunk_buf.empty()) {
                    paping::common::secure_memzero(chunk_buf.data(), chunk_buf.size());
                }
            }

            void close_file() {
                if (fp != nullptr) {
                    std::fclose(fp);
                    fp = nullptr;
                }
            }

            void send_next_chunk() {
                if (!session || session->is_closed()) {
                    close_file();
                    if (on_finished) {
                        on_finished(false, "Conexao encerrada durante o envio do arquivo.");
                    }
                    return;
                }

                chunk_buf.resize(1 + chunk_size);
                chunk_buf[0] = static_cast<std::uint8_t>(FileFrameType::FileChunk);

                std::size_t bytes_read = std::fread(chunk_buf.data() + 1, 1, chunk_size, fp);
                if (bytes_read > 0) {
                    auto self = shared_from_this();
                    session->send_with_callback(
                        chunk_buf.data(),
                        1 + bytes_read,
                        [self](const boost::system::error_code& ec) {
                            paping::common::secure_memzero(self->chunk_buf.data(), self->chunk_buf.size());
                            if (ec) {
                                self->close_file();
                                if (self->on_finished) {
                                    self->on_finished(false, "Falha na escrita mTLS: " + ec.message());
                                }
                                return;
                            }
                            self->send_next_chunk();
                        }
                    );
                } else {
                    bool had_error = (std::ferror(fp) != 0);
                    close_file();
                    paping::common::secure_memzero(chunk_buf.data(), chunk_buf.size());

                    if (had_error) {
                        if (on_finished) {
                            on_finished(false, "Erro de leitura local durante o envio do arquivo.");
                        }
                        return;
                    }

                    // Envia frame FileEnd (0x04)
                    std::uint8_t end_tag = static_cast<std::uint8_t>(FileFrameType::FileEnd);
                    auto self = shared_from_this();
                    session->send_with_callback(
                        &end_tag,
                        sizeof(end_tag),
                        [self](const boost::system::error_code& ec) {
                            if (self->on_finished) {
                                if (!ec) {
                                    self->on_finished(true, self->filename);
                                } else {
                                    self->on_finished(false, "Falha ao finalizar envio: " + ec.message());
                                }
                            }
                        }
                    );
                }
            }
        };
    } // namespace

    bool async_send_file(
        const std::shared_ptr<TlsSession>& session,
        const std::filesystem::path& filepath,
        std::string& out_error,
        std::function<void(bool success, const std::string& detail)> on_finished,
        std::size_t chunk_size
    ) {
        if (!session || session->is_closed()) {
            out_error = "Sessao mTLS inativa ou fechada.";
            return false;
        }

        std::error_code ec;
        if (!std::filesystem::exists(filepath, ec) || !std::filesystem::is_regular_file(filepath, ec)) {
            out_error = "Arquivo nao encontrado ou invalido: " + filepath.string();
            return false;
        }

        std::uint64_t total_size = static_cast<std::uint64_t>(std::filesystem::file_size(filepath, ec));
        if (ec) {
            out_error = "Falha ao consultar tamanho do arquivo: " + filepath.string();
            return false;
        }

        std::string filename = filepath.filename().string();
        if (filename.empty() || filename.size() > 65535) {
            out_error = "Nome de arquivo invalido.";
            return false;
        }

        std::FILE* fp = std::fopen(filepath.string().c_str(), "rb");
        if (fp == nullptr) {
            out_error = "Nao foi possivel abrir o arquivo em modo 'rb': " + filepath.string();
            return false;
        }

        auto ctx = std::make_shared<StreamContext>();
        ctx->session = session;
        ctx->fp = fp;
        ctx->filename = filename;
        ctx->chunk_size = (chunk_size > 0) ? chunk_size : (64 * 1024);
        ctx->on_finished = std::move(on_finished);

        // Monta frame FileStart: [0x02][total_size (8B)][name_len (2B)][filename]
        std::uint64_t net_size = paping::common::host_to_network64(total_size);
        std::uint16_t net_name_len = paping::common::host_to_network16(static_cast<std::uint16_t>(filename.size()));

        std::vector<std::uint8_t> start_frame(1 + sizeof(net_size) + sizeof(net_name_len) + filename.size());
        start_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileStart);
        std::memcpy(start_frame.data() + 1, &net_size, sizeof(net_size));
        std::memcpy(start_frame.data() + 1 + sizeof(net_size), &net_name_len, sizeof(net_name_len));
        std::memcpy(start_frame.data() + 1 + sizeof(net_size) + sizeof(net_name_len), filename.data(), filename.size());

        session->send_with_callback(
            start_frame.data(),
            start_frame.size(),
            [ctx](const boost::system::error_code& write_ec) {
                if (write_ec) {
                    ctx->close_file();
                    if (ctx->on_finished) {
                        ctx->on_finished(false, "Falha ao enviar cabecalho do arquivo: " + write_ec.message());
                    }
                    return;
                }
                ctx->send_next_chunk();
            }
        );

        return true;
    }

    FileReceiver::FileReceiver(std::filesystem::path target_dir)
        : target_dir_(std::move(target_dir)),
          space_query_fn_([](const std::filesystem::path& dir) -> std::uint64_t {
              std::error_code ec;
              auto space_info = std::filesystem::space(dir, ec);
              if (ec) {
                  return 0;
              }
              return static_cast<std::uint64_t>(space_info.available);
          }) {}

    FileReceiver::~FileReceiver() {
        abort_current_transfer();
    }

    void FileReceiver::set_target_directory(std::filesystem::path target_dir) {
        target_dir_ = std::move(target_dir);
    }

    void FileReceiver::abort_current_transfer() {
        if (current_file_ != nullptr) {
            std::fclose(current_file_);
            current_file_ = nullptr;
        }
        if (transfer_active_ && !current_filepath_.empty()) {
            std::error_code ec;
            std::filesystem::remove(current_filepath_, ec);
        }
        current_filepath_.clear();
        current_filename_.clear();
        expected_size_ = 0;
        received_bytes_ = 0;
        transfer_active_ = false;
    }

    void FileReceiver::abort_with_disk_full(const std::shared_ptr<TlsSession>& session, const std::string& filename) {
        std::string friendly_msg = "[ERRO] Disco Cheio: espaco em disco insuficiente no destino para salvar '" + filename + "'. Transferencia abortada.";
        abort_with_error(session, friendly_msg);
    }

    void FileReceiver::abort_with_error(const std::shared_ptr<TlsSession>& session, const std::string& friendly_msg) {
        abort_current_transfer();

        if (on_error_) {
            on_error_(friendly_msg);
        }

        if (session && !session->is_closed()) {
            std::vector<std::uint8_t> err_frame(1 + friendly_msg.size());
            err_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileError);
            std::memcpy(err_frame.data() + 1, friendly_msg.data(), friendly_msg.size());
            session->send_and_close(err_frame.data(), err_frame.size());
        }
    }

    bool FileReceiver::handle_frame(const std::shared_ptr<TlsSession>& session, const std::vector<std::uint8_t>& data) {
        if (!is_file_protocol_frame(data)) {
            return false;
        }

        auto type = static_cast<FileFrameType>(data[0]);

        switch (type) {
            case FileFrameType::FileStart: {
                // Minimo: 1B tag + 8B size + 2B name_len = 11 bytes
                if (data.size() < 11) {
                    abort_with_error(session, "[ERRO] Cabecalho de arquivo corrompido.");
                    return true;
                }

                abort_current_transfer();

                std::uint64_t net_size = 0;
                std::uint16_t net_name_len = 0;
                std::memcpy(&net_size, data.data() + 1, sizeof(net_size));
                std::memcpy(&net_name_len, data.data() + 1 + sizeof(net_size), sizeof(net_name_len));

                std::uint64_t total_size = paping::common::network_to_host64(net_size);
                std::uint16_t name_len = paping::common::network_to_host16(net_name_len);

                if (name_len == 0 || data.size() != static_cast<std::size_t>(11 + name_len)) {
                    abort_with_error(session, "[ERRO] Metadados de nome do arquivo invalidos.");
                    return true;
                }

                std::string raw_name(reinterpret_cast<const char*>(data.data() + 11), name_len);
                // Sanitiza contra Path Traversal mantendo apenas o filename
                std::string safe_name = std::filesystem::path(raw_name).filename().string();
                if (safe_name.empty() || safe_name == "." || safe_name == "..") {
                    abort_with_error(session, "[ERRO] Nome de arquivo rejeitado por seguranca.");
                    return true;
                }

                std::error_code ec;
                std::filesystem::create_directories(target_dir_, ec);
                if (ec) {
                    abort_with_error(session, "[ERRO] Falha ao preparar diretorio de destino.");
                    return true;
                }

                // Checagem previa de espaco livre em disco
                std::uint64_t available_bytes = space_query_fn_ ? space_query_fn_(target_dir_) : 0;
                if (available_bytes < total_size || (total_size == 0 && available_bytes == 0)) {
                    abort_with_disk_full(session, safe_name);
                    return true;
                }

                current_filename_ = safe_name;
                current_filepath_ = target_dir_ / safe_name;
                expected_size_ = total_size;
                received_bytes_ = 0;

                current_file_ = std::fopen(current_filepath_.string().c_str(), "wb");
                if (current_file_ == nullptr) {
                    abort_with_error(session, "[ERRO] Nao foi possivel criar o arquivo no destino: " + safe_name);
                    return true;
                }

                transfer_active_ = true;
                return true;
            }

            case FileFrameType::FileChunk: {
                if (!transfer_active_ || current_file_ == nullptr) {
                    return true;
                }

                std::size_t chunk_len = data.size() - 1;
                if (chunk_len == 0) {
                    return true;
                }

                // Checagem continua de limite de espaco em disco durante a transferencia
                std::uint64_t available_bytes = space_query_fn_ ? space_query_fn_(target_dir_) : 0;
                if (available_bytes < chunk_len) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                if (received_bytes_ + chunk_len > expected_size_) {
                    abort_with_error(session, "[ERRO] Tamanho de dados recebidos excede o tamanho declarado do arquivo.");
                    return true;
                }

                std::size_t written = std::fwrite(data.data() + 1, 1, chunk_len, current_file_);
                if (written != chunk_len) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                received_bytes_ += written;
                return true;
            }

            case FileFrameType::FileEnd: {
                if (!transfer_active_ || current_file_ == nullptr) {
                    return true;
                }

                int flush_res = std::fflush(current_file_);
                std::fclose(current_file_);
                current_file_ = nullptr;

                if (flush_res != 0) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                if (received_bytes_ != expected_size_) {
                    abort_with_error(session, "[ERRO] Arquivo recebido incompleto ou truncado.");
                    return true;
                }

                auto saved_path = current_filepath_;
                auto total = received_bytes_;
                transfer_active_ = false;
                current_filepath_.clear();
                current_filename_.clear();
                expected_size_ = 0;
                received_bytes_ = 0;

                if (on_completed_) {
                    on_completed_(saved_path, total);
                }
                return true;
            }

            case FileFrameType::FileError: {
                std::string err_msg(reinterpret_cast<const char*>(data.data() + 1), data.size() - 1);
                abort_current_transfer();
                if (on_error_) {
                    on_error_(err_msg);
                }
                if (session && !session->is_closed()) {
                    session->close();
                }
                return true;
            }
        }

        return false;
    }

} // namespace paping::net
