#include <paping/net/file_transfer.hpp>
#include <paping/common/memory_utils.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iostream>

#include <openssl/evp.h>

namespace paping::net {

    namespace {
        /**
         * @brief Posicionamento de arquivo de 64 bits multiplataforma (suporta arquivos > 4 GB como os 15 GB da US-14).
         */
        bool seek_file_64(std::FILE* fp, std::uint64_t offset) noexcept {
            if (fp == nullptr) return false;
#if defined(_WIN32)
            return _fseeki64(fp, static_cast<__int64>(offset), SEEK_SET) == 0;
#else
            return fseeko(fp, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
        }
    } // namespace

    // ============================================================================
    // Barra de Progresso Visual (US-14) e Checksum CRC32 (US-14)
    // ============================================================================

    std::string format_progress_bar(
        std::uint64_t transferred_bytes,
        std::uint64_t total_bytes,
        std::size_t bar_width
    ) {
        if (bar_width == 0) {
            bar_width = 20;
        }
        std::uint64_t clamped = (total_bytes > 0) ? std::min(transferred_bytes, total_bytes) : 0;
        int percent = (total_bytes > 0)
            ? static_cast<int>((clamped * 100ULL) / total_bytes)
            : 100;
        std::size_t filled = (total_bytes > 0)
            ? static_cast<std::size_t>((clamped * bar_width) / total_bytes)
            : bar_width;

        std::string bar = "[";
        bar.append(filled, '#');
        bar.append(bar_width - filled, '-');
        bar += "] " + std::to_string(percent) + "% (" +
               std::to_string(clamped) + "/" + std::to_string(total_bytes) + " B)";
        return bar;
    }

    namespace {
        constexpr std::array<std::uint32_t, 256> make_crc32_table() noexcept {
            std::array<std::uint32_t, 256> table{};
            for (std::uint32_t i = 0; i < 256; ++i) {
                std::uint32_t c = i;
                for (int bit = 0; bit < 8; ++bit) {
                    c = ((c & 1U) != 0U) ? ((c >> 1U) ^ 0xEDB88320U) : (c >> 1U);
                }
                table[i] = c;
            }
            return table;
        }
        constexpr auto kCrc32Table = make_crc32_table();
    } // namespace

    std::uint32_t compute_chunk_checksum(const std::uint8_t* data, std::size_t length) noexcept {
        if (data == nullptr || length == 0) {
            return 0;
        }

        std::uint32_t crc = 0xFFFFFFFFU;
        for (std::size_t i = 0; i < length; ++i) {
            crc = kCrc32Table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
        }
        return ~crc;
    }

    // ============================================================================
    // Validacao da Pasta Downloads (US-17) e Limpeza de .tmp em Cache (US-18)
    // ============================================================================

    std::filesystem::path get_downloads_directory() {
        return std::filesystem::path("Downloads");
    }

    bool is_valid_downloads_directory(const std::filesystem::path& dir_path) noexcept {
        if (dir_path.empty()) {
            return false;
        }

        // Bloqueia qualquer tentativa de Path Traversal ("..") no caminho do diretorio
        for (const auto& part : dir_path) {
            if (part == "..") {
                return false;
            }
        }

        std::filesystem::path norm = dir_path.lexically_normal();
        std::filesystem::path folder_name = norm.filename();
        if (folder_name.empty() || folder_name == ".") {
            folder_name = norm.parent_path().filename();
        }

        return folder_name == "Downloads";
    }

    namespace {
        void overwrite_and_remove_file(const std::filesystem::path& file_path) noexcept {
            std::error_code ec;
            if (!std::filesystem::exists(file_path, ec) || !std::filesystem::is_regular_file(file_path, ec)) {
                return;
            }
            auto fsize = std::filesystem::file_size(file_path, ec);
            if (!ec && fsize > 0) {
                if (std::FILE* fp = std::fopen(file_path.string().c_str(), "r+b")) {
                    std::vector<std::uint8_t> zeros(std::min<std::uint64_t>(fsize, 64 * 1024), 0);
                    std::uint64_t rem = fsize;
                    while (rem > 0) {
                        std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(rem, zeros.size()));
                        if (std::fwrite(zeros.data(), 1, chunk, fp) != chunk) {
                            break;
                        }
                        rem -= chunk;
                    }
                    std::fflush(fp);
                    std::fclose(fp);
                }
            }
            std::filesystem::remove(file_path, ec);
        }
    } // namespace

    std::size_t cleanup_temp_files_in_dir(const std::filesystem::path& dir_path) noexcept {
        std::error_code ec;
        if (!std::filesystem::exists(dir_path, ec) || !std::filesystem::is_directory(dir_path, ec)) {
            return 0;
        }

        std::size_t removed_count = 0;
        for (const auto& entry : std::filesystem::directory_iterator(dir_path, ec)) {
            if (ec) break;
            std::error_code entry_ec;
            if (entry.is_regular_file(entry_ec) && entry.path().extension() == ".tmp") {
                auto p = entry.path();
                overwrite_and_remove_file(p);
                if (!std::filesystem::exists(p, entry_ec)) {
                    ++removed_count;
                }
            }
        }
        return removed_count;
    }

    bool has_residual_temp_files(const std::filesystem::path& dir_path) noexcept {
        std::error_code ec;
        if (!std::filesystem::exists(dir_path, ec) || !std::filesystem::is_directory(dir_path, ec)) {
            return false;
        }

        for (const auto& entry : std::filesystem::directory_iterator(dir_path, ec)) {
            if (ec) break;
            std::error_code entry_ec;
            if (entry.is_regular_file(entry_ec) && entry.path().extension() == ".tmp") {
                return true;
            }
        }
        return false;
    }

    // ============================================================================
    // Privacidade de Nomes de Arquivo no Terminal do Servidor (US-18)
    // ============================================================================

    std::string mask_filename(const std::string& filename) {
        static const std::string kMaskedBase = "arquivo_***";

        // Considera apenas o nome base (descarta eventuais diretorios do caminho)
        std::filesystem::path base_name = std::filesystem::path(filename).filename();
        std::string ext = base_name.extension().string(); // inclui o ponto, ex: ".pdf"

        // Extensao so e exibida se for curta e estritamente alfanumerica (ex: .pdf, .docx, .mp4).
        // Extensoes longas ou com simbolos poderiam carregar parte do nome original.
        constexpr std::size_t kMaxExtChars = 8;
        if (ext.size() < 2 || ext.size() - 1 > kMaxExtChars) {
            return kMaskedBase;
        }
        for (std::size_t i = 1; i < ext.size(); ++i) {
            if (std::isalnum(static_cast<unsigned char>(ext[i])) == 0) {
                return kMaskedBase;
            }
        }
        return kMaskedBase + ext;
    }

    std::string mask_filenames_in_message(const std::string& message) {
        auto first = message.find('\'');
        auto last = message.rfind('\'');
        if (first == std::string::npos || last == std::string::npos || last <= first) {
            return message;
        }
        std::string quoted = message.substr(first + 1, last - first - 1);
        if (quoted.empty()) {
            return message;
        }
        return message.substr(0, first + 1) + mask_filename(quoted) + message.substr(last);
    }

    // ============================================================================
    // Hashes MD5/SHA256 no Carregamento (US-22) — OpenSSL EVP API
    // ============================================================================

    namespace {
        // Bloco de leitura usado para hashing de arquivos em disco (baixo uso de RAM)
        constexpr std::size_t HASH_READ_BLOCK_SIZE = 1024 * 1024; // 1 MB
    } // namespace

    struct FileHasher::Impl {
        EVP_MD_CTX* md5_ctx{nullptr};
        EVP_MD_CTX* sha256_ctx{nullptr};

        Impl() : md5_ctx(EVP_MD_CTX_new()), sha256_ctx(EVP_MD_CTX_new()) {}
        ~Impl() {
            EVP_MD_CTX_free(md5_ctx);
            EVP_MD_CTX_free(sha256_ctx);
        }
        Impl(const Impl&) = delete;
        Impl& operator=(const Impl&) = delete;
    };

    FileHasher::FileHasher() : impl_(std::make_unique<Impl>()) {
        (void)reset();
    }

    FileHasher::~FileHasher() = default;

    bool FileHasher::reset() noexcept {
        bytes_hashed_ = 0;
        active_ = false;
        if (!impl_ || impl_->md5_ctx == nullptr || impl_->sha256_ctx == nullptr) {
            return false;
        }
        if (EVP_DigestInit_ex(impl_->md5_ctx, EVP_md5(), nullptr) != 1) {
            return false;
        }
        if (EVP_DigestInit_ex(impl_->sha256_ctx, EVP_sha256(), nullptr) != 1) {
            return false;
        }
        active_ = true;
        return true;
    }

    void FileHasher::update(const std::uint8_t* data, std::size_t length) noexcept {
        if (!active_ || data == nullptr || length == 0) {
            return;
        }
        if (EVP_DigestUpdate(impl_->md5_ctx, data, length) != 1 ||
            EVP_DigestUpdate(impl_->sha256_ctx, data, length) != 1) {
            active_ = false;
            return;
        }
        bytes_hashed_ += length;
    }

    bool FileHasher::update_from_file(const std::filesystem::path& filepath, std::uint64_t length, std::string& out_error) {
        if (!active_) {
            out_error = "Calculadora de hash nao inicializada.";
            return false;
        }
        if (length == 0) {
            return true;
        }

        std::FILE* fp = std::fopen(filepath.string().c_str(), "rb");
        if (fp == nullptr) {
            out_error = "Nao foi possivel abrir o arquivo para calculo de hash: " + filepath.string();
            return false;
        }

        paping::common::SecureBuffer block(HASH_READ_BLOCK_SIZE);
        std::uint64_t remaining = length;
        bool ok = true;
        while (remaining > 0) {
            std::size_t to_read = static_cast<std::size_t>(
                std::min<std::uint64_t>(remaining, static_cast<std::uint64_t>(HASH_READ_BLOCK_SIZE)));
            std::size_t got = std::fread(block.data(), 1, to_read, fp);
            if (got == 0) {
                ok = false;
                break;
            }
            update(block.data(), got);
            remaining -= got;
        }
        std::fclose(fp);
        block.clean();

        if (!ok || !active_) {
            out_error = "Erro de leitura ao calcular hash do arquivo: " + filepath.string();
            return false;
        }
        return true;
    }

    bool FileHasher::finalize_raw(std::uint8_t (&out_md5)[MD5_DIGEST_BYTES],
                                  std::uint8_t (&out_sha256)[SHA256_DIGEST_BYTES]) noexcept {
        if (!active_) {
            return false;
        }
        active_ = false;
        unsigned int md5_len = 0;
        unsigned int sha_len = 0;
        if (EVP_DigestFinal_ex(impl_->md5_ctx, out_md5, &md5_len) != 1 ||
            EVP_DigestFinal_ex(impl_->sha256_ctx, out_sha256, &sha_len) != 1) {
            return false;
        }
        return md5_len == MD5_DIGEST_BYTES && sha_len == SHA256_DIGEST_BYTES;
    }

    FileHashes FileHasher::finalize() {
        std::uint8_t md5_raw[MD5_DIGEST_BYTES] = {0};
        std::uint8_t sha_raw[SHA256_DIGEST_BYTES] = {0};
        FileHashes result;
        if (finalize_raw(md5_raw, sha_raw)) {
            result.md5 = bytes_to_hex(md5_raw, sizeof(md5_raw));
            result.sha256 = bytes_to_hex(sha_raw, sizeof(sha_raw));
        }
        return result;
    }

    std::string bytes_to_hex(const std::uint8_t* data, std::size_t length) {
        static const char kHex[] = "0123456789abcdef";
        std::string out;
        if (data == nullptr) {
            return out;
        }
        out.reserve(length * 2);
        for (std::size_t i = 0; i < length; ++i) {
            out.push_back(kHex[(data[i] >> 4) & 0x0F]);
            out.push_back(kHex[data[i] & 0x0F]);
        }
        return out;
    }

    bool compute_file_hashes(const std::filesystem::path& filepath, FileHashes& out_hashes, std::string& out_error) {
        out_hashes = FileHashes{};
        std::error_code ec;
        if (!std::filesystem::exists(filepath, ec) || !std::filesystem::is_regular_file(filepath, ec)) {
            out_error = "Arquivo invalido ou inexistente: " + filepath.string();
            return false;
        }
        auto size = std::filesystem::file_size(filepath, ec);
        if (ec) {
            out_error = "Nao foi possivel obter o tamanho do arquivo: " + filepath.string();
            return false;
        }

        FileHasher hasher;
        if (!hasher.reset()) {
            out_error = "Falha ao inicializar MD5/SHA256 no OpenSSL.";
            return false;
        }
        if (!hasher.update_from_file(filepath, static_cast<std::uint64_t>(size), out_error)) {
            return false;
        }
        out_hashes = hasher.finalize();
        if (out_hashes.md5.empty() || out_hashes.sha256.empty()) {
            out_error = "Falha ao finalizar os hashes do arquivo: " + filepath.string();
            return false;
        }
        return true;
    }

    std::string compute_file_md5(const std::filesystem::path& filepath, std::string& out_error) {
        FileHashes hashes;
        return compute_file_hashes(filepath, hashes, out_error) ? hashes.md5 : std::string{};
    }

    std::string compute_file_sha256(const std::filesystem::path& filepath, std::string& out_error) {
        FileHashes hashes;
        return compute_file_hashes(filepath, hashes, out_error) ? hashes.sha256 : std::string{};
    }

    // ============================================================================
    // Leitura Binaria Local (US-02)
    // ============================================================================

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

    // ============================================================================
    // ChunkedFileReader — Leitura em Blocos Otimizada para Baixo Uso de RAM (US-14)
    // ============================================================================

    ChunkedFileReader::~ChunkedFileReader() noexcept {
        close();
    }

    bool ChunkedFileReader::open(
        const std::filesystem::path& filepath,
        std::string& out_error,
        std::size_t chunk_size,
        std::uint64_t start_offset
    ) {
        close();

        std::error_code ec;
        if (!std::filesystem::exists(filepath, ec) || !std::filesystem::is_regular_file(filepath, ec)) {
            out_error = "Arquivo nao encontrado ou invalido: " + filepath.string();
            return false;
        }

        total_size_ = static_cast<std::uint64_t>(std::filesystem::file_size(filepath, ec));
        if (ec) {
            out_error = "Falha ao consultar tamanho do arquivo: " + filepath.string();
            return false;
        }

        if (start_offset > total_size_) {
            out_error = "Offset de retomada excede o tamanho total do arquivo.";
            return false;
        }

        fp_ = std::fopen(filepath.string().c_str(), "rb");
        if (fp_ == nullptr) {
            out_error = "Nao foi possivel abrir o arquivo em modo 'rb': " + filepath.string();
            return false;
        }

        chunk_size_ = (chunk_size > 0) ? chunk_size : DEFAULT_FILE_CHUNK_SIZE;
        reusable_buffer_.resize(chunk_size_);
        peak_ram_bytes_ = chunk_size_;

        if (start_offset > 0) {
            if (!seek_file_64(fp_, start_offset)) {
                close();
                out_error = "Falha ao posicionar arquivo no byte de retomada: " + std::to_string(start_offset);
                return false;
            }
        }

        current_offset_ = start_offset;
        next_chunk_index_ = static_cast<std::uint32_t>(start_offset / chunk_size_);
        return true;
    }

    void ChunkedFileReader::close() noexcept {
        if (fp_ != nullptr) {
            std::fclose(fp_);
            fp_ = nullptr;
        }
        reusable_buffer_.clean();
        reusable_buffer_.resize(0);
        total_size_ = 0;
        current_offset_ = 0;
        next_chunk_index_ = 0;
    }

    bool ChunkedFileReader::seek_to_offset(std::uint64_t byte_offset) noexcept {
        if (fp_ == nullptr || byte_offset > total_size_) {
            return false;
        }
        if (!seek_file_64(fp_, byte_offset)) {
            return false;
        }
        current_offset_ = byte_offset;
        next_chunk_index_ = static_cast<std::uint32_t>(byte_offset / chunk_size_);
        return true;
    }

    bool ChunkedFileReader::read_next_chunk(
        std::vector<std::uint8_t>& out_chunk_bytes,
        std::uint32_t& out_chunk_index,
        std::uint64_t& out_chunk_offset,
        std::uint32_t& out_checksum,
        std::string& out_error
    ) {
        out_chunk_bytes.clear();
        out_checksum = 0;

        if (fp_ == nullptr) {
            out_error = "Leitor de chunks nao esta aberto.";
            return false;
        }

        if (current_offset_ >= total_size_) {
            return true; // EOF normal
        }

        if (reusable_buffer_.size() < chunk_size_) {
            reusable_buffer_.resize(chunk_size_);
        }
        peak_ram_bytes_ = std::max(peak_ram_bytes_, reusable_buffer_.size());

        std::uint64_t offset_before = current_offset_;
        std::size_t bytes_read = std::fread(reusable_buffer_.data(), 1, chunk_size_, fp_);
        if (bytes_read == 0) {
            if (std::ferror(fp_) != 0) {
                reusable_buffer_.clean();
                out_error = "Erro de leitura em disco durante o fatiamento em chunks.";
                return false;
            }
            return true; // EOF
        }

        out_chunk_index = next_chunk_index_++;
        out_chunk_offset = offset_before;
        out_checksum = compute_chunk_checksum(reusable_buffer_.data(), bytes_read);

        out_chunk_bytes.assign(reusable_buffer_.data(), reusable_buffer_.data() + bytes_read);
        reusable_buffer_.clean();

        current_offset_ += bytes_read;
        return true;
    }

    bool ChunkedFileReader::read_chunk_at(
        std::uint64_t chunk_offset,
        std::size_t chunk_length,
        std::vector<std::uint8_t>& out_chunk_bytes,
        std::uint32_t& out_checksum,
        std::string& out_error
    ) {
        out_chunk_bytes.clear();
        out_checksum = 0;

        if (fp_ == nullptr) {
            out_error = "Leitor de chunks nao esta aberto para reenvio.";
            return false;
        }

        if (chunk_offset + chunk_length > total_size_ || chunk_length == 0) {
            out_error = "Intervalo de bloco invalido para reenvio.";
            return false;
        }

        std::uint64_t saved_offset = current_offset_;
        if (!seek_file_64(fp_, chunk_offset)) {
            out_error = "Falha no seek para reler o bloco corrompido.";
            return false;
        }

        if (reusable_buffer_.size() < chunk_length) {
            reusable_buffer_.resize(chunk_length);
        }
        peak_ram_bytes_ = std::max(peak_ram_bytes_, reusable_buffer_.size());

        std::size_t bytes_read = std::fread(reusable_buffer_.data(), 1, chunk_length, fp_);
        // Restaura a posicao original do cursor de leitura
        (void)seek_file_64(fp_, saved_offset);

        if (bytes_read != chunk_length) {
            reusable_buffer_.clean();
            out_error = "Falha ao reler todos os bytes do bloco solicitado para reenvio.";
            return false;
        }

        out_checksum = compute_chunk_checksum(reusable_buffer_.data(), bytes_read);
        out_chunk_bytes.assign(reusable_buffer_.data(), reusable_buffer_.data() + bytes_read);
        reusable_buffer_.clean();
        return true;
    }

    // ============================================================================
    // Streaming Assincrono de Arquivo com ACK/NACK por Chunk (US-02 e US-14)
    // ============================================================================

    namespace {
        // Cabecalho do FileChunk: [0x03 (1B)][chunk_index (4B)][chunk_offset (8B)][crc32 (4B)] = 17 bytes
        constexpr std::size_t FILE_CHUNK_HEADER_SIZE = 1 + sizeof(std::uint32_t) + sizeof(std::uint64_t) + sizeof(std::uint32_t);

        struct StreamContext : public std::enable_shared_from_this<StreamContext> {
            std::shared_ptr<TlsSession> session;
            ChunkedFileReader reader;
            std::string filename;
            std::vector<std::uint8_t> frame_buf;
            std::function<void(bool, const std::string&)> on_finished;
            FileProgressCallback on_progress;
            ChunkFrameMutatorFn chunk_mutator;
            std::shared_ptr<FileTransferStats> stats;
            std::uint64_t last_acked_byte{0};
            std::uint64_t in_flight_end_byte{0};
            FileHasher hasher; // [US-22] MD5/SHA256 calculados a medida que o arquivo e carregado
            std::uint32_t current_attempt{0};
            bool finished_called{false};

            ~StreamContext() {
                cleanup();
            }

            void cleanup() {
                reader.close();
                if (!frame_buf.empty()) {
                    paping::common::secure_memzero(frame_buf.data(), frame_buf.size());
                    frame_buf.clear();
                }
            }

            void complete(bool ok, const std::string& detail) {
                if (finished_called) return;
                finished_called = true;
                if (session) {
                    session->set_on_control_data(nullptr);
                    session->set_on_control_interrupted(nullptr);
                }
                if (stats) {
                    stats->peak_ram_bytes = std::max(stats->peak_ram_bytes, reader.peak_ram_usage());
                }
                cleanup();
                if (on_finished) {
                    on_finished(ok, detail);
                }
            }

            void handle_network_interruption(const boost::system::error_code& ec, const std::string& where) {
                if (finished_called) return;
                if (stats) {
                    stats->interrupted_by_rst = true;
                    stats->stopped_at_byte = last_acked_byte;
                }
                std::string msg = "[US-16 TCP RST] Transferencia de '" + filename +
                                  "' interrompida (" + where + ": " + ec.message() +
                                  ") no byte " + std::to_string(last_acked_byte) +
                                  ". Retome com --resume " + std::to_string(last_acked_byte) + ".";
                std::cerr << msg << std::endl;
                complete(false, msg);
            }

            void build_and_send_chunk_frame(
                std::uint32_t chunk_index,
                std::uint64_t chunk_offset,
                std::uint32_t crc32,
                const std::vector<std::uint8_t>& chunk_payload,
                std::uint32_t attempt
            ) {
                if (!session || session->is_closed()) {
                    complete(false, "Conexao encerrada durante o envio do arquivo no byte " +
                                    std::to_string(last_acked_byte) + ".");
                    return;
                }

                in_flight_end_byte = chunk_offset + chunk_payload.size();

                frame_buf.resize(FILE_CHUNK_HEADER_SIZE + chunk_payload.size());
                frame_buf[0] = static_cast<std::uint8_t>(FileFrameType::FileChunk);

                std::uint32_t net_idx = paping::common::host_to_network32(chunk_index);
                std::uint64_t net_off = paping::common::host_to_network64(chunk_offset);
                std::uint32_t net_crc = paping::common::host_to_network32(crc32);

                std::memcpy(frame_buf.data() + 1, &net_idx, sizeof(net_idx));
                std::memcpy(frame_buf.data() + 1 + sizeof(net_idx), &net_off, sizeof(net_off));
                std::memcpy(frame_buf.data() + 1 + sizeof(net_idx) + sizeof(net_off), &net_crc, sizeof(net_crc));
                std::memcpy(frame_buf.data() + FILE_CHUNK_HEADER_SIZE, chunk_payload.data(), chunk_payload.size());

                // Hook opcional para injecao de corrupcao em testes unitarios (US-14)
                if (chunk_mutator) {
                    chunk_mutator(chunk_index, attempt, frame_buf);
                }

                if (stats) {
                    if (attempt == 1) {
                        stats->chunks_sent++;
                        stats->bytes_sent += chunk_payload.size();
                    } else {
                        stats->chunks_retransmitted++;
                    }
                    stats->peak_ram_bytes = std::max(stats->peak_ram_bytes, reader.peak_ram_usage());
                }

                auto self = shared_from_this();
                session->send_with_callback(
                    frame_buf.data(),
                    frame_buf.size(),
                    [self](const boost::system::error_code& ec) {
                        if (!self->frame_buf.empty()) {
                            paping::common::secure_memzero(self->frame_buf.data(), self->frame_buf.size());
                        }
                        if (ec) {
                            if (is_tcp_rst_or_network_interruption(ec)) {
                                self->handle_network_interruption(ec, "write_chunk");
                            } else {
                                self->complete(false, "Falha na escrita mTLS no byte " +
                                                      std::to_string(self->last_acked_byte) + ": " + ec.message());
                            }
                        }
                    }
                );
            }

            void send_next_chunk() {
                if (!session || session->is_closed()) {
                    complete(false, "Conexao encerrada durante o envio do arquivo.");
                    return;
                }

                std::vector<std::uint8_t> chunk_bytes;
                std::uint32_t chunk_index = 0;
                std::uint64_t chunk_offset = 0;
                std::uint32_t crc32 = 0;
                std::string read_err;

                if (!reader.read_next_chunk(chunk_bytes, chunk_index, chunk_offset, crc32, read_err)) {
                    complete(false, read_err);
                    return;
                }

                if (!chunk_bytes.empty()) {
                    // [US-22] Alimenta MD5/SHA256 com os bytes originais do bloco carregado do disco
                    hasher.update(chunk_bytes.data(), chunk_bytes.size());
                    current_attempt = 1;
                    build_and_send_chunk_frame(chunk_index, chunk_offset, crc32, chunk_bytes, current_attempt);
                    paping::common::secure_memzero(chunk_bytes.data(), chunk_bytes.size());
                } else {
                    // Todos os chunks ja foram lidos, enviados e confirmados via ACK: envia FileEnd (0x04)
                    // [US-22] FileEnd estendido: [0x04][16B md5][32B sha256] para verificacao fim-a-fim
                    std::uint8_t md5_raw[MD5_DIGEST_BYTES] = {0};
                    std::uint8_t sha_raw[SHA256_DIGEST_BYTES] = {0};
                    std::vector<std::uint8_t> end_frame{static_cast<std::uint8_t>(FileFrameType::FileEnd)};
                    if (hasher.bytes_hashed() == reader.total_size() && hasher.finalize_raw(md5_raw, sha_raw)) {
                        end_frame.insert(end_frame.end(), md5_raw, md5_raw + MD5_DIGEST_BYTES);
                        end_frame.insert(end_frame.end(), sha_raw, sha_raw + SHA256_DIGEST_BYTES);
                        if (stats) {
                            stats->hashes.md5 = bytes_to_hex(md5_raw, MD5_DIGEST_BYTES);
                            stats->hashes.sha256 = bytes_to_hex(sha_raw, SHA256_DIGEST_BYTES);
                        }
                    }
                    auto self = shared_from_this();
                    session->send_with_callback(
                        end_frame.data(),
                        end_frame.size(),
                        [self](const boost::system::error_code& ec) {
                            if (!ec) {
                                self->complete(true, self->filename);
                            } else {
                                self->complete(false, "Falha ao finalizar envio: " + ec.message());
                            }
                        }
                    );
                }
            }

            void resend_failed_chunk(std::uint32_t chunk_index, std::uint64_t chunk_offset, std::uint32_t chunk_length) {
                std::vector<std::uint8_t> chunk_bytes;
                std::uint32_t crc32 = 0;
                std::string read_err;

                if (!reader.read_chunk_at(chunk_offset, chunk_length, chunk_bytes, crc32, read_err)) {
                    complete(false, read_err);
                    return;
                }

                ++current_attempt;
                build_and_send_chunk_frame(chunk_index, chunk_offset, crc32, chunk_bytes, current_attempt);
                paping::common::secure_memzero(chunk_bytes.data(), chunk_bytes.size());
            }
        };
    } // namespace

    bool async_send_file(
        const std::shared_ptr<TlsSession>& session,
        const std::filesystem::path& filepath,
        std::string& out_error,
        std::function<void(bool success, const std::string& detail)> on_finished,
        std::size_t chunk_size,
        std::uint64_t resume_offset,
        ChunkFrameMutatorFn chunk_mutator,
        std::shared_ptr<FileTransferStats> out_stats,
        FileProgressCallback on_progress
    ) {
        if (!session || session->is_closed()) {
            out_error = "Sessao mTLS inativa ou fechada.";
            return false;
        }

        std::string filename = filepath.filename().string();
        if (filename.empty() || filename.size() > 65535) {
            out_error = "Nome de arquivo invalido.";
            return false;
        }

        auto ctx = std::make_shared<StreamContext>();
        ctx->session = session;
        ctx->filename = filename;
        ctx->on_finished = std::move(on_finished);
        ctx->on_progress = std::move(on_progress);
        ctx->chunk_mutator = std::move(chunk_mutator);
        ctx->stats = std::move(out_stats);
        ctx->last_acked_byte = resume_offset;
        ctx->in_flight_end_byte = resume_offset;

        std::size_t effective_chunk_size = (chunk_size > 0) ? chunk_size : DEFAULT_FILE_CHUNK_SIZE;
        if (!ctx->reader.open(filepath, out_error, effective_chunk_size, resume_offset)) {
            return false;
        }

        // [US-22] Inicia o calculo de MD5/SHA256 no carregamento. Em caso de retomada (US-14),
        // o trecho ja transferido [0, resume_offset) e incorporado aos hashes antes do envio.
        if (ctx->hasher.reset() && resume_offset > 0) {
            std::string hash_err;
            if (!ctx->hasher.update_from_file(filepath, resume_offset, hash_err)) {
                out_error = hash_err;
                return false;
            }
        }

        if (ctx->stats) {
            ctx->stats->peak_ram_bytes = ctx->reader.peak_ram_usage();
        }

        // [US-16] Registra tratador de interrupcao abrupta (TCP RST) durante o envio do arquivo
        session->set_on_control_interrupted([ctx](const boost::system::error_code& ec, const std::string& where) {
            ctx->handle_network_interruption(ec, where);
        });

        // Registra o interceptador de controle na sessao para processar ACK e NACK de cada chunk (US-14)
        session->set_on_control_data([ctx](const std::vector<std::uint8_t>& data) -> bool {
            if (data.empty()) return false;
            auto tag = static_cast<FileFrameType>(data[0]);

            if (tag == FileFrameType::FileChunkAck) {
                // [0x06][uint32_t chunk_index]
                if (data.size() >= 5) {
                    ctx->last_acked_byte = ctx->in_flight_end_byte;
                    if (ctx->on_progress) {
                        std::uint64_t total = ctx->reader.total_size();
                        int pct = (total > 0) ? static_cast<int>((ctx->last_acked_byte * 100ULL) / total) : 100;
                        ctx->on_progress(ctx->last_acked_byte, total, pct);
                    }
                    ctx->send_next_chunk();
                }
                return true;
            }

            if (tag == FileFrameType::FileChunkNack) {
                // [0x07][uint32_t chunk_index][uint64_t chunk_offset][uint32_t chunk_length]
                if (data.size() >= 17) {
                    std::uint32_t net_idx = 0;
                    std::uint64_t net_off = 0;
                    std::uint32_t net_len = 0;
                    std::memcpy(&net_idx, data.data() + 1, sizeof(net_idx));
                    std::memcpy(&net_off, data.data() + 1 + sizeof(net_idx), sizeof(net_off));
                    std::memcpy(&net_len, data.data() + 1 + sizeof(net_idx) + sizeof(net_off), sizeof(net_len));

                    std::uint32_t idx = paping::common::network_to_host32(net_idx);
                    std::uint64_t off = paping::common::network_to_host64(net_off);
                    std::uint32_t len = paping::common::network_to_host32(net_len);

                    ctx->resend_failed_chunk(idx, off, len);
                }
                return true;
            }

            if (tag == FileFrameType::FileError) {
                std::string err_msg(reinterpret_cast<const char*>(data.data() + 1), data.size() - 1);
                ctx->complete(false, err_msg);
                // Retorna false para que o callback normal (on_data_) do cliente tambem receba o FileError
                return false;
            }

            return false;
        });

        // Monta frame FileStart:
        // [0x02][total_size (8B)][name_len (2B)][filename][resume_offset (8B)]
        std::uint64_t total_size = ctx->reader.total_size();
        std::uint64_t net_size = paping::common::host_to_network64(total_size);
        std::uint16_t net_name_len = paping::common::host_to_network16(static_cast<std::uint16_t>(filename.size()));
        std::uint64_t net_resume = paping::common::host_to_network64(resume_offset);

        std::vector<std::uint8_t> start_frame(1 + sizeof(net_size) + sizeof(net_name_len) + filename.size() + sizeof(net_resume));
        start_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileStart);
        std::memcpy(start_frame.data() + 1, &net_size, sizeof(net_size));
        std::memcpy(start_frame.data() + 1 + sizeof(net_size), &net_name_len, sizeof(net_name_len));
        std::memcpy(start_frame.data() + 1 + sizeof(net_size) + sizeof(net_name_len), filename.data(), filename.size());
        std::memcpy(start_frame.data() + 1 + sizeof(net_size) + sizeof(net_name_len) + filename.size(), &net_resume, sizeof(net_resume));

        session->send_with_callback(
            start_frame.data(),
            start_frame.size(),
            [ctx](const boost::system::error_code& write_ec) {
                if (write_ec) {
                    ctx->complete(false, "Falha ao enviar cabecalho do arquivo: " + write_ec.message());
                    return;
                }
                ctx->send_next_chunk();
            }
        );

        return true;
    }

    // ============================================================================
    // FileReceiver — Recebimento Seguro (US-02, US-14, US-17 e US-18)
    // ============================================================================

    FileReceiver::FileReceiver()
        : FileReceiver(get_downloads_directory(), true) {}

    FileReceiver::FileReceiver(std::filesystem::path target_dir, bool restrict_to_downloads)
        : target_dir_(std::move(target_dir)),
          restrict_to_downloads_(restrict_to_downloads),
          space_query_fn_([](const std::filesystem::path& dir) -> std::uint64_t {
              std::error_code ec;
              auto space_info = std::filesystem::space(dir, ec);
              if (ec) {
                  return 0;
              }
              return static_cast<std::uint64_t>(space_info.available);
          }) {
        if (restrict_to_downloads_ && !is_valid_downloads_directory(target_dir_)) {
            target_dir_ = get_downloads_directory();
        }
    }

    FileReceiver::~FileReceiver() {
        abort_current_transfer();
        (void)cleanup_temp_files();
    }

    bool FileReceiver::set_target_directory(std::filesystem::path target_dir) {
        if (restrict_to_downloads_ && !is_valid_downloads_directory(target_dir)) {
            return false;
        }
        target_dir_ = std::move(target_dir);
        return true;
    }

    void FileReceiver::set_restrict_to_downloads(bool restrict_enabled) {
        restrict_to_downloads_ = restrict_enabled;
        if (restrict_to_downloads_ && !is_valid_downloads_directory(target_dir_)) {
            target_dir_ = get_downloads_directory();
        }
    }

    void FileReceiver::clean_receive_buffer() noexcept {
        chunk_ram_buffer_.clean();
        chunk_ram_buffer_.resize(0);
    }

    void FileReceiver::remove_partial_file() noexcept {
        if (current_file_ != nullptr) {
            std::fclose(current_file_);
            current_file_ = nullptr;
        }
        std::error_code ec;
        if (!current_temp_filepath_.empty()) {
            overwrite_and_remove_file(current_temp_filepath_);
        }
        if (transfer_active_ && !current_filepath_.empty()) {
            overwrite_and_remove_file(current_filepath_);
        }
    }

    void FileReceiver::pause_for_resume() noexcept {
        if (current_file_ != nullptr) {
            std::fflush(current_file_);
            std::fclose(current_file_);
            current_file_ = nullptr;
        }
        clean_receive_buffer();
        transfer_active_ = false;
        hasher_valid_ = false;
    }

    std::uint64_t FileReceiver::handle_tcp_rst_interruption(const boost::system::error_code& ec) noexcept {
        if (!transfer_active_) {
            return 0;
        }
        std::uint64_t stopped_byte = received_bytes_;
        std::string fname = current_filename_;
        pause_for_resume();

        std::string msg = "[US-16 TCP RST] Recebimento de '" + fname +
                          "' interrompido no byte " + std::to_string(stopped_byte) +
                          " (" + ec.message() + "). Arquivo parcial preservado para retomada.";
        std::cerr << msg << std::endl;
        if (on_error_) {
            try {
                on_error_(msg);
            } catch (...) {}
        }
        return stopped_byte;
    }

    void FileReceiver::abort_current_transfer() {
        clean_receive_buffer();
        remove_partial_file();
        current_filepath_.clear();
        current_temp_filepath_.clear();
        current_filename_.clear();
        expected_size_ = 0;
        received_bytes_ = 0;
        current_chunk_retries_ = 0;
        transfer_active_ = false;
        hasher_valid_ = false;
    }

    std::size_t FileReceiver::cleanup_temp_files() noexcept {
        return cleanup_temp_files_in_dir(target_dir_);
    }

    bool FileReceiver::has_temp_files_in_cache() const noexcept {
        return has_residual_temp_files(target_dir_);
    }

    void FileReceiver::reject_current_transfer(const std::shared_ptr<TlsSession>& session) {
        std::string rejected_name = current_filename_.empty() ? "arquivo" : current_filename_;

        // [US-17] 1. Limpa imediatamente o buffer de dados na memoria RAM (secure_memzero)
        // [US-17] 2. Exclui o arquivo parcial (.tmp) para nao deixar rastros em disco
        abort_current_transfer();
        (void)cleanup_temp_files();
        last_transfer_rejected_ = true;

        std::string friendly_msg = "[Sistema] Envio Recusado: o destinatario recusou o arquivo '" +
                                   rejected_name + "'. Buffer RAM limpo e arquivo parcial excluido.";

        if (on_error_) {
            on_error_(friendly_msg);
        }

        // [US-17] 3. Envia notificacao de "Envio Recusado" ao remetente
        if (session && !session->is_closed()) {
            std::vector<std::uint8_t> err_frame(1 + friendly_msg.size());
            err_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileError);
            std::memcpy(err_frame.data() + 1, friendly_msg.data(), friendly_msg.size());
            session->send(err_frame.data(), err_frame.size());
        }
    }

    void FileReceiver::abort_with_disk_full(const std::shared_ptr<TlsSession>& session, const std::string& filename) {
        std::string friendly_msg = "[ERRO] Disco Cheio: espaco em disco insuficiente no destino para salvar '" + filename + "'. Transferencia abortada.";
        abort_with_error(session, friendly_msg);
    }

    void FileReceiver::abort_with_error(const std::shared_ptr<TlsSession>& session, const std::string& friendly_msg) {
        abort_current_transfer();
        (void)cleanup_temp_files();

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

                std::uint64_t net_size = 0;
                std::uint16_t net_name_len = 0;
                std::memcpy(&net_size, data.data() + 1, sizeof(net_size));
                std::memcpy(&net_name_len, data.data() + 1 + sizeof(net_size), sizeof(net_name_len));

                std::uint64_t total_size = paping::common::network_to_host64(net_size);
                std::uint16_t name_len = paping::common::network_to_host16(net_name_len);

                std::size_t base_len = static_cast<std::size_t>(11 + name_len);
                if (name_len == 0 || (data.size() != base_len && data.size() != base_len + sizeof(std::uint64_t))) {
                    abort_with_error(session, "[ERRO] Metadados de nome do arquivo invalidos.");
                    return true;
                }

                std::uint64_t resume_offset = 0;
                if (data.size() == base_len + sizeof(std::uint64_t)) {
                    std::uint64_t net_resume = 0;
                    std::memcpy(&net_resume, data.data() + base_len, sizeof(net_resume));
                    resume_offset = paping::common::network_to_host64(net_resume);
                }

                std::string raw_name(reinterpret_cast<const char*>(data.data() + 11), name_len);
                // Sanitiza contra Path Traversal mantendo apenas o nome base do arquivo
                std::string safe_name = std::filesystem::path(raw_name).filename().string();
                if (safe_name.empty() || safe_name == "." || safe_name == "..") {
                    abort_with_error(session, "[ERRO] Nome de arquivo rejeitado por seguranca.");
                    return true;
                }

                // [US-17] Verifica se a restricao de salvamento apenas na pasta Downloads esta ativa
                if (restrict_to_downloads_ && !is_valid_downloads_directory(target_dir_)) {
                    abort_with_error(session, "[ERRO] Violacao de seguranca (US-17): salvamento permitido apenas na pasta Downloads.");
                    return true;
                }

                std::error_code ec;
                std::filesystem::create_directories(target_dir_, ec);
                if (ec) {
                    abort_with_error(session, "[ERRO] Falha ao preparar diretorio de destino.");
                    return true;
                }

                if (resume_offset > total_size) {
                    abort_with_error(session, "[ERRO] Offset de retomada invalido.");
                    return true;
                }

                // [US-02] Checagem previa de espaco livre em disco
                std::uint64_t remaining_needed = total_size - resume_offset;
                std::uint64_t available_bytes = space_query_fn_ ? space_query_fn_(target_dir_) : 0;
                if (available_bytes < remaining_needed || (total_size == 0 && available_bytes == 0)) {
                    abort_with_disk_full(session, safe_name);
                    return true;
                }

                last_transfer_rejected_ = false;
                current_chunk_retries_ = 0;
                last_hashes_ = FileHashes{};
                last_hash_verified_ = false;

                // [US-14] Se for retomada (resume_offset > 0), preserva o arquivo parcial existente e posiciona no byte exato
                if (resume_offset > 0) {
                    pause_for_resume();
                    current_filename_ = safe_name;
                    current_filepath_ = target_dir_ / safe_name;
                    current_temp_filepath_ = target_dir_ / (safe_name + ".tmp");
                    expected_size_ = total_size;

                    // Se o arquivo parcial .tmp existir com pelo menos resume_offset bytes, abre em modo r+b
                    if (std::filesystem::exists(current_temp_filepath_, ec) &&
                        std::filesystem::file_size(current_temp_filepath_, ec) >= resume_offset) {
                        current_file_ = std::fopen(current_temp_filepath_.string().c_str(), "r+b");
                    } else if (std::filesystem::exists(current_filepath_, ec) &&
                               std::filesystem::file_size(current_filepath_, ec) >= resume_offset) {
                        // Caso o arquivo parcial estivesse com o nome base, move para .tmp antes de continuar
                        std::filesystem::rename(current_filepath_, current_temp_filepath_, ec);
                        current_file_ = std::fopen(current_temp_filepath_.string().c_str(), "r+b");
                    }

                    if (current_file_ == nullptr || !seek_file_64(current_file_, resume_offset)) {
                        abort_with_error(session, "[ERRO] Nao foi possivel retomar o arquivo parcial no offset " + std::to_string(resume_offset));
                        return true;
                    }

                    received_bytes_ = resume_offset;
                    transfer_active_ = true;

                    // [US-22] Incorpora ao hash incremental o trecho ja recebido antes da queda de rede
                    std::string hash_err;
                    hasher_valid_ = hasher_.reset() &&
                                    hasher_.update_from_file(current_temp_filepath_, resume_offset, hash_err);
                    return true;
                }

                // Nova transferencia do byte 0: limpa qualquer estado anterior e abre arquivo .tmp (US-18)
                abort_current_transfer();

                current_filename_ = safe_name;
                current_filepath_ = target_dir_ / safe_name;
                current_temp_filepath_ = target_dir_ / (safe_name + ".tmp");
                expected_size_ = total_size;
                received_bytes_ = 0;
                verified_chunks_count_ = 0;
                corrupted_chunks_count_ = 0;

                current_file_ = std::fopen(current_temp_filepath_.string().c_str(), "wb");
                if (current_file_ == nullptr) {
                    abort_with_error(session, "[ERRO] Nao foi possivel criar o arquivo no destino: '" + safe_name + "'");
                    return true;
                }

                transfer_active_ = true;
                // [US-22] Inicia o hash incremental (MD5/SHA256) do arquivo recebido
                hasher_valid_ = hasher_.reset();
                return true;
            }

            case FileFrameType::FileChunk: {
                if (!transfer_active_ || current_file_ == nullptr) {
                    return true;
                }

                // Cabecalho do FileChunk: [0x03 (1B)][chunk_index (4B)][chunk_offset (8B)][crc32 (4B)] = 17 bytes
                if (data.size() < FILE_CHUNK_HEADER_SIZE) {
                    abort_with_error(session, "[ERRO] Frame FileChunk truncado ou malformado.");
                    return true;
                }

                std::uint32_t net_idx = 0;
                std::uint64_t net_off = 0;
                std::uint32_t net_crc = 0;
                std::memcpy(&net_idx, data.data() + 1, sizeof(net_idx));
                std::memcpy(&net_off, data.data() + 1 + sizeof(net_idx), sizeof(net_off));
                std::memcpy(&net_crc, data.data() + 1 + sizeof(net_idx) + sizeof(net_off), sizeof(net_crc));

                std::uint32_t chunk_index = paping::common::network_to_host32(net_idx);
                std::uint64_t chunk_offset = paping::common::network_to_host64(net_off);
                std::uint32_t expected_crc = paping::common::network_to_host32(net_crc);

                std::size_t chunk_len = data.size() - FILE_CHUNK_HEADER_SIZE;
                if (chunk_len == 0) {
                    return true;
                }

                // Copia os bytes recebidos para o buffer controlado em RAM (US-14 / US-17)
                chunk_ram_buffer_.resize(chunk_len);
                std::memcpy(chunk_ram_buffer_.data(), data.data() + FILE_CHUNK_HEADER_SIZE, chunk_len);

                // [US-14] Verifica o checksum individual deste chunk antes de gravar em disco
                std::uint32_t actual_crc = compute_chunk_checksum(chunk_ram_buffer_.data(), chunk_len);
                if (actual_crc != expected_crc) {
                    ++corrupted_chunks_count_;
                    ++current_chunk_retries_;

                    // Limpa imediatamente o bloco corrompido da RAM sem gravar no arquivo
                    clean_receive_buffer();

                    if (current_chunk_retries_ > MAX_CHUNK_RETRIES) {
                        abort_with_error(session, "[ERRO] Limite de reenvios excedido para o chunk " + std::to_string(chunk_index));
                        return true;
                    }

                    // Solicita reenvio APENAS do bloco falho via FileChunkNack (0x07)
                    if (session && !session->is_closed()) {
                        std::uint8_t nack_frame[17];
                        nack_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileChunkNack);
                        std::uint32_t net_len = paping::common::host_to_network32(static_cast<std::uint32_t>(chunk_len));
                        std::memcpy(nack_frame + 1, &net_idx, sizeof(net_idx));
                        std::memcpy(nack_frame + 1 + sizeof(net_idx), &net_off, sizeof(net_off));
                        std::memcpy(nack_frame + 1 + sizeof(net_idx) + sizeof(net_off), &net_len, sizeof(net_len));
                        session->send(nack_frame, sizeof(nack_frame));
                    }
                    return true;
                }

                current_chunk_retries_ = 0;
                ++verified_chunks_count_;

                // [US-02] Checagem continua de limite de espaco em disco durante a transferencia
                std::uint64_t available_bytes = space_query_fn_ ? space_query_fn_(target_dir_) : 0;
                if (available_bytes < chunk_len) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                if (chunk_offset + chunk_len > expected_size_) {
                    abort_with_error(session, "[ERRO] Tamanho de dados recebidos excede o tamanho declarado do arquivo.");
                    return true;
                }

                if (!seek_file_64(current_file_, chunk_offset)) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                std::size_t written = std::fwrite(chunk_ram_buffer_.data(), 1, chunk_len, current_file_);
                if (written != chunk_len) {
                    abort_with_disk_full(session, current_filename_);
                    return true;
                }

                received_bytes_ = std::max(received_bytes_, chunk_offset + written);

                if (on_progress_) {
                    int pct = (expected_size_ > 0)
                        ? static_cast<int>((received_bytes_ * 100ULL) / expected_size_)
                        : 100;
                    on_progress_(received_bytes_, expected_size_, pct);
                }

                // [US-22] Alimenta o hash incremental com o bloco ja validado (CRC32) e gravado.
                // Como o protocolo e stop-and-wait (ACK por chunk), os blocos chegam em ordem;
                // caso contrario o hash e recalculado a partir do arquivo no FileEnd.
                if (hasher_valid_) {
                    if (chunk_offset == hasher_.bytes_hashed()) {
                        hasher_.update(chunk_ram_buffer_.data(), chunk_len);
                    } else {
                        hasher_valid_ = false;
                    }
                }

                // Envia FileChunkAck (0x06) confirmando a integridade do bloco
                if (session && !session->is_closed()) {
                    std::uint8_t ack_frame[5];
                    ack_frame[0] = static_cast<std::uint8_t>(FileFrameType::FileChunkAck);
                    std::memcpy(ack_frame + 1, &net_idx, sizeof(net_idx));
                    session->send(ack_frame, sizeof(ack_frame));
                }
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

                // [US-22] Rotina de Hash MD5/SHA256: conclui os digests do arquivo recebido e, se o
                // remetente enviou os seus no FileEnd estendido, confere fim-a-fim ANTES de pedir o aceite.
                constexpr std::size_t kExtendedEndSize = 1 + MD5_DIGEST_BYTES + SHA256_DIGEST_BYTES;
                if (data.size() != 1 && data.size() != kExtendedEndSize) {
                    abort_with_error(session, "[ERRO] Frame FileEnd malformado.");
                    return true;
                }
                const bool sender_sent_hashes = (data.size() == kExtendedEndSize);

                std::uint8_t local_md5[MD5_DIGEST_BYTES] = {0};
                std::uint8_t local_sha[SHA256_DIGEST_BYTES] = {0};
                bool local_ok = false;
                if (hasher_valid_ && hasher_.bytes_hashed() == expected_size_) {
                    local_ok = hasher_.finalize_raw(local_md5, local_sha);
                } else {
                    // Fallback: recalcula a partir do arquivo temporario completo em disco
                    FileHasher full_hasher;
                    std::string hash_err;
                    local_ok = full_hasher.reset() &&
                               full_hasher.update_from_file(current_temp_filepath_, expected_size_, hash_err) &&
                               full_hasher.finalize_raw(local_md5, local_sha);
                }
                hasher_valid_ = false;

                if (!local_ok) {
                    abort_with_error(session, "[ERRO] Falha ao calcular os hashes MD5/SHA256 do arquivo '" + current_filename_ + "'.");
                    return true;
                }

                if (sender_sent_hashes) {
                    const std::uint8_t* remote_md5 = data.data() + 1;
                    const std::uint8_t* remote_sha = data.data() + 1 + MD5_DIGEST_BYTES;
                    if (std::memcmp(local_md5, remote_md5, MD5_DIGEST_BYTES) != 0 ||
                        std::memcmp(local_sha, remote_sha, SHA256_DIGEST_BYTES) != 0) {
                        abort_with_error(session, "[ERRO] Falha de integridade: hash MD5/SHA256 do arquivo '" +
                                                  current_filename_ + "' nao confere com o do remetente. Arquivo descartado.");
                        return true;
                    }
                }

                FileHashes received_hashes{bytes_to_hex(local_md5, MD5_DIGEST_BYTES),
                                           bytes_to_hex(local_sha, SHA256_DIGEST_BYTES)};

                // [US-17] Solicita confirmacao ao destinatario ("[Y/N] Aceitar arquivo?") antes de salvar em Downloads
                if (on_accept_) {
                    bool accepted = on_accept_(current_filename_, expected_size_);
                    if (!accepted) {
                        reject_current_transfer(session);
                        return true;
                    }
                }

                // Higiene de RAM: zera o buffer do ultimo chunk antes de finalizar
                clean_receive_buffer();

                // [US-18] Move o arquivo temporario (.tmp) para o nome definitivo, nao deixando .tmp em cache
                std::error_code ec;
                if (std::filesystem::exists(current_filepath_, ec)) {
                    std::filesystem::remove(current_filepath_, ec);
                }
                std::filesystem::rename(current_temp_filepath_, current_filepath_, ec);
                if (ec) {
                    abort_with_error(session, "[ERRO] Falha ao consolidar arquivo final no destino.");
                    return true;
                }

                auto saved_path = current_filepath_;
                auto total = received_bytes_;
                last_hashes_ = std::move(received_hashes);
                last_hash_verified_ = sender_sent_hashes;
                transfer_active_ = false;
                current_filepath_.clear();
                current_temp_filepath_.clear();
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
                // Fecha a sessao em erros fatais (ex: Disco Cheio da US-02), mantendo viva em caso de simples recusa (US-17)
                if (err_msg.find("Envio Recusado") == std::string::npos) {
                    if (session && !session->is_closed()) {
                        session->close();
                    }
                }
                return true;
            }

            case FileFrameType::FileChunkAck:
            case FileFrameType::FileChunkNack:
                // Tratados pelo interceptador de controle da sessao no lado remetente
                return true;
        }

        return false;
    }

} // namespace paping::net
