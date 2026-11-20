#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <paping/common/memory_utils.hpp>
#include <paping/net/tls_session.hpp>

namespace paping::net {

    // ============================================================================
    // Constantes de Protocolo e Limites de Memoria (US-14)
    // ============================================================================

    /**
     * @brief Tamanho padrao de cada bloco (chunk) de arquivo na US-14: 4 MB.
     * Escolhido para maximizar throughput na LAN mantendo o uso de RAM muito
     * abaixo do limite de ~100 MB mesmo em arquivos gigantes (ex: 15 GB).
     */
    inline constexpr std::size_t DEFAULT_FILE_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MB

    /**
     * @brief Orcamento maximo de RAM definido nos criterios de aceite da US-14 (~100 MB).
     */
    inline constexpr std::size_t MAX_FILE_TRANSFER_RAM_BYTES = 100 * 1024 * 1024; // 100 MB

    /**
     * @brief Numero maximo de tentativas de reenvio para um mesmo chunk corrompido (US-14).
     */
    inline constexpr std::uint32_t MAX_CHUNK_RETRIES = 5;

    /**
     * @brief Prefixos binarios do protocolo de transferencia de arquivos sobre mTLS.
     *
     * Estrutura detalhada de cada frame (todos os inteiros multi-byte em Big-Endian / Network Byte Order):
     * - FileStart     (0x02): [0x02][uint64_t total_size][uint16_t name_len][filename][opcional: uint64_t resume_offset]
     * - FileChunk     (0x03): [0x03][uint32_t chunk_index][uint64_t chunk_offset][uint32_t crc32_checksum][raw_bytes...]
     * - FileEnd       (0x04): [0x04]
     * - FileError     (0x05): [0x05][utf8_error_msg]
     * - FileChunkAck  (0x06): [0x06][uint32_t chunk_index]
     * - FileChunkNack (0x07): [0x07][uint32_t chunk_index][uint64_t chunk_offset][uint32_t chunk_length]
     */
    enum class FileFrameType : std::uint8_t {
        FileStart     = 0x02,
        FileChunk     = 0x03,
        FileEnd       = 0x04,
        FileError     = 0x05,
        FileChunkAck  = 0x06,
        FileChunkNack = 0x07
    };

    /**
     * @brief Verifica se um payload recebido na sessao mTLS pertence ao protocolo de arquivo.
     */
    [[nodiscard]] inline bool is_file_protocol_frame(const std::vector<std::uint8_t>& data) noexcept {
        if (data.empty()) return false;
        std::uint8_t tag = data[0];
        return tag == static_cast<std::uint8_t>(FileFrameType::FileStart) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileChunk) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileEnd) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileError) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileChunkAck) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileChunkNack);
    }

    // ============================================================================
    // Funcoes Utilitarias de Checksum, Pasta Downloads e Cache Temporario
    // ============================================================================

    /**
     * @brief [US-14] Calcula o checksum CRC32 (IEEE 802.3) de um bloco de bytes.
     * Usado para validar individualmente cada chunk enviado/recebido e solicitar
     * reenvio apenas do bloco que apresentar falha de integridade.
     *
     * @param data Ponteiro para os bytes do bloco
     * @param length Quantidade de bytes no bloco
     * @return Checksum CRC32 de 32 bits
     */
    [[nodiscard]] std::uint32_t compute_chunk_checksum(const std::uint8_t* data, std::size_t length) noexcept;

    /**
     * @brief [US-17] Retorna o caminho padrao da pasta Downloads para salvamento restrito.
     */
    [[nodiscard]] std::filesystem::path get_downloads_directory();

    /**
     * @brief [US-17] Verifica se um caminho de diretorio corresponde estritamente a uma pasta
     * "Downloads" valida (sem componentes de Path Traversal como "..").
     */
    [[nodiscard]] bool is_valid_downloads_directory(const std::filesystem::path& dir_path) noexcept;

    /**
     * @brief [US-18] Remove todos os arquivos temporarios (.tmp) residuais de um diretorio.
     * Sobrescreve os dados antes de remover para garantir higiene de disco e cache.
     *
     * @param dir_path Diretorio a ser higienizado
     * @return Quantidade de arquivos .tmp removidos
     */
    std::size_t cleanup_temp_files_in_dir(const std::filesystem::path& dir_path) noexcept;

    /**
     * @brief [US-18] Valida se existe algum arquivo temporario (.tmp) deixado em cache no diretorio.
     *
     * @param dir_path Diretorio a ser inspecionado
     * @return true se ainda houver algum arquivo .tmp residual, false se o cache estiver limpo
     */
    [[nodiscard]] bool has_residual_temp_files(const std::filesystem::path& dir_path) noexcept;

    // ============================================================================
    // Leitura Binaria Local (US-02 e US-14)
    // ============================================================================

    /**
     * @brief [US-02] Le um arquivo local em modo binario ('rb') para um buffer em memoria.
     * Util para inspecao, testes e arquivos compactos.
     *
     * @param filepath Caminho do arquivo local
     * @param out_bytes Vetor onde os bytes lidos serao armazenados
     * @param out_error Mensagem de erro amigavel em caso de falha
     * @return true se a leitura binaria foi concluida com sucesso
     */
    [[nodiscard]] bool read_binary_file(
        const std::filesystem::path& filepath,
        std::vector<std::uint8_t>& out_bytes,
        std::string& out_error
    );

    /**
     * @brief [US-14] Leitor de arquivos em blocos (Chunks) otimizado para baixo uso de RAM.
     *
     * Em vez de carregar o arquivo inteiro na memoria (o que causaria Out-Of-Memory em
     * arquivos de varios Gigabytes), esta classe mantem apenas um unico buffer reutilizavel
     * do tamanho de 1 chunk (padrao: 4 MB), garantindo que o consumo de RAM nunca passe
     * de poucos megabytes (muito abaixo do limite de ~100 MB da US-14).
     *
     * Tambem suporta posicionamento de 64 bits (seek) para:
     * 1. Retomar transferencias interrompidas a partir de um byte especifico (ex: byte 5.000.000).
     * 2. Reler e reenviar exclusivamente um chunk especifico cujo checksum tenha falhado.
     */
    class ChunkedFileReader {
    public:
        ChunkedFileReader() = default;
        ~ChunkedFileReader() noexcept;

        ChunkedFileReader(const ChunkedFileReader&) = delete;
        ChunkedFileReader& operator=(const ChunkedFileReader&) = delete;

        /**
         * @brief Abre um arquivo em modo binario ('rb') preparando o buffer fixo de leitura em blocos.
         *
         * @param filepath Caminho do arquivo local
         * @param out_error Preenchido com mensagem amigavel em caso de erro
         * @param chunk_size Tamanho maximo de cada bloco em bytes (padrao: 4 MB)
         * @param start_offset Offset inicial em bytes para retomada de transferencia (padrao: 0)
         * @return true se o arquivo foi aberto e posicionado com sucesso
         */
        bool open(
            const std::filesystem::path& filepath,
            std::string& out_error,
            std::size_t chunk_size = DEFAULT_FILE_CHUNK_SIZE,
            std::uint64_t start_offset = 0
        );

        /**
         * @brief Fecha o descritor de arquivo e limpa o buffer interno da RAM com secure_memzero.
         */
        void close() noexcept;

        /**
         * @brief Posiciona o ponteiro de leitura num offset exato de 64 bits (suporta arquivos > 4 GB).
         */
        bool seek_to_offset(std::uint64_t byte_offset) noexcept;

        /**
         * @brief Le o proximo chunk sequencial do arquivo e calcula seu checksum CRC32.
         *
         * @param out_chunk_bytes Recebe os bytes lidos neste bloco
         * @param out_chunk_index Recebe o indice sequencial do bloco
         * @param out_chunk_offset Recebe o offset em bytes onde este bloco inicia no arquivo
         * @param out_checksum Recebe o checksum CRC32 calculado sobre os bytes lidos
         * @param out_error Preenchido em caso de falha de I/O
         * @return true se a operacao ocorreu sem erro de disco (out_chunk_bytes vazio indica EOF)
         */
        bool read_next_chunk(
            std::vector<std::uint8_t>& out_chunk_bytes,
            std::uint32_t& out_chunk_index,
            std::uint64_t& out_chunk_offset,
            std::uint32_t& out_checksum,
            std::string& out_error
        );

        /**
         * @brief Rele exclusivamente um bloco especifico do arquivo (usado para reenvio de bloco falho na US-14)
         * e restaura o ponteiro de leitura para a posicao onde estava.
         */
        bool read_chunk_at(
            std::uint64_t chunk_offset,
            std::size_t chunk_length,
            std::vector<std::uint8_t>& out_chunk_bytes,
            std::uint32_t& out_checksum,
            std::string& out_error
        );

        [[nodiscard]] bool is_open() const noexcept { return fp_ != nullptr; }
        [[nodiscard]] std::uint64_t total_size() const noexcept { return total_size_; }
        [[nodiscard]] std::uint64_t current_offset() const noexcept { return current_offset_; }
        [[nodiscard]] std::size_t chunk_size() const noexcept { return chunk_size_; }
        [[nodiscard]] std::size_t peak_ram_usage() const noexcept { return peak_ram_bytes_; }

    private:
        std::FILE* fp_{nullptr};
        std::uint64_t total_size_{0};
        std::uint64_t current_offset_{0};
        std::uint32_t next_chunk_index_{0};
        std::size_t chunk_size_{DEFAULT_FILE_CHUNK_SIZE};
        std::size_t peak_ram_bytes_{0};
        paping::common::SecureBuffer reusable_buffer_;
    };

    /**
     * @brief Estatisticas de envio de arquivo para diagnostico e validacao nos testes automatizados.
     */
    struct FileTransferStats {
        std::uint32_t chunks_sent{0};
        std::uint32_t chunks_retransmitted{0};
        std::uint64_t bytes_sent{0};
        std::size_t peak_ram_bytes{0};
        bool interrupted_by_rst{false};    // [US-16] true se houve interrupcao abrupta (TCP RST)
        std::uint64_t stopped_at_byte{0};  // [US-16] byte exato onde a transferencia parou
    };

    /**
     * @brief Callback opcional para injecao de falhas em testes (permite corromper um chunk em transito
     * na tentativa N para provar que o receptor detecta o erro de checksum e pede reenvio apenas dele).
     */
    using ChunkFrameMutatorFn = std::function<void(
        std::uint32_t chunk_index,
        std::uint32_t attempt,
        std::vector<std::uint8_t>& raw_frame
    )>;

    /**
     * @brief [US-02 / US-14] Envia um arquivo local pelo tunel criptografado mTLS lendo em blocos
     * sob demanda (padrao: 4 MB) com checksum individual por chunk e suporte a retomada (resume).
     *
     * @param session Sessao mTLS ativa para envio
     * @param filepath Caminho do arquivo local (ex: /pasta/arq.pdf)
     * @param out_error Preenchido caso o arquivo nao possa ser aberto localmente
     * @param on_finished Callback opcional chamado ao concluir ou falhar o streaming
     * @param chunk_size Tamanho de cada bloco lido (padrao: 4 MB conforme US-14)
     * @param resume_offset Offset em bytes a partir do qual a transferencia deve recomecar (padrao: 0)
     * @param chunk_mutator Hook opcional para simulacao de corrupcao de bloco em testes unitarios
     * @param out_stats Ponteiro opcional para coletar metricas de envio, reenvios e pico de RAM
     * @return true se o inicio do envio foi agendado com sucesso
     */
    bool async_send_file(
        const std::shared_ptr<TlsSession>& session,
        const std::filesystem::path& filepath,
        std::string& out_error,
        std::function<void(bool success, const std::string& detail)> on_finished = {},
        std::size_t chunk_size = DEFAULT_FILE_CHUNK_SIZE,
        std::uint64_t resume_offset = 0,
        ChunkFrameMutatorFn chunk_mutator = {},
        std::shared_ptr<FileTransferStats> out_stats = nullptr
    );

    // ============================================================================
    // Receptor de Arquivos (US-02, US-14, US-17 e US-18)
    // ============================================================================

    /**
     * @brief Receptor de arquivos binarios com:
     * - [US-02] Checagem previa e continua de espaco livre em disco ("Disco Cheio").
     * - [US-14] Validacao de checksum CRC32 por chunk, pedido de reenvio apenas do bloco falho (NACK)
     *           e suporte a retomada de transferencia a partir do byte interrompido.
     * - [US-17] Restricao de salvamento apenas na pasta Downloads, confirmacao do destinatario
     *           ("[Y/N] Aceitar arquivo?") e rotina de limpeza de buffer RAM + exclusao de arquivo
     *           parcial caso a transferencia seja recusada ("Envio Recusado").
     * - [US-18] Escrita em arquivo temporario (.tmp) durante a transmissao com limpeza estrita
     *           garantindo que nenhum arquivo .tmp jamais seja deixado em cache.
     */
    class FileReceiver {
    public:
        using SpaceQueryFn = std::function<std::uint64_t(const std::filesystem::path&)>;
        using FileCompletedCallback = std::function<void(const std::filesystem::path& saved_path, std::uint64_t total_bytes)>;
        using FileErrorCallback = std::function<void(const std::string& friendly_error)>;
        /**
         * @brief [US-17] Callback chamado para pedir confirmacao ao usuario antes de salvar o arquivo.
         * Deve retornar true se o usuario aceitou ('Y') ou false se recusou ('N').
         */
        using FileAcceptCallback = std::function<bool(const std::string& filename, std::uint64_t total_bytes)>;

        /**
         * @brief Construtor padrao: salva na pasta "Downloads" com restricao estrita ativada (US-17).
         */
        FileReceiver();

        /**
         * @brief Construtor parametrizado (permite especificar diretorio de teste ou ativar restricao a Downloads).
         *
         * @param target_dir Diretorio onde os arquivos serao recriados
         * @param restrict_to_downloads Se true, bloqueia qualquer tentativa de salvar fora de uma pasta "Downloads"
         */
        explicit FileReceiver(std::filesystem::path target_dir, bool restrict_to_downloads = false);

        ~FileReceiver();

        FileReceiver(const FileReceiver&) = delete;
        FileReceiver& operator=(const FileReceiver&) = delete;

        /**
         * @brief Define o diretorio onde os arquivos recebidos serao recriados.
         * Se a restricao da US-17 (restrict_to_downloads_) estiver ativa, rejeita qualquer
         * caminho que nao seja a pasta Downloads.
         *
         * @return true se o diretorio foi aceito e atualizado, false se foi bloqueado pela restricao Downloads
         */
        bool set_target_directory(std::filesystem::path target_dir);

        /**
         * @brief [US-17] Ativa ou desativa a restricao estrita de salvamento apenas na pasta Downloads.
         * Ao ativar, se o target_dir_ atual nao for uma pasta Downloads valida, ele e automaticamente
         * ajustado para get_downloads_directory().
         */
        void set_restrict_to_downloads(bool restrict_enabled);

        [[nodiscard]] bool is_restricted_to_downloads() const noexcept { return restrict_to_downloads_; }
        [[nodiscard]] const std::filesystem::path& target_directory() const noexcept { return target_dir_; }

        /**
         * @brief Permite customizar a consulta de espaco livre em disco (ex: para testes de Disco Cheio da US-02).
         */
        void set_space_query_fn(SpaceQueryFn fn) { space_query_fn_ = std::move(fn); }

        void set_on_file_completed(FileCompletedCallback cb) { on_completed_ = std::move(cb); }
        void set_on_file_error(FileErrorCallback cb) { on_error_ = std::move(cb); }
        void set_on_file_accept(FileAcceptCallback cb) { on_accept_ = std::move(cb); }

        /**
         * @brief Processa um frame do protocolo de arquivos (0x02..0x07).
         *
         * @param session Sessao mTLS de origem
         * @param data Payload bruto recebido na sessao
         * @return true se o frame era de arquivo e foi processado
         */
        bool handle_frame(const std::shared_ptr<TlsSession>& session, const std::vector<std::uint8_t>& data);

        /**
         * @brief [US-17] Recusa explicitamente a transferencia atual:
         * 1. Executa a rotina de limpeza do buffer em memoria RAM (secure_memzero).
         * 2. Fecha e exclui o arquivo parcial (.tmp) do disco.
         * 3. Envia notificacao de "Envio Recusado" ao remetente.
         */
        void reject_current_transfer(const std::shared_ptr<TlsSession>& session = nullptr);

        /**
         * @brief [US-14] Pausa a transferencia atual em caso de queda de rede preservando os bytes
         * ja validados no arquivo parcial para permitir retomada exata quando a conexao voltar.
         */
        void pause_for_resume() noexcept;

        /**
         * @brief [US-16] Trata uma interrupcao abrupta de rede (TCP RST / queda de cabo) durante
         * o recebimento, emitindo log com o byte exato em que parou e preservando o arquivo parcial
         * para retomada sem causar crash fatal.
         *
         * @return Byte exato onde o recebimento foi interrompido (0 se nao havia transferencia ativa)
         */
        std::uint64_t handle_tcp_rst_interruption(const boost::system::error_code& ec) noexcept;

        /**
         * @brief Cancela e limpa qualquer recebimento em andamento (zerando buffer RAM e removendo arquivo parcial).
         */
        void abort_current_transfer();

        /**
         * @brief [US-18] Remove todos os arquivos temporarios (.tmp) do diretorio alvo.
         */
        std::size_t cleanup_temp_files() noexcept;

        /**
         * @brief [US-18] Verifica se ha algum arquivo temporario (.tmp) residual no diretorio alvo.
         */
        [[nodiscard]] bool has_temp_files_in_cache() const noexcept;

        // Getters de estado e diagnostico para testes
        [[nodiscard]] bool is_transfer_active() const noexcept { return transfer_active_; }
        [[nodiscard]] std::uint64_t received_bytes() const noexcept { return received_bytes_; }
        [[nodiscard]] std::uint32_t verified_chunks_count() const noexcept { return verified_chunks_count_; }
        [[nodiscard]] std::uint32_t corrupted_chunks_count() const noexcept { return corrupted_chunks_count_; }
        [[nodiscard]] bool was_last_transfer_rejected() const noexcept { return last_transfer_rejected_; }
        [[nodiscard]] bool is_ram_buffer_clean() const noexcept { return chunk_ram_buffer_.empty(); }

    private:
        void clean_receive_buffer() noexcept;
        void remove_partial_file() noexcept;
        void abort_with_disk_full(const std::shared_ptr<TlsSession>& session, const std::string& filename);
        void abort_with_error(const std::shared_ptr<TlsSession>& session, const std::string& friendly_msg);

        std::filesystem::path target_dir_;
        bool restrict_to_downloads_{false};
        SpaceQueryFn space_query_fn_;
        FileCompletedCallback on_completed_;
        FileErrorCallback on_error_;
        FileAcceptCallback on_accept_;

        // Buffer de RAM reutilizado por chunk com limpeza criptografica (US-14 e US-17)
        paping::common::SecureBuffer chunk_ram_buffer_;

        // Estado da transferencia ativa
        std::FILE* current_file_{nullptr};
        std::filesystem::path current_filepath_;
        std::filesystem::path current_temp_filepath_;
        std::string current_filename_;
        std::uint64_t expected_size_{0};
        std::uint64_t received_bytes_{0};
        std::uint32_t verified_chunks_count_{0};
        std::uint32_t corrupted_chunks_count_{0};
        std::uint32_t current_chunk_retries_{0};
        bool transfer_active_{false};
        bool last_transfer_rejected_{false};
    };

} // namespace paping::net
