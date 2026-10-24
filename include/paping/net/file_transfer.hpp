#pragma once

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <paping/net/tls_session.hpp>

namespace paping::net {

    /**
     * @brief Prefixos binarios do protocolo de transferencia de arquivos sobre mTLS
     */
    enum class FileFrameType : std::uint8_t {
        FileStart = 0x02, // [0x02][uint64_t total_size][uint16_t name_len][filename]
        FileChunk = 0x03, // [0x03][raw_bytes...]
        FileEnd   = 0x04, // [0x04]
        FileError = 0x05  // [0x05][utf8_error_msg]
    };

    /**
     * @brief Verifica se um payload recebido na sessao mTLS pertence ao protocolo de arquivo
     */
    [[nodiscard]] inline bool is_file_protocol_frame(const std::vector<std::uint8_t>& data) noexcept {
        if (data.empty()) return false;
        std::uint8_t tag = data[0];
        return tag == static_cast<std::uint8_t>(FileFrameType::FileStart) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileChunk) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileEnd) ||
               tag == static_cast<std::uint8_t>(FileFrameType::FileError);
    }

    /**
     * @brief Le um arquivo local em modo binario ('rb') para um buffer em memoria.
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
     * @brief Envia um arquivo local pelo tunel criptografado mTLS lendo em modo 'rb'
     * em blocos de 64 KB sob demanda (sem limite de 16 MB e com uso constante de RAM).
     *
     * @param session Sessao mTLS ativa para envio
     * @param filepath Caminho do arquivo local (ex: /pasta/arq.pdf)
     * @param out_error Preenchido caso o arquivo nao possa ser aberto localmente
     * @param on_finished Callback opcional chamado ao concluir ou falhar o streaming
     * @param chunk_size Tamanho de cada bloco lido (padrao: 64 KB)
     * @return true se o inicio do envio foi agendado com sucesso
     */
    bool async_send_file(
        const std::shared_ptr<TlsSession>& session,
        const std::filesystem::path& filepath,
        std::string& out_error,
        std::function<void(bool success, const std::string& detail)> on_finished = {},
        std::size_t chunk_size = 64 * 1024
    );

    /**
     * @brief Receptor de arquivos binarios com checagem previa e continua de espaco livre em disco.
     */
    class FileReceiver {
    public:
        using SpaceQueryFn = std::function<std::uint64_t(const std::filesystem::path&)>;
        using FileCompletedCallback = std::function<void(const std::filesystem::path& saved_path, std::uint64_t total_bytes)>;
        using FileErrorCallback = std::function<void(const std::string& friendly_error)>;

        explicit FileReceiver(std::filesystem::path target_dir = "received_files");
        ~FileReceiver();

        FileReceiver(const FileReceiver&) = delete;
        FileReceiver& operator=(const FileReceiver&) = delete;

        /**
         * @brief Define o diretorio onde os arquivos recebidos serao recriados.
         */
        void set_target_directory(std::filesystem::path target_dir);

        /**
         * @brief Permite customizar a consulta de espaco livre em disco (ex: para testes de Disco Cheio).
         */
        void set_space_query_fn(SpaceQueryFn fn) { space_query_fn_ = std::move(fn); }

        void set_on_file_completed(FileCompletedCallback cb) { on_completed_ = std::move(cb); }
        void set_on_file_error(FileErrorCallback cb) { on_error_ = std::move(cb); }

        /**
         * @brief Processa um frame do protocolo de arquivos (0x02..0x05).
         * Em caso de falta de espaco em disco, emite erro amigavel "Disco Cheio",
         * remove arquivo parcial e aborta a conexao de forma segura via send_and_close.
         *
         * @param session Sessao mTLS de origem (pode ser nullptr no lado cliente ao processar apenas FileError)
         * @param data Payload bruto recebido na sessao
         * @return true se o frame era de arquivo e foi processado
         */
        bool handle_frame(const std::shared_ptr<TlsSession>& session, const std::vector<std::uint8_t>& data);

        /**
         * @brief Cancela e limpa qualquer recebimento em andamento (removendo arquivo parcial).
         */
        void abort_current_transfer();

    private:
        void abort_with_disk_full(const std::shared_ptr<TlsSession>& session, const std::string& filename);
        void abort_with_error(const std::shared_ptr<TlsSession>& session, const std::string& friendly_msg);

        std::filesystem::path target_dir_;
        SpaceQueryFn space_query_fn_;
        FileCompletedCallback on_completed_;
        FileErrorCallback on_error_;

        // Estado da transferencia ativa
        std::FILE* current_file_{nullptr};
        std::filesystem::path current_filepath_;
        std::string current_filename_;
        std::uint64_t expected_size_{0};
        std::uint64_t received_bytes_{0};
        bool transfer_active_{false};
    };

} // namespace paping::net
