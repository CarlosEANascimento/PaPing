#pragma once

#include <cstddef>
#include <iostream>
#include <string>

namespace paping::common {

    // ============================================================================
    // [US-21] Codigos de Saida (Exit Codes) para Validacao Externa
    // ============================================================================

    /**
     * @brief Codigos de retorno padronizados para automacao, scripts e agentes externos.
     * - 0   : sucesso
     * - > 0 : erro categorizado
     */
    enum class ExitCode : int {
        Success              = 0, // Operacao concluida com sucesso
        NetworkOrTlsError    = 1, // Falha de rede, handshake mTLS, certificados ou timeout
        CliOrValidationError = 2, // Argumentos CLI invalidos ou payload JSON malformado
        StdinIoError         = 3, // Falha ao ler entrada padrao STDIN ou limite de bytes excedido
        SecurityAuditError   = 4  // Falha na auditoria obrigatoria de nivel de encriptacao TLS 1.3
    };

    /**
     * @brief Converte ExitCode para o inteiro esperado pelo sistema operacional.
     */
    [[nodiscard]] constexpr int to_exit_status(ExitCode code) noexcept {
        return static_cast<int>(code);
    }

    /**
     * @brief Descricao textual curta de cada ExitCode para logs e diagnostico.
     */
    [[nodiscard]] const char* exit_code_name(ExitCode code) noexcept;

    // ============================================================================
    // [US-21] Leitura Segura da Entrada Padrao (STDIN) do Sistema Operacional
    // ============================================================================

    inline constexpr std::size_t DEFAULT_STDIN_MAX_BYTES = 1 * 1024 * 1024; // 1 MB

    /**
     * @brief Resultado estruturado da leitura de entrada padrao STDIN.
     */
    struct StdinReadResult {
        bool ok{false};
        bool eof_reached{false};
        bool truncated{false};
        std::string data;
        std::string error_message;

        [[nodiscard]] explicit operator bool() const noexcept { return ok; }
    };

    /**
     * @brief [US-21] Le todo o conteudo disponivel de um fluxo de entrada (padrao: std::cin)
     * ate EOF respeitando um limite maximo de bytes para evitar exaustao de memoria.
     *
     * @param input Fluxo de entrada (std::cin em producao ou std::istringstream em testes)
     * @param max_bytes Limite maximo de bytes permitidos antes de abortar a leitura
     * @param trim_trailing_newlines Se true, remove '\\r' e '\\n' finais
     */
    [[nodiscard]] StdinReadResult read_stdin_all(
        std::istream& input = std::cin,
        std::size_t max_bytes = DEFAULT_STDIN_MAX_BYTES,
        bool trim_trailing_newlines = false
    );

    /**
     * @brief [US-21] Le uma linha da entrada padrao STDIN do sistema operacional
     * de forma segura e limitada em tamanho, normalizando finais de linha CRLF ('\\r\\n').
     *
     * @param input Fluxo de entrada (padrao: std::cin)
     * @param out_line Linha lida sem terminadores '\\r'/'\\n'
     * @param max_bytes Limite maximo de bytes para uma unica linha
     * @param out_error Preenchido caso ocorra erro de I/O ou excesso de tamanho
     * @return true se uma linha foi lida; false em EOF normal (out_error vazio) ou erro (out_error preenchido)
     */
    [[nodiscard]] bool read_stdin_line(
        std::istream& input,
        std::string& out_line,
        std::size_t max_bytes,
        std::string& out_error
    );

    /**
     * @brief Sobrecarga conveniente de read_stdin_line lendo diretamente de std::cin.
     */
    [[nodiscard]] inline bool read_stdin_line(
        std::string& out_line,
        std::string& out_error,
        std::size_t max_bytes = DEFAULT_STDIN_MAX_BYTES
    ) {
        return read_stdin_line(std::cin, out_line, max_bytes, out_error);
    }

} // namespace paping::common
