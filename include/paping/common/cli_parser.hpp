#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include <paping/common/stdin_reader.hpp>

namespace paping::common {

    // ============================================================================
    // [US-04] Parser de Argumentos CLI (Argparse) com Suporte a Modo Silencioso
    // ============================================================================

    /**
     * @brief Modos de execucao suportados pela linha de comando do PaPing.
     */
    enum class CliMode {
        Interactive,
        Help,
        Server,
        Client,
        Headless,
        Daemon,
        Ping,
        SendJson,
        ValidateJson,
        Tunnel,
        Pipe,
        Broadcast,
        AuditTls
    };

    /**
     * @brief Resultado estruturado do parsing de argumentos CLI.
     */
    struct CliOptions {
        CliMode mode{CliMode::Interactive};

        // Flags globais
        bool silent{false};       // --silent / -s (suprime banners e saida informativa)
        bool strict_json{false};  // --strict-json (exige envelope padrao agent_id/type/payload)
        bool lightweight{false};  // --lightweight / --low-power (perfil SSL leve)
        bool headless_flag{false};
        std::filesystem::path certs_dir;
        std::filesystem::path storage_dir; // --storage <dir> (US-10: diretorio de armazenamento do NAS headless)

        // Parametros de conexao/servidor
        std::string target;       // Host ou alias (--to, --client, --ping)
        std::uint16_t port{8443};
        bool port_explicit{false};
        std::size_t max_users{0}; // 0 = usar padrao do modo (10 interativo, 20 headless)

        // Parametros de payload (--send, --validate-json)
        std::string data_arg;
        bool has_data{false};

        // Status de validacao do parsing
        bool valid{true};
        ExitCode exit_code{ExitCode::Success};
        std::string error_message;
    };

    /**
     * @brief [US-04] Faz parsing estruturado estilo Argparse de argc/argv.
     *
     * Garante deteccao global de '--silent'/'-s', validacao de flags obrigatorias,
     * rejeicao de argumentos desconhecidos ou malformados e retrocompatibilidade com
     * todos os comandos do PaPing.
     */
    [[nodiscard]] CliOptions parse_cli_args(int argc, const char* const argv[]);

    /**
     * @brief Sobrecarga conveniente para testes unitarios recebendo vetor de strings.
     */
    [[nodiscard]] CliOptions parse_cli_args(const std::vector<std::string>& args);

    /**
     * @brief Retorna o texto completo de ajuda (--help) da CLI.
     */
    [[nodiscard]] std::string cli_usage_text();

} // namespace paping::common
