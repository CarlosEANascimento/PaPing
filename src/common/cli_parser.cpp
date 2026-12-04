#include <paping/common/cli_parser.hpp>

#include <sstream>

namespace paping::common {

    namespace {
        bool parse_port_value(const std::string& raw, std::uint16_t& out_port) noexcept {
            if (raw.empty()) {
                return false;
            }
            try {
                std::size_t pos = 0;
                int pv = std::stoi(raw, &pos);
                if (pos == raw.size() && pv > 0 && pv <= 65535) {
                    out_port = static_cast<std::uint16_t>(pv);
                    return true;
                }
            } catch (...) {
            }
            return false;
        }

        bool parse_positive_size(const std::string& raw, std::size_t& out_val) noexcept {
            if (raw.empty()) {
                return false;
            }
            try {
                std::size_t pos = 0;
                long long v = std::stoll(raw, &pos);
                if (pos == raw.size() && v > 0) {
                    out_val = static_cast<std::size_t>(v);
                    return true;
                }
            } catch (...) {
            }
            return false;
        }

        CliOptions make_cli_error(CliOptions opts, const std::string& msg) {
            opts.valid = false;
            opts.exit_code = ExitCode::CliOrValidationError;
            opts.error_message = msg;
            return opts;
        }

        const char* mode_flag_name(CliMode m) noexcept {
            switch (m) {
                case CliMode::Interactive:  return "interactive";
                case CliMode::Help:         return "--help";
                case CliMode::Server:       return "--server";
                case CliMode::Client:       return "--client";
                case CliMode::Headless:     return "--headless";
                case CliMode::Daemon:       return "--daemon";
                case CliMode::Ping:         return "--ping";
                case CliMode::SendJson:     return "--send";
                case CliMode::ValidateJson: return "--validate-json";
                case CliMode::Tunnel:       return "--tunnel";
                case CliMode::Pipe:         return "--pipe";
                case CliMode::Broadcast:    return "--broadcast";
                case CliMode::AuditTls:     return "--audit-tls";
            }
            return "";
        }
    } // namespace

    std::string cli_usage_text() {
        std::ostringstream oss;
        oss << "Uso:\n"
            << "  paping --server [porta] [max_users]\n"
            << "                                               Inicia o servidor mTLS interativo\n"
            << "  paping --headless [porta] [max_users] [--storage <dir>]\n"
            << "                                               Inicia o servidor NAS sem interface/std::cin (US-10)\n"
            << "  paping --daemon [--port N] [--lightweight]\n"
            << "                                               Inicia o servidor headless leve (systemd/ARM, US-13)\n"
            << "  paping --ping <host> [porta] [--lightweight]\n"
            << "                                               Envia trigger PING mTLS e valida PONG (US-13)\n"
            << "  paping --send --to <host|alias> --data <json|@arq|-> [--port N] [--silent] [--strict-json]\n"
            << "                                               Valida e envia payload JSON estruturado via mTLS (US-04/US-21)\n"
            << "  paping --to <host|alias> --pipe [--port N] [--silent]\n"
            << "                                               Envia texto/relatorio da STDIN (pipe) via mTLS com Exit Code (US-21)\n"
            << "  paping --tunnel --to <host|alias> [--port N] [--silent] [--strict-json]\n"
            << "                                               Modo tunel persistente Keep-Alive TCP lendo STDIN sem re-handshake (US-20/US-21)\n"
            << "  paping --validate-json <json|@arq|-> [--strict-json] [--silent]\n"
            << "                                               Valida payload JSON offline sem abrir rede (US-04)\n"
            << "  paping --client <host|alias> [porta]\n"
            << "                                               Conecta ao servidor (suporta aliases.json, US-03)\n"
            << "  paping --broadcast\n"
            << "                                               Dispara mensagens em lote (suporta aliases, US-03)\n"
            << "  paping --audit-tls [--silent]\n"
            << "                                               Audita o nivel de encriptacao (TLS 1.3 obrigatorio, US-23)\n"
            << "  paping\n"
            << "                                               Menu interativo\n\n"
            << "Opcoes globais:\n"
            << "  -s, --silent                                 Suprime banners e saida informativa no terminal (US-04)\n"
            << "  --strict-json                                Exige envelope JSON padrao (agent_id, type, payload)\n"
            << "  --lightweight, --low-power                   Ativa perfil SSL otimizado para hardware leve (ARM)\n"
            << "  --port <N>                                   Define a porta TCP alvo/escuta (1..65535)\n"
            << "  --certs <dir>                                Define diretorio customizado dos certificados mTLS\n"
            << "  --stdin                                      Equivalente a '--data -' (leitura da entrada padrao STDIN)\n";
        return oss.str();
    }

    CliOptions parse_cli_args(int argc, const char* const argv[]) {
        std::vector<std::string> args;
        if (argc > 1 && argv != nullptr) {
            args.reserve(static_cast<std::size_t>(argc - 1));
            for (int i = 1; i < argc; ++i) {
                args.emplace_back(argv[i] ? argv[i] : "");
            }
        }
        return parse_cli_args(args);
    }

    CliOptions parse_cli_args(const std::vector<std::string>& args) {
        CliOptions opts;
        if (args.empty()) {
            opts.mode = CliMode::Interactive;
            return opts;
        }

        bool mode_set = false;
        std::vector<std::string> positionals;

        auto set_mode = [&](CliMode new_mode) -> bool {
            if (!mode_set) {
                opts.mode = new_mode;
                mode_set = true;
                return true;
            }
            // Permite combinar '--server --headless' ou '--server --daemon' (retrocompatibilidade)
            if (opts.mode == CliMode::Server && (new_mode == CliMode::Headless || new_mode == CliMode::Daemon)) {
                opts.headless_flag = true;
                return true;
            }
            if ((opts.mode == CliMode::Headless || opts.mode == CliMode::Daemon) && new_mode == CliMode::Server) {
                opts.headless_flag = true;
                return true;
            }
            return opts.mode == new_mode;
        };

        for (std::size_t i = 0; i < args.size(); ++i) {
            const std::string& arg = args[i];

            if (arg == "--help" || arg == "-h") {
                opts.mode = CliMode::Help;
                return opts;
            }
            if (arg == "--silent" || arg == "-s") {
                opts.silent = true;
                continue;
            }
            if (arg == "--strict-json") {
                opts.strict_json = true;
                continue;
            }
            if (arg == "--lightweight" || arg == "--low-power") {
                opts.lightweight = true;
                continue;
            }
            if (arg == "--certs") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --certs.");
                }
                opts.certs_dir = args[++i];
                continue;
            }
            if (arg == "--storage") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --storage.");
                }
                opts.storage_dir = args[++i];
                continue;
            }
            if (arg == "--port" || arg == "-p") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --port.");
                }
                std::uint16_t parsed = 0;
                if (!parse_port_value(args[++i], parsed)) {
                    return make_cli_error(opts, "Parametro --port invalido.");
                }
                opts.port = parsed;
                opts.port_explicit = true;
                continue;
            }
            if (arg == "--to") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --to.");
                }
                opts.target = args[++i];
                continue;
            }
            if (arg == "--data") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --data.");
                }
                opts.data_arg = args[++i];
                opts.has_data = true;
                continue;
            }
            if (arg == "--data-file") {
                if (i + 1 >= args.size()) {
                    return make_cli_error(opts, "Valor ausente para --data-file.");
                }
                opts.data_arg = "@" + args[++i];
                opts.has_data = true;
                continue;
            }
            if (arg == "--stdin") {
                opts.data_arg = "-";
                opts.has_data = true;
                continue;
            }

            // Selecao de modo
            if (arg == "--send") {
                if (!set_mode(CliMode::SendJson)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --send.");
                }
                continue;
            }
            if (arg == "--tunnel") {
                if (!set_mode(CliMode::Tunnel)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --tunnel.");
                }
                continue;
            }
            if (arg == "--pipe") {
                if (!set_mode(CliMode::Pipe)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --pipe.");
                }
                continue;
            }
            if (arg == "--validate-json") {
                if (!set_mode(CliMode::ValidateJson)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --validate-json.");
                }
                continue;
            }
            if (arg == "--server") {
                if (!set_mode(CliMode::Server)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --server.");
                }
                continue;
            }
            if (arg == "--client") {
                if (!set_mode(CliMode::Client)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --client.");
                }
                continue;
            }
            if (arg == "--headless") {
                if (!set_mode(CliMode::Headless)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --headless.");
                }
                continue;
            }
            if (arg == "--daemon") {
                if (!set_mode(CliMode::Daemon)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --daemon.");
                }
                continue;
            }
            if (arg == "--ping") {
                if (!set_mode(CliMode::Ping)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --ping.");
                }
                continue;
            }
            if (arg == "--broadcast") {
                if (!set_mode(CliMode::Broadcast)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --broadcast.");
                }
                continue;
            }
            if (arg == "--audit-tls") {
                if (!set_mode(CliMode::AuditTls)) {
                    return make_cli_error(opts, std::string("Modos conflitantes: ") + mode_flag_name(opts.mode) + " e --audit-tls.");
                }
                continue;
            }

            // '-' isolado representa leitura de STDIN como argumento posicional
            if (!arg.empty() && arg[0] == '-' && arg != "-") {
                return make_cli_error(opts, "Opcao desconhecida: " + arg);
            }

            positionals.push_back(arg);
        }

        if (!mode_set) {
            return make_cli_error(opts, "Nenhum modo de operacao especificado.");
        }

        // Validacao de argumentos posicionais e obrigatorios por modo
        switch (opts.mode) {
            case CliMode::SendJson: {
                if (!positionals.empty()) {
                    return make_cli_error(opts, "Parametro desconhecido ou malformado em --send: " + positionals[0]);
                }
                if (opts.target.empty() || !opts.has_data) {
                    return make_cli_error(opts, "Uso: paping --send --to <host|alias> --data '<json>' [--port N] [--silent] [--strict-json]");
                }
                break;
            }
            case CliMode::Tunnel: {
                if (opts.target.empty() && !positionals.empty()) {
                    opts.target = positionals[0];
                    if (positionals.size() > 1 && !opts.port_explicit) {
                        std::uint16_t p = 0;
                        if (!parse_port_value(positionals[1], p)) {
                            return make_cli_error(opts, "Porta invalida em --tunnel: " + positionals[1]);
                        }
                        opts.port = p;
                        opts.port_explicit = true;
                    }
                }
                if (opts.target.empty()) {
                    return make_cli_error(opts, "Uso: paping --tunnel --to <host|alias> [--port N] [--silent] [--strict-json]");
                }
                break;
            }
            case CliMode::Pipe: {
                if (opts.target.empty() && !positionals.empty()) {
                    opts.target = positionals[0];
                    if (positionals.size() > 1 && !opts.port_explicit) {
                        std::uint16_t p = 0;
                        if (!parse_port_value(positionals[1], p)) {
                            return make_cli_error(opts, "Porta invalida em --pipe: " + positionals[1]);
                        }
                        opts.port = p;
                        opts.port_explicit = true;
                    }
                }
                if (opts.target.empty()) {
                    return make_cli_error(opts, "Uso: cat relatorio.txt | paping --to <host|alias> --pipe [--port N] [--silent]");
                }
                break;
            }
            case CliMode::ValidateJson: {
                if (!opts.has_data && !positionals.empty()) {
                    opts.data_arg = positionals[0];
                    opts.has_data = true;
                }
                if (!opts.has_data) {
                    return make_cli_error(opts, "Uso: paping --validate-json <json|@arquivo|-> [--strict-json] [--silent]");
                }
                break;
            }
            case CliMode::Ping: {
                if (opts.target.empty() && !positionals.empty()) {
                    opts.target = positionals[0];
                }
                if (positionals.size() >= 2 && !opts.port_explicit) {
                    std::uint16_t p = 0;
                    if (!parse_port_value(positionals[1], p)) {
                        return make_cli_error(opts, "Porta invalida em --ping: " + positionals[1]);
                    }
                    opts.port = p;
                    opts.port_explicit = true;
                }
                if (opts.target.empty()) {
                    return make_cli_error(opts, "Host obrigatorio. Ex: paping --ping 127.0.0.1 8443 --lightweight");
                }
                break;
            }
            case CliMode::Client: {
                if (opts.target.empty() && !positionals.empty()) {
                    opts.target = positionals[0];
                }
                if (positionals.size() >= 2 && !opts.port_explicit) {
                    std::uint16_t p = 0;
                    if (!parse_port_value(positionals[1], p)) {
                        return make_cli_error(opts, "Porta invalida em --client: " + positionals[1]);
                    }
                    opts.port = p;
                    opts.port_explicit = true;
                }
                if (opts.target.empty()) {
                    return make_cli_error(opts, "Host ou Alias obrigatorio. Ex: paping --client Lap 8443");
                }
                break;
            }
            case CliMode::Server:
            case CliMode::Headless:
            case CliMode::Daemon: {
                if (!positionals.empty() && !opts.port_explicit) {
                    std::uint16_t p = 0;
                    if (parse_port_value(positionals[0], p)) {
                        opts.port = p;
                        opts.port_explicit = true;
                    }
                }
                if (positionals.size() >= 2) {
                    std::size_t mu = 0;
                    if (parse_positive_size(positionals[1], mu)) {
                        opts.max_users = mu;
                    }
                }
                break;
            }
            case CliMode::Interactive:
            case CliMode::Help:
            case CliMode::Broadcast:
            case CliMode::AuditTls:
                break;
        }

        return opts;
    }

} // namespace paping::common
