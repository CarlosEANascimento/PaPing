#include <paping/common/stdin_reader.hpp>

#include <array>

namespace paping::common {

    const char* exit_code_name(ExitCode code) noexcept {
        switch (code) {
            case ExitCode::Success:              return "SUCCESS";
            case ExitCode::NetworkOrTlsError:    return "NETWORK_OR_TLS_ERROR";
            case ExitCode::CliOrValidationError: return "CLI_OR_VALIDATION_ERROR";
            case ExitCode::StdinIoError:         return "STDIN_IO_ERROR";
            case ExitCode::SecurityAuditError:   return "SECURITY_AUDIT_ERROR";
        }
        return "UNKNOWN_ERROR";
    }

    StdinReadResult read_stdin_all(
        std::istream& input,
        std::size_t max_bytes,
        bool trim_trailing_newlines
    ) {
        StdinReadResult result;

        if (max_bytes == 0) {
            result.error_message = "Limite maximo de leitura de STDIN deve ser maior que zero.";
            return result;
        }

        if (input.bad()) {
            result.error_message = "Fluxo STDIN em estado de erro antes da leitura.";
            return result;
        }

        std::array<char, 4096> chunk{};
        while (input.good()) {
            input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
            std::streamsize got = input.gcount();
            if (got <= 0) {
                break;
            }
            std::size_t ugot = static_cast<std::size_t>(got);
            if (result.data.size() + ugot > max_bytes) {
                result.truncated = true;
                result.error_message = "Entrada via STDIN excede o limite maximo de " +
                                       std::to_string(max_bytes) + " bytes.";
                return result;
            }
            result.data.append(chunk.data(), ugot);
        }

        if (input.bad()) {
            result.error_message = "Erro de I/O ao ler dados da entrada padrao STDIN.";
            return result;
        }

        result.eof_reached = input.eof();

        if (trim_trailing_newlines) {
            while (!result.data.empty() &&
                   (result.data.back() == '\n' || result.data.back() == '\r')) {
                result.data.pop_back();
            }
        }

        if (result.data.empty()) {
            result.error_message = "Entrada padrao STDIN vazia (nenhum byte recebido).";
            return result;
        }

        result.ok = true;
        return result;
    }

    bool read_stdin_line(
        std::istream& input,
        std::string& out_line,
        std::size_t max_bytes,
        std::string& out_error
    ) {
        out_line.clear();
        out_error.clear();

        if (max_bytes == 0) {
            out_error = "Limite maximo de linha STDIN invalido.";
            return false;
        }

        if (input.bad()) {
            out_error = "Fluxo STDIN em estado de erro.";
            return false;
        }

        if (!std::getline(input, out_line)) {
            if (input.bad()) {
                out_error = "Erro de I/O ao ler linha da entrada padrao STDIN.";
            }
            return false;
        }

        if (!out_line.empty() && out_line.back() == '\r') {
            out_line.pop_back();
        }

        if (out_line.size() > max_bytes) {
            out_line.clear();
            out_error = "Linha recebida via STDIN excede o limite de " +
                        std::to_string(max_bytes) + " bytes.";
            return false;
        }

        return true;
    }

} // namespace paping::common
