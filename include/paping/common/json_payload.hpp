#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <istream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>
#include <paping/common/memory_utils.hpp>

namespace paping::common {

    // ============================================================================
    // Constantes do Protocolo e Limites Estruturais de Payload JSON (US-04)
    // ============================================================================

    /**
     * @brief Prefixo binario do frame de payload JSON estruturado sobre mTLS.
     *
     * Mapa de tags da camada de aplicacao:
     * - 0x01      : marcador de eco de mensagem propria no chat
     * - 0x02..0x07: protocolo binario de transferencia de arquivos (FileFrameType)
     * - 0x08      : payload JSON estruturado validado ([0x08][utf8_json_canonico])
     */
    inline constexpr std::uint8_t JSON_PAYLOAD_FRAME_TAG = 0x08;

    /**
     * @brief Limites padrao de seguranca contra payloads excessivos ou aninhamento malicioso.
     * Mantidos abaixo do teto de framing da TlsSession (16 MB).
     */
    inline constexpr std::size_t DEFAULT_MAX_JSON_PAYLOAD_BYTES = 1 * 1024 * 1024;  // 1 MB
    inline constexpr std::size_t HARD_MAX_JSON_PAYLOAD_BYTES    = 15 * 1024 * 1024; // 15 MB (< 16 MB)
    inline constexpr std::size_t DEFAULT_MAX_JSON_DEPTH         = 32;
    inline constexpr std::size_t DEFAULT_MAX_JSON_NODES         = 4096;

    /**
     * @brief Codigos de erro deterministicos para validacao estruturada de payloads JSON.
     */
    enum class JsonValidationError {
        None = 0,
        EmptyInput,
        PayloadTooLarge,
        ContainsNullByte,
        SyntaxError,
        InvalidRootType,
        EmptyObject,
        MaxDepthExceeded,
        MaxNodesExceeded,
        MissingRequiredField,
        InvalidFieldType,
        InvalidFieldValue,
        FileReadError,
        InvalidFrame
    };

    /**
     * @brief Converte JsonValidationError para identificador textual estavel.
     */
    [[nodiscard]] const char* json_validation_error_name(JsonValidationError err) noexcept;

    /**
     * @brief Tipos suportados em regras declarativas de validacao de schema (escalavel).
     */
    enum class JsonValueType {
        Any,
        NonNull,
        Object,
        Array,
        String,
        NonEmptyString,
        Integer,
        Number,
        Boolean
    };

    /**
     * @brief Regra declarativa para um campo do objeto raiz JSON.
     */
    struct JsonFieldRule {
        std::string name;
        JsonValueType expected_type{JsonValueType::Any};
        bool required{false};
        std::size_t max_string_length{0}; // 0 = sem limite especifico alem de max_bytes
    };

    /**
     * @brief Politica de validacao estruturada para payloads JSON (US-04).
     */
    struct JsonValidationOptions {
        std::size_t max_bytes{DEFAULT_MAX_JSON_PAYLOAD_BYTES};
        std::size_t max_depth{DEFAULT_MAX_JSON_DEPTH};
        std::size_t max_nodes{DEFAULT_MAX_JSON_NODES};
        bool allow_empty_object{false};
        /**
         * @brief Quando true, valida os tipos dos campos padrao de envelope entre agentes
         * (agent_id, target_agent, type, correlation_id, timestamp, priority, payload, metadata)
         * sempre que esses campos estiverem presentes no objeto raiz.
         */
        bool validate_standard_envelope_fields{true};
        /**
         * @brief Regras adicionais de schema (campos obrigatorios/tipos customizados).
         */
        std::vector<JsonFieldRule> field_rules{};

        /**
         * @brief Politica padrao: exige objeto JSON nao-vazio valido e confere tipos
         * dos campos padrao de agentes quando presentes.
         */
        [[nodiscard]] static JsonValidationOptions standard();

        /**
         * @brief Politica estrita de envelope para agentes de IA:
         * exige obrigatoriamente 'agent_id' (string nao-vazia), 'type' (string nao-vazia)
         * e 'payload' (valor nao-nulo), alem das validacoes estruturais padrao.
         */
        [[nodiscard]] static JsonValidationOptions strict_agent_envelope();
    };

    /**
     * @brief Representacao validada e normalizada de um payload JSON estruturado.
     */
    struct JsonPayload {
        nlohmann::json document;
        std::string canonical_json;
        std::size_t raw_size_bytes{0};
        std::size_t depth{0};
        std::size_t node_count{0};

        // Metadados de roteamento/auditoria extraidos automaticamente se presentes
        std::optional<std::string> agent_id;
        std::optional<std::string> target_agent;
        std::optional<std::string> type;
        std::optional<std::string> correlation_id;

        /**
         * @brief [US-23] Limpa dados sensiveis da RAM com secure_memzero.
         */
        void clear_sensitive() noexcept;
    };

    /**
     * @brief Resultado estruturado de entrada e validacao de payload JSON.
     */
    struct JsonValidationResult {
        bool valid{false};
        JsonValidationError error_code{JsonValidationError::None};
        std::string error_message;
        JsonPayload payload;

        [[nodiscard]] explicit operator bool() const noexcept { return valid; }
    };

    // ============================================================================
    // Entrada e Validacao Estruturada de Payloads JSON (US-04)
    // ============================================================================

    /**
     * @brief Faz parsing e validacao estruturada de uma string JSON bruta.
     */
    [[nodiscard]] JsonValidationResult parse_and_validate_json(
        std::string_view raw_json,
        const JsonValidationOptions& options = JsonValidationOptions::standard()
    );

    /**
     * @brief Carrega e valida um payload JSON a partir de um arquivo local.
     * Checa existencia, tipo regular e limite de tamanho antes de alocar em RAM.
     */
    [[nodiscard]] JsonValidationResult load_and_validate_json_file(
        const std::filesystem::path& filepath,
        const JsonValidationOptions& options = JsonValidationOptions::standard()
    );

    /**
     * @brief Le e valida um payload JSON a partir de um fluxo de entrada (ex: STDIN/pipe).
     * Interrompe a leitura imediatamente se o fluxo exceder options.max_bytes.
     */
    [[nodiscard]] JsonValidationResult read_and_validate_json_stream(
        std::istream& input,
        const JsonValidationOptions& options = JsonValidationOptions::standard()
    );

    /**
     * @brief Resolve uma entrada unificada vinda da CLI:
     * - "-": le o JSON a partir de stdin_stream (se fornecido)
     * - "@<caminho>": carrega e valida o arquivo JSON especificado
     * - qualquer outra string: interpreta e valida como JSON literal
     */
    [[nodiscard]] JsonValidationResult parse_json_input_argument(
        std::string_view raw_arg,
        const JsonValidationOptions& options = JsonValidationOptions::standard(),
        std::istream* stdin_stream = nullptr
    );

    // ============================================================================
    // Framing Binario para Transporte mTLS (US-04)
    // ============================================================================

    /**
     * @brief Verifica se um frame recebido na sessao mTLS e um payload JSON estruturado (tag 0x08).
     */
    [[nodiscard]] inline bool is_json_payload_frame(const std::vector<std::uint8_t>& data) noexcept {
        return data.size() >= 2 && data[0] == JSON_PAYLOAD_FRAME_TAG;
    }

    /**
     * @brief Serializa um JsonPayload ja validado em frame binario [0x08][canonical_json].
     */
    [[nodiscard]] std::vector<std::uint8_t> encode_json_payload_frame(const JsonPayload& payload);

    /**
     * @brief Decodifica e revalida um frame [0x08][...] recebido pela rede (defesa em profundidade).
     */
    [[nodiscard]] JsonValidationResult decode_and_validate_json_frame(
        const std::vector<std::uint8_t>& frame,
        const JsonValidationOptions& options = JsonValidationOptions::standard()
    );

    /**
     * @brief Monta um frame JSON estruturado de confirmacao/erro (ACK) do servidor para o agente.
     */
    [[nodiscard]] std::vector<std::uint8_t> make_json_ack_frame(
        bool accepted,
        const std::string& detail,
        const std::optional<std::string>& correlation_id = std::nullopt,
        JsonValidationError error_code = JsonValidationError::None
    );

} // namespace paping::common
