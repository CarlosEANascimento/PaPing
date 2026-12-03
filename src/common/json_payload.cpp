#include <paping/common/json_payload.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <utility>

namespace paping::common {

    namespace {

        std::string_view trim_ascii(std::string_view sv) noexcept {
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
                sv.remove_prefix(1);
            }
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
                sv.remove_suffix(1);
            }
            return sv;
        }

        JsonValidationResult make_error(JsonValidationError code, std::string msg) {
            JsonValidationResult res;
            res.valid = false;
            res.error_code = code;
            res.error_message = std::move(msg);
            return res;
        }

        std::size_t effective_byte_limit(std::size_t requested) noexcept {
            if (requested == 0) {
                return DEFAULT_MAX_JSON_PAYLOAD_BYTES;
            }
            return std::min(requested, HARD_MAX_JSON_PAYLOAD_BYTES);
        }

        /**
         * @brief Varredura linear O(N) em espaco O(1) para impedir estouro de pilha
         * no parser recursivo diante de payloads maliciosamente aninhados.
         */
        bool check_structural_depth_prescan(std::string_view raw, std::size_t max_depth, std::size_t& out_max_depth) noexcept {
            bool in_string = false;
            bool escaped = false;
            std::size_t depth = 0;
            out_max_depth = 0;

            for (char c : raw) {
                if (in_string) {
                    if (escaped) {
                        escaped = false;
                    } else if (c == '\\') {
                        escaped = true;
                    } else if (c == '"') {
                        in_string = false;
                    }
                    continue;
                }

                if (c == '"') {
                    in_string = true;
                } else if (c == '{' || c == '[') {
                    ++depth;
                    if (depth > out_max_depth) {
                        out_max_depth = depth;
                    }
                    if (max_depth > 0 && depth > max_depth) {
                        return false;
                    }
                } else if (c == '}' || c == ']') {
                    if (depth > 0) {
                        --depth;
                    }
                }
            }
            return true;
        }

        /**
         * @brief Caminhada iterativa sobre a arvore JSON para contar nos e medir profundidade real.
         */
        bool measure_tree_limits(
            const nlohmann::json& root,
            std::size_t max_depth,
            std::size_t max_nodes,
            std::size_t& out_depth,
            std::size_t& out_nodes,
            JsonValidationError& out_err
        ) {
            struct Frame {
                const nlohmann::json* node;
                std::size_t depth;
            };

            std::vector<Frame> stack;
            stack.push_back({&root, 1});
            out_depth = 0;
            out_nodes = 0;
            out_err = JsonValidationError::None;

            while (!stack.empty()) {
                Frame cur = stack.back();
                stack.pop_back();

                ++out_nodes;
                if (max_nodes > 0 && out_nodes > max_nodes) {
                    out_err = JsonValidationError::MaxNodesExceeded;
                    return false;
                }

                if (cur.depth > out_depth) {
                    out_depth = cur.depth;
                }
                if (max_depth > 0 && cur.depth > max_depth) {
                    out_err = JsonValidationError::MaxDepthExceeded;
                    return false;
                }

                if (cur.node->is_object()) {
                    for (auto it = cur.node->begin(); it != cur.node->end(); ++it) {
                        stack.push_back({&(*it), cur.depth + 1});
                    }
                } else if (cur.node->is_array()) {
                    for (const auto& elem : *cur.node) {
                        stack.push_back({&elem, cur.depth + 1});
                    }
                }
            }
            return true;
        }

        bool matches_value_type(const nlohmann::json& val, JsonValueType expected) noexcept {
            switch (expected) {
                case JsonValueType::Any:
                    return true;
                case JsonValueType::NonNull:
                    return !val.is_null();
                case JsonValueType::Object:
                    return val.is_object();
                case JsonValueType::Array:
                    return val.is_array();
                case JsonValueType::String:
                    return val.is_string();
                case JsonValueType::NonEmptyString:
                    return val.is_string() && !trim_ascii(val.get_ref<const std::string&>()).empty();
                case JsonValueType::Integer:
                    return val.is_number_integer();
                case JsonValueType::Number:
                    return val.is_number();
                case JsonValueType::Boolean:
                    return val.is_boolean();
            }
            return false;
        }

        const char* value_type_label(JsonValueType expected) noexcept {
            switch (expected) {
                case JsonValueType::Any:            return "qualquer tipo";
                case JsonValueType::NonNull:        return "valor nao-nulo";
                case JsonValueType::Object:         return "objeto JSON";
                case JsonValueType::Array:          return "array JSON";
                case JsonValueType::String:         return "string";
                case JsonValueType::NonEmptyString: return "string nao-vazia";
                case JsonValueType::Integer:        return "inteiro";
                case JsonValueType::Number:         return "numero";
                case JsonValueType::Boolean:        return "booleano";
            }
            return "desconhecido";
        }

        std::optional<JsonValidationResult> validate_standard_fields(const nlohmann::json& obj) {
            auto check_opt_non_empty_str = [&](const char* key, std::size_t max_len) -> std::optional<JsonValidationResult> {
                if (!obj.contains(key)) {
                    return std::nullopt;
                }
                const auto& v = obj.at(key);
                if (!v.is_string()) {
                    return make_error(
                        JsonValidationError::InvalidFieldType,
                        std::string("Campo padrao '") + key + "' deve ser uma string."
                    );
                }
                const auto& s = v.get_ref<const std::string&>();
                if (trim_ascii(s).empty()) {
                    return make_error(
                        JsonValidationError::InvalidFieldValue,
                        std::string("Campo padrao '") + key + "' nao pode ser vazio."
                    );
                }
                if (max_len > 0 && s.size() > max_len) {
                    return make_error(
                        JsonValidationError::InvalidFieldValue,
                        std::string("Campo padrao '") + key + "' excede o limite de " + std::to_string(max_len) + " caracteres."
                    );
                }
                return std::nullopt;
            };

            if (auto err = check_opt_non_empty_str("agent_id", 128))       return err;
            if (auto err = check_opt_non_empty_str("target_agent", 128))   return err;
            if (auto err = check_opt_non_empty_str("type", 64))            return err;
            if (auto err = check_opt_non_empty_str("correlation_id", 128)) return err;

            if (obj.contains("timestamp")) {
                const auto& ts = obj.at("timestamp");
                bool valid_str = ts.is_string() && !trim_ascii(ts.get_ref<const std::string&>()).empty() &&
                                 ts.get_ref<const std::string&>().size() <= 64;
                bool valid_int = ts.is_number_integer() && ts.get<std::int64_t>() >= 0;
                if (!valid_str && !valid_int) {
                    return make_error(
                        JsonValidationError::InvalidFieldType,
                        "Campo padrao 'timestamp' deve ser string nao-vazia (ISO-8601) ou inteiro nao-negativo."
                    );
                }
            }

            if (obj.contains("priority")) {
                const auto& prio = obj.at("priority");
                if (prio.is_number_integer()) {
                    auto p = prio.get<std::int64_t>();
                    if (p < 0 || p > 10) {
                        return make_error(
                            JsonValidationError::InvalidFieldValue,
                            "Campo padrao 'priority' inteiro deve estar entre 0 e 10."
                        );
                    }
                } else if (prio.is_string()) {
                    const auto& p = prio.get_ref<const std::string&>();
                    if (p != "low" && p != "normal" && p != "high" && p != "critical") {
                        return make_error(
                            JsonValidationError::InvalidFieldValue,
                            "Campo padrao 'priority' deve ser 'low', 'normal', 'high', 'critical' ou inteiro [0..10]."
                        );
                    }
                } else {
                    return make_error(
                        JsonValidationError::InvalidFieldType,
                        "Campo padrao 'priority' deve ser string ou inteiro."
                    );
                }
            }

            if (obj.contains("payload") && obj.at("payload").is_null()) {
                return make_error(
                    JsonValidationError::InvalidFieldValue,
                    "Campo padrao 'payload' nao pode ser nulo."
                );
            }

            if (obj.contains("metadata") && !obj.at("metadata").is_object()) {
                return make_error(
                    JsonValidationError::InvalidFieldType,
                    "Campo padrao 'metadata' deve ser um objeto JSON."
                );
            }

            return std::nullopt;
        }

        std::optional<JsonValidationResult> validate_custom_rules(
            const nlohmann::json& obj,
            const std::vector<JsonFieldRule>& rules
        ) {
            for (const auto& rule : rules) {
                if (!obj.contains(rule.name)) {
                    if (rule.required) {
                        return make_error(
                            JsonValidationError::MissingRequiredField,
                            "Campo obrigatorio ausente no payload JSON: '" + rule.name + "'."
                        );
                    }
                    continue;
                }

                const auto& val = obj.at(rule.name);
                if (!matches_value_type(val, rule.expected_type)) {
                    // Distingue string vazia de tipo errado quando a regra exige NonEmptyString
                    if (rule.expected_type == JsonValueType::NonEmptyString && val.is_string()) {
                        return make_error(
                            JsonValidationError::InvalidFieldValue,
                            "Campo '" + rule.name + "' nao pode ser uma string vazia."
                        );
                    }
                    return make_error(
                        JsonValidationError::InvalidFieldType,
                        "Campo '" + rule.name + "' deve ser do tipo " + value_type_label(rule.expected_type) + "."
                    );
                }

                if (rule.max_string_length > 0 && val.is_string() &&
                    val.get_ref<const std::string&>().size() > rule.max_string_length) {
                    return make_error(
                        JsonValidationError::InvalidFieldValue,
                        "Campo '" + rule.name + "' excede o limite de " +
                            std::to_string(rule.max_string_length) + " caracteres."
                    );
                }
            }
            return std::nullopt;
        }

    } // namespace

    const char* json_validation_error_name(JsonValidationError err) noexcept {
        switch (err) {
            case JsonValidationError::None:                 return "none";
            case JsonValidationError::EmptyInput:           return "empty_input";
            case JsonValidationError::PayloadTooLarge:      return "payload_too_large";
            case JsonValidationError::ContainsNullByte:     return "contains_null_byte";
            case JsonValidationError::SyntaxError:          return "syntax_error";
            case JsonValidationError::InvalidRootType:      return "invalid_root_type";
            case JsonValidationError::EmptyObject:          return "empty_object";
            case JsonValidationError::MaxDepthExceeded:     return "max_depth_exceeded";
            case JsonValidationError::MaxNodesExceeded:     return "max_nodes_exceeded";
            case JsonValidationError::MissingRequiredField: return "missing_required_field";
            case JsonValidationError::InvalidFieldType:     return "invalid_field_type";
            case JsonValidationError::InvalidFieldValue:    return "invalid_field_value";
            case JsonValidationError::FileReadError:        return "file_read_error";
            case JsonValidationError::InvalidFrame:         return "invalid_frame";
        }
        return "unknown";
    }

    JsonValidationOptions JsonValidationOptions::standard() {
        JsonValidationOptions opts;
        opts.max_bytes = DEFAULT_MAX_JSON_PAYLOAD_BYTES;
        opts.max_depth = DEFAULT_MAX_JSON_DEPTH;
        opts.max_nodes = DEFAULT_MAX_JSON_NODES;
        opts.allow_empty_object = false;
        opts.validate_standard_envelope_fields = true;
        return opts;
    }

    JsonValidationOptions JsonValidationOptions::strict_agent_envelope() {
        JsonValidationOptions opts = standard();
        opts.field_rules = {
            JsonFieldRule{"agent_id", JsonValueType::NonEmptyString, true, 128},
            JsonFieldRule{"type",     JsonValueType::NonEmptyString, true, 64},
            JsonFieldRule{"payload",  JsonValueType::NonNull,        true, 0}
        };
        return opts;
    }

    void JsonPayload::clear_sensitive() noexcept {
        if (!canonical_json.empty()) {
            secure_memzero(canonical_json.data(), canonical_json.size());
            canonical_json.clear();
        }
        auto wipe_opt = [](std::optional<std::string>& opt) noexcept {
            if (opt.has_value()) {
                if (!opt->empty()) {
                    secure_memzero(opt->data(), opt->size());
                }
                opt.reset();
            }
        };
        wipe_opt(agent_id);
        wipe_opt(target_agent);
        wipe_opt(type);
        wipe_opt(correlation_id);
        document = nullptr;
        raw_size_bytes = 0;
        depth = 0;
        node_count = 0;
    }

    JsonValidationResult parse_and_validate_json(
        std::string_view raw_json,
        const JsonValidationOptions& options
    ) {
        const std::size_t max_bytes = effective_byte_limit(options.max_bytes);
        if (raw_json.size() > max_bytes) {
            return make_error(
                JsonValidationError::PayloadTooLarge,
                "Payload JSON excede o limite maximo permitido (" +
                    std::to_string(raw_json.size()) + " > " + std::to_string(max_bytes) + " bytes)."
            );
        }

        if (raw_json.find('\0') != std::string_view::npos) {
            return make_error(
                JsonValidationError::ContainsNullByte,
                "Payload JSON contem byte nulo (0x00) nao permitido."
            );
        }

        std::string_view trimmed = trim_ascii(raw_json);
        if (trimmed.empty()) {
            return make_error(
                JsonValidationError::EmptyInput,
                "Payload JSON vazio."
            );
        }

        // Pre-verificacao linear de profundidade antes de invocar o parser recursivo
        std::size_t prescan_depth = 0;
        if (!check_structural_depth_prescan(trimmed, options.max_depth, prescan_depth)) {
            return make_error(
                JsonValidationError::MaxDepthExceeded,
                "Profundidade de aninhamento do JSON excede o limite maximo (" +
                    std::to_string(options.max_depth) + ")."
            );
        }

        nlohmann::json parsed;
        try {
            parsed = nlohmann::json::parse(trimmed.begin(), trimmed.end());
        } catch (const nlohmann::json::parse_error& e) {
            return make_error(
                JsonValidationError::SyntaxError,
                std::string("JSON malformado: ") + e.what()
            );
        } catch (const std::exception& e) {
            return make_error(
                JsonValidationError::SyntaxError,
                std::string("Falha ao processar JSON: ") + e.what()
            );
        }

        if (!parsed.is_object()) {
            return make_error(
                JsonValidationError::InvalidRootType,
                "Payload JSON estruturado deve ter um objeto ('{...}') na raiz."
            );
        }

        if (!options.allow_empty_object && parsed.empty()) {
            return make_error(
                JsonValidationError::EmptyObject,
                "Objeto JSON raiz nao pode estar vazio ('{}')."
            );
        }

        std::size_t actual_depth = 0;
        std::size_t actual_nodes = 0;
        JsonValidationError limit_err = JsonValidationError::None;
        if (!measure_tree_limits(parsed, options.max_depth, options.max_nodes, actual_depth, actual_nodes, limit_err)) {
            if (limit_err == JsonValidationError::MaxNodesExceeded) {
                return make_error(
                    JsonValidationError::MaxNodesExceeded,
                    "Quantidade de nos/chaves do JSON excede o limite maximo (" +
                        std::to_string(options.max_nodes) + ")."
                );
            }
            return make_error(
                JsonValidationError::MaxDepthExceeded,
                "Profundidade da arvore JSON excede o limite maximo (" +
                    std::to_string(options.max_depth) + ")."
            );
        }

        if (options.validate_standard_envelope_fields) {
            if (auto err = validate_standard_fields(parsed)) {
                return *err;
            }
        }

        if (!options.field_rules.empty()) {
            if (auto err = validate_custom_rules(parsed, options.field_rules)) {
                return *err;
            }
        }

        std::string canonical;
        try {
            canonical = parsed.dump(-1, ' ', false, nlohmann::json::error_handler_t::strict);
        } catch (const std::exception& e) {
            return make_error(
                JsonValidationError::SyntaxError,
                std::string("Payload JSON contem caracteres UTF-8 invalidos: ") + e.what()
            );
        }

        if (canonical.size() > max_bytes) {
            secure_memzero(canonical.data(), canonical.size());
            return make_error(
                JsonValidationError::PayloadTooLarge,
                "Serializacao canonica do payload JSON excede o limite de " + std::to_string(max_bytes) + " bytes."
            );
        }

        JsonValidationResult ok;
        ok.valid = true;
        ok.error_code = JsonValidationError::None;
        ok.payload.raw_size_bytes = trimmed.size();
        ok.payload.depth = actual_depth;
        ok.payload.node_count = actual_nodes;

        if (parsed.contains("agent_id") && parsed.at("agent_id").is_string()) {
            ok.payload.agent_id = parsed.at("agent_id").get<std::string>();
        }
        if (parsed.contains("target_agent") && parsed.at("target_agent").is_string()) {
            ok.payload.target_agent = parsed.at("target_agent").get<std::string>();
        }
        if (parsed.contains("type") && parsed.at("type").is_string()) {
            ok.payload.type = parsed.at("type").get<std::string>();
        }
        if (parsed.contains("correlation_id") && parsed.at("correlation_id").is_string()) {
            ok.payload.correlation_id = parsed.at("correlation_id").get<std::string>();
        }

        ok.payload.document = std::move(parsed);
        ok.payload.canonical_json = std::move(canonical);
        return ok;
    }

    JsonValidationResult load_and_validate_json_file(
        const std::filesystem::path& filepath,
        const JsonValidationOptions& options
    ) {
        std::error_code ec;
        if (!std::filesystem::exists(filepath, ec) || !std::filesystem::is_regular_file(filepath, ec)) {
            return make_error(
                JsonValidationError::FileReadError,
                "Arquivo JSON nao encontrado ou invalido: " + filepath.string()
            );
        }

        const std::size_t max_bytes = effective_byte_limit(options.max_bytes);
        const auto file_size = std::filesystem::file_size(filepath, ec);
        if (ec) {
            return make_error(
                JsonValidationError::FileReadError,
                "Nao foi possivel consultar o tamanho do arquivo JSON: " + filepath.string()
            );
        }

        if (file_size == 0) {
            return make_error(
                JsonValidationError::EmptyInput,
                "Arquivo JSON vazio: " + filepath.string()
            );
        }

        if (file_size > max_bytes) {
            return make_error(
                JsonValidationError::PayloadTooLarge,
                "Arquivo JSON excede o limite maximo permitido (" +
                    std::to_string(file_size) + " > " + std::to_string(max_bytes) + " bytes)."
            );
        }

        std::FILE* fp = std::fopen(filepath.string().c_str(), "rb");
        if (fp == nullptr) {
            return make_error(
                JsonValidationError::FileReadError,
                "Nao foi possivel abrir o arquivo JSON para leitura: " + filepath.string()
            );
        }

        std::string raw(static_cast<std::size_t>(file_size), '\0');
        std::size_t got = std::fread(raw.data(), 1, raw.size(), fp);
        std::fclose(fp);

        if (got != raw.size()) {
            secure_memzero(raw.data(), raw.size());
            return make_error(
                JsonValidationError::FileReadError,
                "Erro de I/O durante a leitura do arquivo JSON: " + filepath.string()
            );
        }

        auto result = parse_and_validate_json(raw, options);
        secure_memzero(raw.data(), raw.size());
        return result;
    }

    JsonValidationResult read_and_validate_json_stream(
        std::istream& input,
        const JsonValidationOptions& options
    ) {
        const std::size_t max_bytes = effective_byte_limit(options.max_bytes);
        std::string raw;
        char chunk[4096];

        while (input.good()) {
            input.read(chunk, sizeof(chunk));
            std::streamsize n = input.gcount();
            if (n > 0) {
                std::size_t count = static_cast<std::size_t>(n);
                if (raw.size() + count > max_bytes) {
                    secure_memzero(chunk, sizeof(chunk));
                    if (!raw.empty()) {
                        secure_memzero(raw.data(), raw.size());
                    }
                    return make_error(
                        JsonValidationError::PayloadTooLarge,
                        "Stream JSON excede o limite maximo permitido (" + std::to_string(max_bytes) + " bytes)."
                    );
                }
                raw.append(chunk, count);
            }
        }
        secure_memzero(chunk, sizeof(chunk));

        if (input.bad()) {
            if (!raw.empty()) {
                secure_memzero(raw.data(), raw.size());
            }
            return make_error(
                JsonValidationError::FileReadError,
                "Erro de I/O ao ler payload JSON do fluxo de entrada."
            );
        }

        auto result = parse_and_validate_json(raw, options);
        if (!raw.empty()) {
            secure_memzero(raw.data(), raw.size());
        }
        return result;
    }

    JsonValidationResult parse_json_input_argument(
        std::string_view raw_arg,
        const JsonValidationOptions& options,
        std::istream* stdin_stream
    ) {
        std::string_view trimmed = trim_ascii(raw_arg);
        if (trimmed.empty()) {
            return make_error(JsonValidationError::EmptyInput, "Argumento de entrada JSON vazio.");
        }

        if (trimmed == "-") {
            if (stdin_stream == nullptr) {
                return make_error(
                    JsonValidationError::FileReadError,
                    "Leitura via STDIN ('-') solicitada, mas nenhum fluxo de entrada foi disponibilizado."
                );
            }
            return read_and_validate_json_stream(*stdin_stream, options);
        }

        if (trimmed.front() == '@') {
            std::string_view path_sv = trim_ascii(trimmed.substr(1));
            if (path_sv.empty()) {
                return make_error(
                    JsonValidationError::FileReadError,
                    "Caminho de arquivo ausente apos '@'."
                );
            }
            return load_and_validate_json_file(std::filesystem::path(path_sv), options);
        }

        return parse_and_validate_json(trimmed, options);
    }

    std::vector<std::uint8_t> encode_json_payload_frame(const JsonPayload& payload) {
        const std::string& body = payload.canonical_json;
        std::vector<std::uint8_t> frame(1 + body.size());
        frame[0] = JSON_PAYLOAD_FRAME_TAG;
        if (!body.empty()) {
            std::memcpy(frame.data() + 1, body.data(), body.size());
        }
        return frame;
    }

    JsonValidationResult decode_and_validate_json_frame(
        const std::vector<std::uint8_t>& frame,
        const JsonValidationOptions& options
    ) {
        if (!is_json_payload_frame(frame)) {
            return make_error(
                JsonValidationError::InvalidFrame,
                "Frame binario recebido nao corresponde a um payload JSON estruturado (tag 0x08)."
            );
        }
        std::string_view json_view(
            reinterpret_cast<const char*>(frame.data() + 1),
            frame.size() - 1
        );
        return parse_and_validate_json(json_view, options);
    }

    std::vector<std::uint8_t> make_json_ack_frame(
        bool accepted,
        const std::string& detail,
        const std::optional<std::string>& correlation_id,
        JsonValidationError error_code
    ) {
        nlohmann::json ack = {
            {"type", "ack"},
            {"status", accepted ? "ok" : "error"},
            {"detail", detail}
        };
        if (correlation_id.has_value() && !correlation_id->empty()) {
            ack["correlation_id"] = *correlation_id;
        }
        if (!accepted && error_code != JsonValidationError::None) {
            ack["error_code"] = json_validation_error_name(error_code);
        }

        std::string serialized = ack.dump();
        std::vector<std::uint8_t> frame(1 + serialized.size());
        frame[0] = JSON_PAYLOAD_FRAME_TAG;
        std::memcpy(frame.data() + 1, serialized.data(), serialized.size());
        return frame;
    }

} // namespace paping::common
